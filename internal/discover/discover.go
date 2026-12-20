package discover

import (
	"bytes"
	"fmt"
	"io/fs"
	"os"
	"path"
	"path/filepath"
	"sort"
	"strings"
	"unicode/utf8"
)

// TargetFile represents a discovered configuration file ready for scanning.
type TargetFile struct {
	AbsPath string
	RelPath string // Forward-slash normalized path relative to scan root
}

// baseTargetNames are filenames matched at the repo root or in subdirectories.
var baseTargetNames = map[string]bool{
	".cursorrules":               true,
	".windsurfrules":             true,
	".clinerules":                true,
	"CLAUDE.md":                  true,
	"AGENTS.md":                  true,
	"GEMINI.md":                  true,
	"mcp.json":                   true,
	"claude_desktop_config.json": true,
}

// relTargetPatterns are path patterns matched relative to the scan root (slash-separated).
var relTargetPatterns = []string{
	".cursor/rules/*.mdc",
	".github/copilot-instructions.md",
	".cursor/mcp.json",
	".vscode/mcp.json",
	".claude/commands/*.md",
	".github/agents/*.md",
	"skills/**/SKILL.md",
}

// Discover walks root and returns all matching, valid UTF-8 target files
// that do not escape root via symlinks.
func Discover(root string) ([]TargetFile, error) {
	absRoot, err := filepath.Abs(root)
	if err != nil {
		return nil, fmt.Errorf("resolve root %q: %w", root, err)
	}

	resolvedRoot, err := filepath.EvalSymlinks(absRoot)
	if err != nil {
		return nil, fmt.Errorf("eval symlinks for root %q: %w", root, err)
	}

	info, err := os.Stat(resolvedRoot)
	if err != nil {
		return nil, fmt.Errorf("stat root %q: %w", root, err)
	}

	// Support scanning a single file directly when --path points to a file.
	if !info.IsDir() {
		if !isSafeUTF8File(resolvedRoot) {
			return nil, nil
		}
		return []TargetFile{{
			AbsPath: resolvedRoot,
			RelPath: filepath.ToSlash(filepath.Base(resolvedRoot)),
		}}, nil
	}

	var results []TargetFile
	err = filepath.WalkDir(absRoot, func(currentPath string, d fs.DirEntry, walkErr error) error {
		if walkErr != nil {
			return walkErr
		}

		// Skip .git metadata directories.
		if d.IsDir() && d.Name() == ".git" {
			return filepath.SkipDir
		}

		// Check symlinks (both files and directories) for root escape.
		if d.Type()&os.ModeSymlink != 0 {
			resolvedTarget, err := filepath.EvalSymlinks(currentPath)
			if err != nil {
				// Broken symlink: skip safely.
				if d.IsDir() {
					return filepath.SkipDir
				}
				return nil
			}
			if !isWithinRoot(resolvedRoot, resolvedTarget) {
				if d.IsDir() {
					return filepath.SkipDir
				}
				return nil
			}
		}

		if d.IsDir() {
			return nil
		}

		relOS, err := filepath.Rel(absRoot, currentPath)
		if err != nil {
			return nil
		}
		relSlash := filepath.ToSlash(relOS)

		if !IsTargetFile(relSlash) {
			return nil
		}

		// Verify the file's resolved path stays inside resolvedRoot.
		resolvedFile, err := filepath.EvalSymlinks(currentPath)
		if err != nil || !isWithinRoot(resolvedRoot, resolvedFile) {
			return nil
		}

		if !isSafeUTF8File(resolvedFile) {
			return nil
		}

		results = append(results, TargetFile{
			AbsPath: resolvedFile,
			RelPath: relSlash,
		})
		return nil
	})
	if err != nil {
		return nil, fmt.Errorf("walk %q: %w", root, err)
	}

	sort.Slice(results, func(i, j int) bool {
		return results[i].RelPath < results[j].RelPath
	})

	return results, nil
}

// IsTargetFile reports whether a slash-separated relative path matches any
// in-scope AI configuration file pattern.
func IsTargetFile(relPath string) bool {
	clean := path.Clean(strings.TrimPrefix(filepath.ToSlash(relPath), "./"))
	if clean == "." || clean == "" {
		return false
	}

	base := path.Base(clean)
	if baseTargetNames[base] {
		return true
	}

	for _, pattern := range relTargetPatterns {
		if matchPattern(pattern, clean) {
			return true
		}
	}
	return false
}

// IsMCPFile reports whether a path represents an MCP configuration file.
func IsMCPFile(relPath string) bool {
	base := path.Base(filepath.ToSlash(relPath))
	if base == "mcp.json" || base == "claude_desktop_config.json" {
		return true
	}
	matched, _ := path.Match("*mcp*.json", base)
	return matched
}

// matchPattern matches a slash-separated path against a glob pattern,
// supporting a single "**" directory wildcard segment.
func matchPattern(pattern, target string) bool {
	if !strings.Contains(pattern, "**") {
		matched, err := path.Match(pattern, target)
		return err == nil && matched
	}

	parts := strings.SplitN(pattern, "**", 2)
	prefix := strings.TrimSuffix(parts[0], "/")
	suffix := strings.TrimPrefix(parts[1], "/")

	if prefix != "" {
		if target != prefix && !strings.HasPrefix(target, prefix+"/") {
			return false
		}
		target = strings.TrimPrefix(target, prefix)
		target = strings.TrimPrefix(target, "/")
	}

	if suffix == "" {
		return true
	}

	// Match suffix against target or any trailing subpath of target.
	if matched, err := path.Match(suffix, target); err == nil && matched {
		return true
	}
	for i := 0; i < len(target); i++ {
		if target[i] == '/' {
			if matched, err := path.Match(suffix, target[i+1:]); err == nil && matched {
				return true
			}
		}
	}
	return false
}

// isWithinRoot reports whether target is equal to or inside root.
func isWithinRoot(root, target string) bool {
	rel, err := filepath.Rel(root, target)
	if err != nil {
		return false
	}
	if rel == "." {
		return true
	}
	if rel == ".." || strings.HasPrefix(rel, ".."+string(filepath.Separator)) {
		return false
	}
	return !filepath.IsAbs(rel)
}

// isSafeUTF8File returns true if the file is readable, contains no NUL bytes,
// and is valid UTF-8.
func isSafeUTF8File(filePath string) bool {
	data, err := os.ReadFile(filePath)
	if err != nil {
		return false
	}
	if bytes.IndexByte(data, 0) != -1 {
		return false
	}
	return utf8.Valid(data)
}
