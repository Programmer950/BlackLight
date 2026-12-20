package rules

import (
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"

	"go.yaml.in/yaml/v3"

	"github.com/Programmer950/blacklight/internal/types"
	builtinrules "github.com/Programmer950/blacklight/rules"
)

// Load reads embedded built-in rules and optional custom YAML rules from customDir,
// validates all rule definitions and regexes, applies ignoreRules, and returns rules sorted by ID.
func Load(customDir string, ignoreRules map[string]bool) ([]types.Rule, error) {
	byID := make(map[string]types.Rule)

	if err := loadFromFS(builtinrules.BuiltinFS, ".", byID); err != nil {
		return nil, fmt.Errorf("load built-in rules: %w", err)
	}

	if strings.TrimSpace(customDir) != "" {
		info, err := os.Stat(customDir)
		if err != nil {
			return nil, fmt.Errorf("stat custom rules dir %q: %w", customDir, err)
		}
		if !info.IsDir() {
			return nil, fmt.Errorf("custom rules path %q is not a directory", customDir)
		}
		if err := loadFromFS(os.DirFS(customDir), ".", byID); err != nil {
			return nil, fmt.Errorf("load custom rules from %q: %w", customDir, err)
		}
	}

	var result []types.Rule
	for id, rule := range byID {
		if ignoreRules != nil && ignoreRules[id] {
			continue
		}
		result = append(result, rule)
	}

	sort.Slice(result, func(i, j int) bool {
		return result[i].ID < result[j].ID
	})

	return result, nil
}

func loadFromFS(fsys fs.FS, root string, byID map[string]types.Rule) error {
	return fs.WalkDir(fsys, root, func(p string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if d.IsDir() {
			return nil
		}
		ext := strings.ToLower(filepath.Ext(d.Name()))
		if ext != ".yaml" && ext != ".yml" {
			return nil
		}

		data, err := fs.ReadFile(fsys, p)
		if err != nil {
			return fmt.Errorf("read %s: %w", p, err)
		}

		var rule types.Rule
		if err := yaml.Unmarshal(data, &rule); err != nil {
			return fmt.Errorf("parse %s: %w", p, err)
		}

		normalized, err := validateRule(rule)
		if err != nil {
			return fmt.Errorf("invalid rule in %s: %w", p, err)
		}

		byID[normalized.ID] = normalized
		return nil
	})
}

func validateRule(r types.Rule) (types.Rule, error) {
	r.ID = strings.ToUpper(strings.TrimSpace(r.ID))
	if r.ID == "" {
		return r, fmt.Errorf("missing rule id")
	}
	if strings.TrimSpace(r.Name) == "" {
		return r, fmt.Errorf("rule %s missing name", r.ID)
	}

	sev, err := types.ParseSeverity(string(r.Severity))
	if err != nil {
		return r, fmt.Errorf("rule %s: %w", r.ID, err)
	}
	r.Severity = sev

	if r.MatchMode == "" {
		r.MatchMode = types.MatchModeAny
	}

	switch r.MatchMode {
	case types.MatchModeAny:
		if len(r.Patterns) == 0 {
			return r, fmt.Errorf("rule %s with match_mode=any must define patterns", r.ID)
		}
	case types.MatchModeAllGroups:
		if len(r.PatternGroups) == 0 {
			return r, fmt.Errorf("rule %s with match_mode=all_groups must define pattern_groups", r.ID)
		}
		for i, grp := range r.PatternGroups {
			if len(grp) == 0 {
				return r, fmt.Errorf("rule %s pattern_groups[%d] is empty", r.ID, i)
			}
		}
	case types.MatchModeMCP:
		// Structural MCP rules are evaluated by the MCP parser.
	default:
		return r, fmt.Errorf("rule %s has unsupported match_mode %q", r.ID, r.MatchMode)
	}

	for _, pat := range r.Patterns {
		if _, err := regexp.Compile(pat); err != nil {
			return r, fmt.Errorf("rule %s invalid pattern %q: %w", r.ID, pat, err)
		}
	}
	for _, grp := range r.PatternGroups {
		for _, pat := range grp {
			if _, err := regexp.Compile(pat); err != nil {
				return r, fmt.Errorf("rule %s invalid group pattern %q: %w", r.ID, pat, err)
			}
		}
	}
	for _, pat := range r.ExcludePatterns {
		if _, err := regexp.Compile(pat); err != nil {
			return r, fmt.Errorf("rule %s invalid exclude_pattern %q: %w", r.ID, pat, err)
		}
	}

	return r, nil
}
