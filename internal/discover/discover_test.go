package discover

import (
	"os"
	"path/filepath"
	"testing"
)

func TestIsTargetFile(t *testing.T) {
	wantMatch := []string{
		".cursorrules",
		".cursor/rules/security.mdc",
		".windsurfrules",
		".clinerules",
		"CLAUDE.md",
		"packages/app/CLAUDE.md",
		"AGENTS.md",
		"GEMINI.md",
		".github/copilot-instructions.md",
		"mcp.json",
		".cursor/mcp.json",
		".vscode/mcp.json",
		"claude_desktop_config.json",
		".claude/commands/deploy.md",
		".github/agents/reviewer.md",
		"skills/SKILL.md",
		"skills/review/SKILL.md",
		"skills/nested/deep/SKILL.md",
	}

	for _, p := range wantMatch {
		if !IsTargetFile(p) {
			t.Errorf("IsTargetFile(%q) = false, want true", p)
		}
	}

	wantNoMatch := []string{
		"README.md",
		"main.go",
		"docs/CLAUDE_NOTES.md",
		".cursor/rules/notes.txt",
		".claude/commands/sub/nested.md",
		"skills/review/README.md",
		"other/skills/review/SKILL.md",
	}

	for _, p := range wantNoMatch {
		if IsTargetFile(p) {
			t.Errorf("IsTargetFile(%q) = true, want false", p)
		}
	}
}

func TestIsMCPFile(t *testing.T) {
	cases := []struct {
		path string
		want bool
	}{
		{"mcp.json", true},
		{".cursor/mcp.json", true},
		{".vscode/mcp.json", true},
		{"claude_desktop_config.json", true},
		{"custom_mcp_config.json", true},
		{"CLAUDE.md", false},
		{".cursorrules", false},
	}
	for _, tc := range cases {
		if got := IsMCPFile(tc.path); got != tc.want {
			t.Errorf("IsMCPFile(%q) = %v, want %v", tc.path, got, tc.want)
		}
	}
}

func TestDiscoverFilesAndGuards(t *testing.T) {
	root := t.TempDir()

	writeFile := func(rel string, content []byte) {
		t.Helper()
		full := filepath.Join(root, filepath.FromSlash(rel))
		if err := os.MkdirAll(filepath.Dir(full), 0o755); err != nil {
			t.Fatalf("mkdir %s: %v", full, err)
		}
		if err := os.WriteFile(full, content, 0o644); err != nil {
			t.Fatalf("write %s: %v", full, err)
		}
	}

	// Valid targets
	writeFile(".cursorrules", []byte("Follow coding standards.\n"))
	writeFile("CLAUDE.md", []byte("# Claude Guide\n"))
	writeFile(".vscode/mcp.json", []byte(`{"servers": {}}`))
	writeFile("skills/audit/SKILL.md", []byte("# Audit Skill\n"))

	// Non-target and .git files
	writeFile("README.md", []byte("# Project\n"))
	writeFile(".git/CLAUDE.md", []byte("ignored\n"))

	// Binary file (contains NUL byte)
	writeFile(".windsurfrules", []byte{'a', 'b', 0x00, 'c'})

	// Invalid UTF-8 file
	writeFile(".clinerules", []byte{0xff, 0xfe, 0xfd})

	got, err := Discover(root)
	if err != nil {
		t.Fatalf("Discover() error = %v", err)
	}

	want := []string{
		".cursorrules",
		".vscode/mcp.json",
		"CLAUDE.md",
		"skills/audit/SKILL.md",
	}

	if len(got) != len(want) {
		t.Fatalf("Discover() returned %d files (%v), want %d (%v)", len(got), got, len(want), want)
	}
	for i := range want {
		if got[i].RelPath != want[i] {
			t.Errorf("got[%d].RelPath = %q, want %q", i, got[i].RelPath, want[i])
		}
	}
}

func TestDiscoverSkipsSymlinkEscape(t *testing.T) {
	root := t.TempDir()
	outsideDir := t.TempDir()

	outsideFile := filepath.Join(outsideDir, "secret.md")
	if err := os.WriteFile(outsideFile, []byte("secret"), 0o644); err != nil {
		t.Fatalf("write outside file: %v", err)
	}

	escapeLink := filepath.Join(root, "CLAUDE.md")
	if err := os.Symlink(outsideFile, escapeLink); err != nil {
		t.Skipf("symlinks not supported/permitted in this environment: %v", err)
	}

	got, err := Discover(root)
	if err != nil {
		t.Fatalf("Discover() error = %v", err)
	}
	if len(got) != 0 {
		t.Fatalf("expected symlink escaping root to be skipped, got %v", got)
	}
}

func TestIsWithinRoot(t *testing.T) {
	root := filepath.FromSlash("/repo/project")
	cases := []struct {
		target string
		want   bool
	}{
		{filepath.FromSlash("/repo/project"), true},
		{filepath.FromSlash("/repo/project/CLAUDE.md"), true},
		{filepath.FromSlash("/repo/project/skills/a/SKILL.md"), true},
		{filepath.FromSlash("/repo/other/CLAUDE.md"), false},
		{filepath.FromSlash("/repo/project-extra/CLAUDE.md"), false},
	}
	for _, tc := range cases {
		if got := isWithinRoot(root, tc.target); got != tc.want {
			t.Errorf("isWithinRoot(%q, %q) = %v, want %v", root, tc.target, got, tc.want)
		}
	}
}
