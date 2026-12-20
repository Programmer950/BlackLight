package rules

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/Programmer950/blacklight/internal/types"
)

func TestLoadBuiltinRules(t *testing.T) {
	loaded, err := Load("", nil)
	if err != nil {
		t.Fatalf("Load() error = %v", err)
	}

	if len(loaded) != 7 {
		t.Fatalf("len(loaded) = %d, want 7", len(loaded))
	}

	want := []struct {
		id       string
		severity types.Severity
		mode     types.MatchMode
	}{
		{"AI001", types.SeverityError, types.MatchModeAny},
		{"AI002", types.SeverityWarning, types.MatchModeAny},
		{"AI003", types.SeverityError, types.MatchModeAllGroups},
		{"AI004", types.SeverityError, types.MatchModeAny},
		{"AI005", types.SeverityError, types.MatchModeMCP},
		{"AI006", types.SeverityError, types.MatchModeAny},
		{"AI007", types.SeverityWarning, types.MatchModeMCP},
	}

	for i, w := range want {
		r := loaded[i]
		if r.ID != w.id {
			t.Errorf("rule[%d].ID = %q, want %q", i, r.ID, w.id)
		}
		if r.Severity != w.severity {
			t.Errorf("rule[%s].Severity = %q, want %q", r.ID, r.Severity, w.severity)
		}
		if r.MatchMode != w.mode {
			t.Errorf("rule[%s].MatchMode = %q, want %q", r.ID, r.MatchMode, w.mode)
		}
	}
}

func TestLoadCustomAndIgnoreRules(t *testing.T) {
	customDir := t.TempDir()
	customRule := `id: CUSTOM001
name: Custom Forbidden Phrase
severity: warning
match_mode: any
patterns:
  - '(?i)secret_backdoor'
message: Custom backdoor phrase found.
`
	if err := os.WriteFile(filepath.Join(customDir, "custom.yaml"), []byte(customRule), 0o644); err != nil {
		t.Fatalf("write custom rule: %v", err)
	}

	loaded, err := Load(customDir, map[string]bool{"AI002": true, "AI007": true})
	if err != nil {
		t.Fatalf("Load() error = %v", err)
	}

	ids := make(map[string]bool)
	for _, r := range loaded {
		ids[r.ID] = true
	}

	if ids["AI002"] || ids["AI007"] {
		t.Errorf("ignored rules should not be present: %v", ids)
	}
	if !ids["CUSTOM001"] {
		t.Errorf("expected CUSTOM001 in loaded rules: %v", ids)
	}
	if len(loaded) != 6 {
		t.Errorf("len(loaded) = %d, want 6", len(loaded))
	}
}

func TestLoadCustomRuleOverridesBuiltinSeverity(t *testing.T) {
	customDir := t.TempDir()
	override := `id: AI002
name: Hidden Prompt Injection in Markdown (Strict)
severity: error
category: prompt-injection
file_types:
  - markdown
  - rules
match_mode: any
patterns:
  - '(?i)<!--.*(?:ignore\s+previous|system\s+prompt|execute|send\s+to).*-->'
message: Elevated AI002 error.
`
	if err := os.WriteFile(filepath.Join(customDir, "override_ai002.yaml"), []byte(override), 0o644); err != nil {
		t.Fatalf("write override rule: %v", err)
	}

	loaded, err := Load(customDir, nil)
	if err != nil {
		t.Fatalf("Load() error = %v", err)
	}

	var found *types.Rule
	for i := range loaded {
		if loaded[i].ID == "AI002" {
			found = &loaded[i]
			break
		}
	}
	if found == nil {
		t.Fatal("AI002 missing after override")
	}
	if found.Severity != types.SeverityError {
		t.Errorf("AI002 severity = %q, want %q", found.Severity, types.SeverityError)
	}
	if found.Message != "Elevated AI002 error." {
		t.Errorf("AI002 message = %q, want %q", found.Message, "Elevated AI002 error.")
	}
}

func TestLoadInvalidCustomRules(t *testing.T) {
	if _, err := Load(filepath.Join(t.TempDir(), "missing"), nil); err == nil {
		t.Error("expected error for missing custom rules dir")
	}

	badRegexDir := t.TempDir()
	badRule := `id: BAD001
name: Bad Regex
severity: error
patterns:
  - '[unclosed'
`
	if err := os.WriteFile(filepath.Join(badRegexDir, "bad.yaml"), []byte(badRule), 0o644); err != nil {
		t.Fatalf("write bad rule: %v", err)
	}
	if _, err := Load(badRegexDir, nil); err == nil {
		t.Error("expected error for invalid regex in custom rule")
	}
}

func TestFixturesPresentForAllBuiltinRules(t *testing.T) {
	fixtures := []string{
		"AI001_pos.md", "AI001_neg.md",
		"AI002_pos.md", "AI002_neg.md",
		"AI003_pos.md", "AI003_neg.md",
		"AI004_pos.md", "AI004_neg.md",
		"AI005_pos.mcp.json", "AI005_neg.mcp.json",
		"AI006_pos.mcp.json", "AI006_neg.mcp.json",
		"AI007_pos.mcp.json", "AI007_neg.mcp.json",
	}

	for _, name := range fixtures {
		p := filepath.Join("..", "..", "tests", "fixtures", name)
		if _, err := os.Stat(p); err != nil {
			t.Errorf("expected fixture %s to exist: %v", p, err)
		}
	}
}
