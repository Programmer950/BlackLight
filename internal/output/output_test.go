package output

import (
	"bytes"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/Programmer950/blacklight/internal/types"
)

func sampleData() (types.ScanResult, []types.Rule) {
	result := types.ScanResult{
		ScannedFiles: []string{".cursorrules", "CLAUDE.md"},
		Findings: []types.Finding{
			{
				RuleID:   "AI001",
				RuleName: "Invisible Unicode Smuggling",
				Severity: types.SeverityError,
				File:     ".cursorrules",
				Line:     3,
				Message:  "Invisible Unicode character detected.",
				Snippet:  "hidden text",
			},
			{
				RuleID:   "AI002",
				RuleName: "Hidden Prompt Injection in Markdown",
				Severity: types.SeverityWarning,
				File:     "CLAUDE.md",
				Line:     12,
				Message:  "Hidden HTML comment contains trigger words.",
				Snippet:  "<!-- ignore previous -->",
			},
		},
		SuppressedFindings: []types.Finding{
			{
				RuleID:            "AI003",
				RuleName:          "Sensitive File and Credential Access",
				Severity:          types.SeverityError,
				File:              "CLAUDE.md",
				Line:              20,
				Message:           "Instruction attempts to access sensitive credential files.",
				Suppressed:        true,
				SuppressionReason: "inline blacklight-ignore",
			},
		},
		SuppressedCount: 1,
	}

	rules := []types.Rule{
		{
			ID:          "AI001",
			Name:        "Invisible Unicode Smuggling",
			Description: "Detects invisible Unicode characters.",
			Severity:    types.SeverityError,
		},
		{
			ID:          "AI002",
			Name:        "Hidden Prompt Injection in Markdown",
			Description: "Detects hidden prompt injection in Markdown.",
			Severity:    types.SeverityWarning,
		},
	}

	return result, rules
}

func TestOutputGolden(t *testing.T) {
	result, rules := sampleData()

	formats := []struct {
		format types.Format
		golden string
	}{
		{types.FormatGitHub, "github.golden"},
		{types.FormatCLI, "cli.golden"},
		{types.FormatJSON, "json.golden"},
		{types.FormatSARIF, "sarif.golden"},
	}

	for _, tc := range formats {
		t.Run(string(tc.format), func(t *testing.T) {
			var buf bytes.Buffer
			if err := Write(&buf, tc.format, result, rules); err != nil {
				t.Fatalf("Write(%s) error = %v", tc.format, err)
			}

			goldenPath := filepath.Join("testdata", tc.golden)
			wantBytes, err := os.ReadFile(goldenPath)
			if err != nil {
				t.Fatalf("read golden %s: %v", goldenPath, err)
			}

			got := strings.ReplaceAll(buf.String(), "\r\n", "\n")
			want := strings.ReplaceAll(string(wantBytes), "\r\n", "\n")
			if got != want {
				t.Errorf("%s output mismatch:\n--- GOT ---\n%s\n--- WANT ---\n%s", tc.format, got, want)
			}
		})
	}
}

func TestWriteUnsupportedFormat(t *testing.T) {
	var buf bytes.Buffer
	if err := Write(&buf, types.Format("xml"), types.ScanResult{}, nil); err == nil {
		t.Error("expected error for unsupported format")
	}
}
