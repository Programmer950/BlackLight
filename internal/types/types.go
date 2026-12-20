package types

import (
	"fmt"
	"strings"
)

// Severity represents the severity level of a rule or finding.
type Severity string

const (
	SeverityWarning Severity = "warning"
	SeverityError   Severity = "error"
)

// ParseSeverity validates and normalizes a severity string.
func ParseSeverity(s string) (Severity, error) {
	switch strings.ToLower(strings.TrimSpace(s)) {
	case string(SeverityWarning):
		return SeverityWarning, nil
	case string(SeverityError):
		return SeverityError, nil
	default:
		return "", fmt.Errorf("invalid severity %q: must be \"warning\" or \"error\"", s)
	}
}

// Rank returns a numeric ordering for severity comparison.
func (s Severity) Rank() int {
	switch s {
	case SeverityError:
		return 2
	case SeverityWarning:
		return 1
	default:
		return 0
	}
}

// MeetsThreshold reports whether s is at least as severe as threshold.
func (s Severity) MeetsThreshold(threshold Severity) bool {
	return s.Rank() >= threshold.Rank()
}

// Format represents a supported output format.
type Format string

const (
	FormatGitHub Format = "github"
	FormatCLI    Format = "cli"
	FormatJSON   Format = "json"
	FormatSARIF  Format = "sarif"
)

// ParseFormat validates and normalizes an output format string.
func ParseFormat(s string) (Format, error) {
	switch strings.ToLower(strings.TrimSpace(s)) {
	case string(FormatGitHub):
		return FormatGitHub, nil
	case string(FormatCLI):
		return FormatCLI, nil
	case string(FormatJSON):
		return FormatJSON, nil
	case string(FormatSARIF):
		return FormatSARIF, nil
	default:
		return "", fmt.Errorf("invalid format %q: must be one of \"github\", \"cli\", \"json\", \"sarif\"", s)
	}
}

// MatchMode defines how a rule evaluates a target file.
type MatchMode string

const (
	MatchModeAny       MatchMode = "any"
	MatchModeAllGroups MatchMode = "all_groups"
	MatchModeMCP       MatchMode = "mcp"
)

// Rule defines a single security detection rule loaded from YAML.
type Rule struct {
	ID            string     `yaml:"id"`
	Name          string     `yaml:"name"`
	Description   string     `yaml:"description"`
	Severity      Severity   `yaml:"severity"`
	Category      string     `yaml:"category"`
	FileTypes     []string   `yaml:"file_types"`
	MatchMode     MatchMode  `yaml:"match_mode"`
	Patterns        []string   `yaml:"patterns"`
	PatternGroups   [][]string `yaml:"pattern_groups"`
	ExcludePatterns []string   `yaml:"exclude_patterns"`
	NegationGuard   bool       `yaml:"negation_guard"`
	Message       string     `yaml:"message"`
	Remediation   string     `yaml:"remediation"`
}

// Finding represents a single rule violation detected in a scanned file.
type Finding struct {
	RuleID            string   `json:"rule_id"`
	RuleName          string   `json:"rule_name"`
	Severity          Severity `json:"severity"`
	File              string   `json:"file"`
	Line              int      `json:"line"`
	Column            int      `json:"column,omitempty"`
	Message           string   `json:"message"`
	Snippet           string   `json:"snippet,omitempty"`
	Suppressed        bool     `json:"suppressed"`
	SuppressionReason string   `json:"suppression_reason,omitempty"`
}

// Config holds CLI configuration options for a scan run.
type Config struct {
	Path              string
	SeverityThreshold Severity
	CustomRulesDir    string
	IgnoreRules       map[string]bool
	Format            Format
}

// ScanResult aggregates all findings and metadata produced by a scan.
type ScanResult struct {
	ScannedFiles       []string  `json:"scanned_files"`
	Findings           []Finding `json:"findings"`
	SuppressedFindings []Finding `json:"suppressed_findings,omitempty"`
	SuppressedCount    int       `json:"suppressed_count"`
}

// HasBlockingFindings reports whether any unsuppressed finding meets or exceeds threshold.
func (r ScanResult) HasBlockingFindings(threshold Severity) bool {
	for _, f := range r.Findings {
		if !f.Suppressed && f.Severity.MeetsThreshold(threshold) {
			return true
		}
	}
	return false
}
