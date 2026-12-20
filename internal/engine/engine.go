package engine

import (
	"fmt"
	"os"
	"sort"

	"github.com/Programmer950/blacklight/internal/discover"
	"github.com/Programmer950/blacklight/internal/types"
)

// Scan runs all active rules against the discovered target files and returns
// a deterministic ScanResult with inline suppressions applied.
func Scan(targets []discover.TargetFile, rules []types.Rule) (types.ScanResult, error) {
	compiled, err := CompileRules(rules)
	if err != nil {
		return types.ScanResult{}, fmt.Errorf("compile rules: %w", err)
	}

	mcpRules := make(map[string]types.Rule)
	for _, r := range rules {
		if r.MatchMode == types.MatchModeMCP {
			mcpRules[r.ID] = r
		}
	}

	result := types.ScanResult{
		ScannedFiles: make([]string, 0, len(targets)),
	}

	for _, target := range targets {
		result.ScannedFiles = append(result.ScannedFiles, target.RelPath)

		data, err := os.ReadFile(target.AbsPath)
		if err != nil {
			return types.ScanResult{}, fmt.Errorf("read %s: %w", target.RelPath, err)
		}

		rawLines := SplitLines(string(data))
		normLines := make([]string, len(rawLines))
		for i, l := range rawLines {
			normLines[i] = NormalizeLine(l)
		}

		supIdx := ParseSuppressions(rawLines)

		fileFindings := ScanLines(target.RelPath, compiled, rawLines, normLines)

		if discover.IsMCPFile(target.RelPath) && len(mcpRules) > 0 {
			mcpFindings, err := ScanMCP(target.RelPath, data, mcpRules)
			if err != nil {
				return types.ScanResult{}, fmt.Errorf("scan mcp %s: %w", target.RelPath, err)
			}
			fileFindings = append(fileFindings, mcpFindings...)
		}

		for _, f := range fileFindings {
			if supIdx.IsSuppressed(f.Line, f.RuleID) {
				f.Suppressed = true
				f.SuppressionReason = "inline blacklight-ignore"
				result.SuppressedFindings = append(result.SuppressedFindings, f)
				result.SuppressedCount++
			} else {
				result.Findings = append(result.Findings, f)
			}
		}
	}

	sortFindings(result.Findings)
	sortFindings(result.SuppressedFindings)

	return result, nil
}

func sortFindings(findings []types.Finding) {
	sort.Slice(findings, func(i, j int) bool {
		if findings[i].File != findings[j].File {
			return findings[i].File < findings[j].File
		}
		if findings[i].Line != findings[j].Line {
			return findings[i].Line < findings[j].Line
		}
		return findings[i].RuleID < findings[j].RuleID
	})
}
