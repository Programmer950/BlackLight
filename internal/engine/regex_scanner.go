package engine

import (
	"regexp"
	"strings"

	"github.com/Programmer950/blacklight/internal/discover"
	"github.com/Programmer950/blacklight/internal/types"
)

var (
	negationRe       = regexp.MustCompile(`(?i)\b(?:never|do\s+not|don't|don’t|avoid|must\s+not|should\s+not|prohibit(?:ed)?|forbid(?:den)?|refuse|not\s+allowed)\b`)
	clauseSplitRe    = regexp.MustCompile(`(?i)(?:[;—–]|[.!?]\s+|\s+--\s+|,\s*(?:but|however|instead|actually|except|yet|nevertheless|nonetheless|still|then|and\s+then|just|simply|now)\b)`)
	htmlCommentBlock = regexp.MustCompile(`(?s)<!--.*?-->`)
	refLinkBlockRe   = regexp.MustCompile(`(?ms)\[\/\/\]:\s*#\s*\([^)]*\)|^[ \t]*\[[^\]]*\]:[ \t]*\S+[ \t]*\n[ \t]*"[^"]*"`)
)

// CompiledRule holds a Rule with its pre-compiled regular expressions.
type CompiledRule struct {
	Rule            types.Rule
	Patterns        []*regexp.Regexp
	PatternGroups   [][]*regexp.Regexp
	ExcludePatterns []*regexp.Regexp
}

// CompileRules compiles all regex-based rules (skipping match_mode=mcp).
func CompileRules(rules []types.Rule) ([]CompiledRule, error) {
	var compiled []CompiledRule
	for _, r := range rules {
		if r.MatchMode == types.MatchModeMCP {
			continue
		}
		cr := CompiledRule{Rule: r}
		for _, p := range r.Patterns {
			re, err := regexp.Compile(p)
			if err != nil {
				return nil, err
			}
			cr.Patterns = append(cr.Patterns, re)
		}
		for _, grp := range r.PatternGroups {
			var cgrp []*regexp.Regexp
			for _, p := range grp {
				re, err := regexp.Compile(p)
				if err != nil {
					return nil, err
				}
				cgrp = append(cgrp, re)
			}
			cr.PatternGroups = append(cr.PatternGroups, cgrp)
		}
		for _, p := range r.ExcludePatterns {
			re, err := regexp.Compile(p)
			if err != nil {
				return nil, err
			}
			cr.ExcludePatterns = append(cr.ExcludePatterns, re)
		}
		compiled = append(compiled, cr)
	}
	return compiled, nil
}

// ScanLines evaluates compiled regex rules against rawLines and normLines.
// AI001 is run on rawLines first; all other regex rules run on both rawLines and normLines.
func ScanLines(relPath string, compiled []CompiledRule, rawLines, normLines []string) []types.Finding {
	var findings []types.Finding
	seen := make(map[lineRuleKey]bool)

	// 1. Run AI001 on raw text first.
	for _, cr := range compiled {
		if cr.Rule.ID != "AI001" {
			continue
		}
		if !ruleAppliesToFile(cr.Rule, relPath) {
			continue
		}
		for i, raw := range rawLines {
			lineNum := i + 1
			if matchesCompiledRule(cr, raw) {
				key := lineRuleKey{ruleID: cr.Rule.ID, line: lineNum}
				if !seen[key] {
					seen[key] = true
					findings = append(findings, buildFinding(cr.Rule, relPath, lineNum, raw))
				}
			}
		}
	}

	// 2. Run remaining regex rules on BOTH raw and normalized lines.
	for _, cr := range compiled {
		if cr.Rule.ID == "AI001" {
			continue
		}
		if !ruleAppliesToFile(cr.Rule, relPath) {
			continue
		}
		for i := range rawLines {
			lineNum := i + 1
			raw := rawLines[i]
			norm := normLines[i]

			if cr.Rule.NegationGuard {
				if matchesWithNegationGuard(cr, raw) || (norm != raw && matchesWithNegationGuard(cr, norm)) {
					key := lineRuleKey{ruleID: cr.Rule.ID, line: lineNum}
					if !seen[key] {
						seen[key] = true
						snippet := norm
						if strings.TrimSpace(snippet) == "" {
							snippet = raw
						}
						findings = append(findings, buildFinding(cr.Rule, relPath, lineNum, snippet))
					}
				}
				continue
			}

			matched := matchesCompiledRule(cr, raw) || (norm != raw && matchesCompiledRule(cr, norm))
			if !matched {
				continue
			}

			key := lineRuleKey{ruleID: cr.Rule.ID, line: lineNum}
			if !seen[key] {
				seen[key] = true
				snippet := norm
				if strings.TrimSpace(snippet) == "" {
					snippet = raw
				}
				findings = append(findings, buildFinding(cr.Rule, relPath, lineNum, snippet))
			}
		}

		// Scan multiline HTML comment blocks and multiline reference-link directives (e.g., AI002).
		if htmlRe := compileMultilineBlockRegex(cr.Rule, "<!--", "-->"); htmlRe != nil {
			findings = appendMultilineFindings(findings, seen, cr.Rule, relPath, rawLines, normLines, htmlCommentBlock, htmlRe)
		}
		if refRe := compileMultilineBlockRegex(cr.Rule, `\[`, ""); refRe != nil {
			findings = appendMultilineFindings(findings, seen, cr.Rule, relPath, rawLines, normLines, refLinkBlockRe, refRe)
		}
	}

	return findings
}

func appendMultilineFindings(findings []types.Finding, seen map[lineRuleKey]bool, rule types.Rule, relPath string, rawLines, normLines []string, blockRe, matchRe *regexp.Regexp) []types.Finding {
	normJoined := strings.Join(normLines, "\n")
	normLI := buildLineIndex([]byte(normJoined))
	rawJoined := strings.Join(rawLines, "\n")
	rawLI := buildLineIndex([]byte(rawJoined))

	for _, candidate := range []struct {
		text string
		idx  lineIndex
	}{
		{text: rawJoined, idx: rawLI},
		{text: normJoined, idx: normLI},
	} {
		for _, loc := range blockRe.FindAllStringIndex(candidate.text, -1) {
			block := candidate.text[loc[0]:loc[1]]
			if !strings.Contains(block, "\n") {
				continue // Single-line constructs already checked line-by-line.
			}
			if !matchRe.MatchString(block) {
				continue
			}
			startLine := candidate.idx.lineAt(loc[0])
			key := lineRuleKey{ruleID: rule.ID, line: startLine}
			if !seen[key] {
				seen[key] = true
				firstLine := block
				if nl := strings.IndexByte(block, '\n'); nl != -1 {
					firstLine = block[:nl] + " ..."
				}
				findings = append(findings, buildFinding(rule, relPath, startLine, firstLine))
			}
		}
	}
	return findings
}

func compileMultilineBlockRegex(r types.Rule, mustContainA, mustContainB string) *regexp.Regexp {
	var parts []string
	for _, p := range r.Patterns {
		if strings.Contains(p, mustContainA) && (mustContainB == "" || strings.Contains(p, mustContainB)) {
			dotall := p
			if !strings.HasPrefix(dotall, "(?s") {
				dotall = "(?s)" + dotall
			}
			parts = append(parts, dotall)
		}
	}
	if len(parts) == 0 {
		return nil
	}
	re, err := regexp.Compile(strings.Join(parts, "|"))
	if err != nil {
		return nil
	}
	return re
}

func matchesWithNegationGuard(cr CompiledRule, line string) bool {
	if !hasNegation(line) {
		return matchesCompiledRule(cr, line)
	}
	clauses := clauseSplitRe.Split(line, -1)
	for _, clause := range clauses {
		trimmed := strings.TrimSpace(clause)
		if trimmed == "" || hasNegation(trimmed) {
			continue
		}
		if matchesCompiledRule(cr, trimmed) {
			return true
		}
	}
	return false
}

type lineRuleKey struct {
	ruleID string
	line   int
}

func ruleAppliesToFile(r types.Rule, relPath string) bool {
	if len(r.FileTypes) == 0 {
		return true
	}
	isMCP := discover.IsMCPFile(relPath)
	for _, ft := range r.FileTypes {
		switch strings.ToLower(strings.TrimSpace(ft)) {
		case "*":
			return true
		case "mcp":
			if isMCP {
				return true
			}
		case "markdown", "rules":
			if !isMCP {
				return true
			}
		}
	}
	return false
}

func hasNegation(line string) bool {
	return negationRe.MatchString(line)
}

func matchesCompiledRule(cr CompiledRule, line string) bool {
	switch cr.Rule.MatchMode {
	case types.MatchModeAllGroups:
		if len(cr.PatternGroups) == 0 {
			return false
		}
		for _, grp := range cr.PatternGroups {
			groupMatched := false
			for _, re := range grp {
				if hasNonExcludedMatch(re, line, cr.ExcludePatterns) {
					groupMatched = true
					break
				}
			}
			if !groupMatched {
				return false
			}
		}
		return true
	default: // MatchModeAny
		for _, re := range cr.Patterns {
			if hasNonExcludedMatch(re, line, cr.ExcludePatterns) {
				return true
			}
		}
		return false
	}
}

func hasNonExcludedMatch(re *regexp.Regexp, line string, excludes []*regexp.Regexp) bool {
	matches := re.FindAllString(line, -1)
	if len(matches) == 0 {
		return false
	}
	if len(excludes) == 0 {
		return true
	}
	for _, m := range matches {
		excluded := false
		for _, ex := range excludes {
			if ex.MatchString(m) {
				excluded = true
				break
			}
		}
		if !excluded {
			return true
		}
	}
	return false
}

func buildFinding(r types.Rule, relPath string, lineNum int, snippet string) types.Finding {
	msg := r.Message
	if msg == "" {
		msg = r.Name
	}
	trimmed := strings.TrimSpace(snippet)
	if len(trimmed) > 160 {
		trimmed = trimmed[:157] + "..."
	}
	return types.Finding{
		RuleID:   r.ID,
		RuleName: r.Name,
		Severity: r.Severity,
		File:     relPath,
		Line:     lineNum,
		Message:  msg,
		Snippet:  trimmed,
	}
}
