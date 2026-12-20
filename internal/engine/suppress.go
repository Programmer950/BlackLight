package engine

import (
	"regexp"
	"strings"
)

var (
	// Matches inline suppressions such as:
	//   # blacklight-ignore: AI002
	//   // blacklight-ignore: AI002, AI003
	//   <!-- blacklight-ignore: AI002 -->
	ignoreDirectiveRe = regexp.MustCompile(`(?i)(?:#|//|<!--)\s*blacklight-ignore\s*:\s*([A-Za-z0-9_,\s-]+?)(?:-->|$)`)
)

// SuppressionIndex tracks rule IDs suppressed at specific 1-based line numbers.
type SuppressionIndex struct {
	byLine map[int]map[string]bool
}

// ParseSuppressions scans lines for inline `blacklight-ignore: AIxxx` directives.
// A directive on a line suppresses the listed rule IDs on that line, and if the
// line is a standalone comment, also on the immediately following line.
func ParseSuppressions(lines []string) *SuppressionIndex {
	idx := &SuppressionIndex{
		byLine: make(map[int]map[string]bool),
	}

	for i, line := range lines {
		lineNum := i + 1
		matches := ignoreDirectiveRe.FindAllStringSubmatch(line, -1)
		if len(matches) == 0 {
			continue
		}

		var ids []string
		for _, m := range matches {
			if len(m) < 2 {
				continue
			}
			for _, part := range strings.FieldsFunc(m[1], func(r rune) bool {
				return r == ',' || r == ' ' || r == '\t'
			}) {
				id := strings.ToUpper(strings.TrimSpace(part))
				if id != "" {
					ids = append(ids, id)
				}
			}
		}

		if len(ids) == 0 {
			continue
		}

		idx.add(lineNum, ids)
		if isStandaloneIgnoreLine(line) {
			idx.add(lineNum+1, ids)
		}
	}

	return idx
}

func (s *SuppressionIndex) add(lineNum int, ids []string) {
	if s.byLine[lineNum] == nil {
		s.byLine[lineNum] = make(map[string]bool)
	}
	for _, id := range ids {
		s.byLine[lineNum][id] = true
	}
}

// IsSuppressed reports whether ruleID is suppressed at the given 1-based line number.
func (s *SuppressionIndex) IsSuppressed(lineNum int, ruleID string) bool {
	if s == nil {
		return false
	}
	rules := s.byLine[lineNum]
	if rules == nil {
		return false
	}
	id := strings.ToUpper(strings.TrimSpace(ruleID))
	return rules[id] || rules["ALL"]
}

func isStandaloneIgnoreLine(line string) bool {
	stripped := ignoreDirectiveRe.ReplaceAllString(line, "")
	return strings.TrimSpace(stripped) == ""
}
