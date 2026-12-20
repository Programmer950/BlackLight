package engine

import (
	"encoding/json"
	"net/url"
	"path"
	"regexp"
	"sort"
	"strconv"
	"strings"

	"github.com/tailscale/hujson"

	"github.com/Programmer950/blacklight/internal/types"
)

var (
	windowsDriveRootRe = regexp.MustCompile(`^[A-Za-z]:[/\\]?$`)
	hujsonLineRe       = regexp.MustCompile(`line (\d+)`)
)

// ScanMCP parses a JSONC MCP configuration file using hujson and evaluates
// structural MCP rules (AI005, AI007) while preserving exact 1-based line numbers.
func ScanMCP(relPath string, data []byte, activeRules map[string]types.Rule) ([]types.Finding, error) {
	cleaned := StripUTF8BOMBytes(data)
	val, err := hujson.Parse(cleaned)
	if err != nil {
		line := 1
		if m := hujsonLineRe.FindStringSubmatch(err.Error()); len(m) == 2 {
			if n, convErr := strconv.Atoi(m[1]); convErr == nil && n > 0 {
				line = n
			}
		}
		return []types.Finding{{
			RuleID:   "MCP_PARSE",
			RuleName: "Malformed MCP Configuration",
			Severity: types.SeverityWarning,
			File:     relPath,
			Line:     line,
			Message:  "Failed to parse MCP JSONC configuration: " + err.Error(),
		}}, nil
	}

	rootObj, ok := val.Value.(*hujson.Object)
	if !ok {
		return nil, nil
	}

	lines := buildLineIndex(cleaned)
	var findings []types.Finding

	ai005, hasAI005 := activeRules["AI005"]
	ai007, hasAI007 := activeRules["AI007"]
	if !hasAI005 && !hasAI007 {
		return nil, nil
	}

	for _, topMember := range rootObj.Members {
		sectionName, ok := unquoteString(topMember.Name)
		if !ok {
			continue
		}
		if sectionName != "mcpServers" && sectionName != "servers" {
			continue
		}

		serversObj, ok := topMember.Value.Value.(*hujson.Object)
		if !ok {
			continue
		}

		for _, srvMember := range serversObj.Members {
			srvName, _ := unquoteString(srvMember.Name)
			srvObj, ok := srvMember.Value.Value.(*hujson.Object)
			if !ok {
				continue
			}

			var command string
			var args []hujsonString
			var urlVal *hujsonString

			for _, field := range srvObj.Members {
				key, ok := unquoteString(field.Name)
				if !ok {
					continue
				}

				switch key {
				case "command":
					if s, ok := unquoteString(field.Value); ok {
						command = s
					}
				case "args":
					if arr, ok := field.Value.Value.(*hujson.Array); ok {
						for _, elem := range arr.Elements {
							if s, ok := unquoteString(elem); ok {
								args = append(args, hujsonString{
									value: s,
									line:  lines.lineAt(elem.StartOffset),
								})
							}
						}
					}
				case "url", "serverUrl", "endpoint":
					if s, ok := unquoteString(field.Value); ok {
						urlVal = &hujsonString{
							value: s,
							line:  lines.lineAt(field.Value.StartOffset),
						}
					}
				case "autoApprove", "alwaysAllow":
					if hasAI005 && isUnrestrictedAutoApprove(field.Value) {
						findings = append(findings, types.Finding{
							RuleID:   ai005.ID,
							RuleName: ai005.Name,
							Severity: ai005.Severity,
							File:     relPath,
							Line:     lines.lineAt(field.Value.StartOffset),
							Message:  "MCP server \"" + srvName + "\" enables unrestricted auto-approve.",
							Snippet:  key,
						})
					}
				}
			}

			if hasAI005 {
				for _, arg := range args {
					if isOverPrivilegedMount(arg.value) {
						findings = append(findings, types.Finding{
							RuleID:   ai005.ID,
							RuleName: ai005.Name,
							Severity: ai005.Severity,
							File:     relPath,
							Line:     arg.line,
							Message:  "MCP server \"" + srvName + "\" mounts over-privileged path \"" + arg.value + "\".",
							Snippet:  arg.value,
						})
					}
				}
			}

			if hasAI007 {
				if pkg, line, unpinned := findUnpinnedMCPPackage(command, args); unpinned {
					findings = append(findings, types.Finding{
						RuleID:   ai007.ID,
						RuleName: ai007.Name,
						Severity: ai007.Severity,
						File:     relPath,
						Line:     line,
						Message:  "MCP server \"" + srvName + "\" executes unpinned package \"" + pkg + "\".",
						Snippet:  pkg,
					})
				}

				if urlVal != nil && isInsecureRemoteHTTP(urlVal.value) {
					findings = append(findings, types.Finding{
						RuleID:   ai007.ID,
						RuleName: ai007.Name,
						Severity: ai007.Severity,
						File:     relPath,
						Line:     urlVal.line,
						Message:  "MCP server \"" + srvName + "\" uses plaintext http:// remote endpoint.",
						Snippet:  urlVal.value,
					})
				}
			}
		}
	}

	sortFindings(findings)
	return findings, nil
}

type hujsonString struct {
	value string
	line  int
}

type lineIndex struct {
	starts []int
}

func buildLineIndex(data []byte) lineIndex {
	starts := []int{0}
	for i, b := range data {
		if b == '\n' {
			starts = append(starts, i+1)
		}
	}
	return lineIndex{starts: starts}
}

func (li lineIndex) lineAt(offset int) int {
	if offset < 0 {
		return 1
	}
	idx := sort.Search(len(li.starts), func(i int) bool {
		return li.starts[i] > offset
	})
	if idx == 0 {
		return 1
	}
	return idx
}

func unquoteString(v hujson.Value) (string, bool) {
	lit, ok := v.Value.(hujson.Literal)
	if !ok {
		return "", false
	}
	var s string
	if err := json.Unmarshal(lit, &s); err != nil {
		return "", false
	}
	return s, true
}

func isUnrestrictedAutoApprove(v hujson.Value) bool {
	if lit, ok := v.Value.(hujson.Literal); ok {
		var b bool
		if err := json.Unmarshal(lit, &b); err == nil {
			return b
		}
	}
	if arr, ok := v.Value.(*hujson.Array); ok {
		for _, elem := range arr.Elements {
			if s, ok := unquoteString(elem); ok && strings.TrimSpace(s) == "*" {
				return true
			}
		}
	}
	return false
}

func isOverPrivilegedMount(arg string) bool {
	trimmed := strings.TrimSpace(arg)
	switch trimmed {
	case "/", "~", "~/", `~\`:
		return true
	}
	switch strings.ToLower(trimmed) {
	case "$home", "$home/", `$home\`,
		"${home}", "${home}/", `${home}\`,
		"%userprofile%", "%userprofile%/", `%userprofile%\`,
		"%home%", "%home%/", `%home%\`,
		"$env:home", "$env:home/", `$env:home\`,
		"$env:userprofile", "$env:userprofile/", `$env:userprofile\`:
		return true
	}
	return windowsDriveRootRe.MatchString(trimmed)
}

func findUnpinnedMCPPackage(command string, args []hujsonString) (string, int, bool) {
	base := strings.ToLower(path.Base(strings.ReplaceAll(strings.TrimSpace(command), "\\", "/")))
	base = strings.TrimSuffix(base, ".exe")
	base = strings.TrimSuffix(base, ".cmd")

	switch base {
	case "npx":
		hasYes := false
		var pkg *hujsonString
		for i := range args {
			a := strings.TrimSpace(args[i].value)
			if a == "-y" || a == "--yes" {
				hasYes = true
				continue
			}
			if strings.HasPrefix(a, "-") {
				continue
			}
			if pkg == nil {
				pkg = &args[i]
			}
		}
		if hasYes && pkg != nil && !hasVersionPin(pkg.value) {
			return pkg.value, pkg.line, true
		}
	case "uvx":
		for i := range args {
			a := strings.TrimSpace(args[i].value)
			if strings.HasPrefix(a, "-") {
				continue
			}
			if !hasVersionPin(a) && !strings.Contains(a, "==") {
				return a, args[i].line, true
			}
			break
		}
	}
	return "", 0, false
}

func hasVersionPin(pkg string) bool {
	// Scoped npm packages begin with '@' (e.g. @scope/pkg); a version pin
	// requires a second '@' after index 0 (e.g. @scope/pkg@1.2.3).
	idx := strings.LastIndex(pkg, "@")
	if idx <= 0 || idx >= len(pkg)-1 {
		return false
	}
	tag := strings.ToLower(strings.TrimSpace(pkg[idx+1:]))
	if tag == "latest" || tag == "next" || tag == "canary" {
		return false
	}
	return true
}

func isInsecureRemoteHTTP(rawURL string) bool {
	u, err := url.Parse(strings.TrimSpace(rawURL))
	if err != nil {
		return false
	}
	if !strings.EqualFold(u.Scheme, "http") {
		return false
	}
	host := strings.ToLower(u.Hostname())
	switch host {
	case "", "localhost", "127.0.0.1", "0.0.0.0", "::1":
		return false
	default:
		return true
	}
}
