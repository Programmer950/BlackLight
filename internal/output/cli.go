package output

import (
	"fmt"
	"io"
	"strings"

	"github.com/Programmer950/blacklight/internal/types"
)

func writeCLI(w io.Writer, result types.ScanResult) error {
	for _, f := range result.Findings {
		if f.Suppressed {
			continue
		}
		sev := strings.ToUpper(string(f.Severity))
		if _, err := fmt.Fprintf(w, "%s [%s] %s:%d - %s\n", sev, f.RuleID, f.File, f.Line, f.Message); err != nil {
			return err
		}
		if f.Snippet != "" {
			if _, err := fmt.Fprintf(w, "  > %s\n", f.Snippet); err != nil {
				return err
			}
		}
	}

	errCount, warnCount := countSeverities(result.Findings)
	if len(result.Findings) > 0 {
		if _, err := fmt.Fprintln(w, ""); err != nil {
			return err
		}
	}

	if _, err := fmt.Fprintf(w, "Summary: %d file(s) scanned, %d error(s), %d warning(s)", len(result.ScannedFiles), errCount, warnCount); err != nil {
		return err
	}
	if result.SuppressedCount > 0 {
		if _, err := fmt.Fprintf(w, ", %d suppressed", result.SuppressedCount); err != nil {
			return err
		}
	}
	if _, err := fmt.Fprintln(w, "."); err != nil {
		return err
	}

	if result.SuppressedCount > 0 {
		if _, err := fmt.Fprintf(w, "Notice: %d finding(s) suppressed via inline blacklight-ignore comments.\n", result.SuppressedCount); err != nil {
			return err
		}
	}
	return nil
}
