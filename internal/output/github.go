package output

import (
	"fmt"
	"io"
	"strings"

	"github.com/Programmer950/blacklight/internal/types"
)

func writeGitHub(w io.Writer, result types.ScanResult) error {
	for _, f := range result.Findings {
		if f.Suppressed {
			continue
		}
		level := "warning"
		if f.Severity == types.SeverityError {
			level = "error"
		}
		msg := escapeGitHubData(fmt.Sprintf("[%s] %s", f.RuleID, f.Message))
		file := escapeGitHubProperty(f.File)
		if _, err := fmt.Fprintf(w, "::%s file=%s,line=%d::%s\n", level, file, f.Line, msg); err != nil {
			return err
		}
	}

	errCount, warnCount := countSeverities(result.Findings)
	if _, err := fmt.Fprintln(w, ""); err != nil {
		return err
	}
	if _, err := fmt.Fprintln(w, "| Metric | Count |"); err != nil {
		return err
	}
	if _, err := fmt.Fprintln(w, "| --- | ---: |"); err != nil {
		return err
	}
	if _, err := fmt.Fprintf(w, "| Files scanned | %d |\n", len(result.ScannedFiles)); err != nil {
		return err
	}
	if _, err := fmt.Fprintf(w, "| Errors | %d |\n", errCount); err != nil {
		return err
	}
	if _, err := fmt.Fprintf(w, "| Warnings | %d |\n", warnCount); err != nil {
		return err
	}
	if result.SuppressedCount > 0 {
		if _, err := fmt.Fprintf(w, "| Suppressed | %d |\n", result.SuppressedCount); err != nil {
			return err
		}
		if _, err := fmt.Fprintf(w, "\n::notice::%d finding(s) suppressed via inline blacklight-ignore comments.\n", result.SuppressedCount); err != nil {
			return err
		}
	}
	return nil
}

func escapeGitHubData(s string) string {
	s = strings.ReplaceAll(s, "%", "%25")
	s = strings.ReplaceAll(s, "\r", "%0D")
	s = strings.ReplaceAll(s, "\n", "%0A")
	return s
}

func escapeGitHubProperty(s string) string {
	s = escapeGitHubData(s)
	s = strings.ReplaceAll(s, ":", "%3A")
	s = strings.ReplaceAll(s, ",", "%2C")
	return s
}
