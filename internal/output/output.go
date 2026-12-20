package output

import (
	"fmt"
	"io"

	"github.com/Programmer950/blacklight/internal/types"
)

// Write formats and writes the ScanResult to w in the requested output format.
func Write(w io.Writer, format types.Format, result types.ScanResult, activeRules []types.Rule) error {
	switch format {
	case types.FormatGitHub:
		return writeGitHub(w, result)
	case types.FormatCLI:
		return writeCLI(w, result)
	case types.FormatJSON:
		return writeJSON(w, result)
	case types.FormatSARIF:
		return writeSARIF(w, result, activeRules)
	default:
		return fmt.Errorf("unsupported output format %q", format)
	}
}

func countSeverities(findings []types.Finding) (errorsCount, warningsCount int) {
	for _, f := range findings {
		if f.Suppressed {
			continue
		}
		switch f.Severity {
		case types.SeverityError:
			errorsCount++
		case types.SeverityWarning:
			warningsCount++
		}
	}
	return errorsCount, warningsCount
}
