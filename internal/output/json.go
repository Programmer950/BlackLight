package output

import (
	"encoding/json"
	"io"

	"github.com/Programmer950/blacklight/internal/types"
)

func writeJSON(w io.Writer, result types.ScanResult) error {
	if result.ScannedFiles == nil {
		result.ScannedFiles = []string{}
	}
	if result.Findings == nil {
		result.Findings = []types.Finding{}
	}

	enc := json.NewEncoder(w)
	enc.SetIndent("", "  ")
	return enc.Encode(result)
}
