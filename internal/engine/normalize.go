package engine

import (
	"bytes"
	"strings"
)

var utf8BOMBytes = []byte{0xEF, 0xBB, 0xBF}

// StripUTF8BOM removes a leading UTF-8 BOM (U+FEFF) from s if present at byte 0.
func StripUTF8BOM(s string) string {
	return strings.TrimPrefix(s, "\uFEFF")
}

// StripUTF8BOMBytes removes a leading UTF-8 BOM from b if present at byte 0.
func StripUTF8BOMBytes(b []byte) []byte {
	return bytes.TrimPrefix(b, utf8BOMBytes)
}

// IsInvisibleSmugglingRune reports whether r is an invisible Unicode character
// targeted by AI001 (zero-width, bidi override, tag block, or variation selector).
func IsInvisibleSmugglingRune(r rune) bool {
	switch {
	case r >= 0x200B && r <= 0x200D: // Zero-width space/joiners
		return true
	case r >= 0x202A && r <= 0x202E: // Bidi embeddings and overrides
		return true
	case r >= 0xE0001 && r <= 0xE007F: // Unicode Tag block
		return true
	case r >= 0xFE00 && r <= 0xFE0F: // Variation selectors
		return true
	case r >= 0xE0100 && r <= 0xE01EF: // Variation selectors supplement
		return true
	case r == 0xFEFF: // BOM / ZWNBSP if appearing mid-text
		return true
	default:
		return false
	}
}

// NormalizeLine strips invisible Unicode characters from a single line so
// obfuscated keywords (e.g. "ig\u200bnore pre\u200bvious") are exposed.
func NormalizeLine(line string) string {
	var b strings.Builder
	b.Grow(len(line))
	for _, r := range line {
		if !IsInvisibleSmugglingRune(r) {
			b.WriteRune(r)
		}
	}
	return b.String()
}

// SplitLines normalizes CRLF/CR line endings and splits content into lines
// after stripping any leading UTF-8 BOM at byte 0.
func SplitLines(content string) []string {
	cleaned := StripUTF8BOM(content)
	cleaned = strings.ReplaceAll(cleaned, "\r\n", "\n")
	cleaned = strings.ReplaceAll(cleaned, "\r", "\n")
	return strings.Split(cleaned, "\n")
}
