package rules

import "embed"

// BuiltinFS embeds all built-in YAML rule definitions (AI001–AI007).
//
//go:embed *.yaml
var BuiltinFS embed.FS
