package main

import (
	"flag"
	"fmt"
	"io"
	"os"
	"strings"

	"github.com/Programmer950/blacklight/internal/discover"
	"github.com/Programmer950/blacklight/internal/engine"
	"github.com/Programmer950/blacklight/internal/output"
	"github.com/Programmer950/blacklight/internal/rules"
	"github.com/Programmer950/blacklight/internal/types"
)

func main() {
	os.Exit(run(os.Args[1:], os.Stdout, os.Stderr))
}

func run(args []string, stdout, stderr io.Writer) int {
	cfg, err := parseFlags(args, stderr)
	if err != nil {
		fmt.Fprintf(stderr, "blacklight: %v\n", err)
		return 2
	}

	activeRules, err := rules.Load(cfg.CustomRulesDir, cfg.IgnoreRules)
	if err != nil {
		fmt.Fprintf(stderr, "blacklight: load rules failed: %v\n", err)
		return 2
	}

	targets, err := discover.Discover(cfg.Path)
	if err != nil {
		fmt.Fprintf(stderr, "blacklight: discover failed: %v\n", err)
		return 2
	}

	result, err := engine.Scan(targets, activeRules)
	if err != nil {
		fmt.Fprintf(stderr, "blacklight: scan failed: %v\n", err)
		return 2
	}

	if err := output.Write(stdout, cfg.Format, result, activeRules); err != nil {
		fmt.Fprintf(stderr, "blacklight: write output failed: %v\n", err)
		return 2
	}

	if result.HasBlockingFindings(cfg.SeverityThreshold) {
		return 1
	}
	return 0
}

func parseFlags(args []string, stderr io.Writer) (types.Config, error) {
	fs := flag.NewFlagSet("blacklight", flag.ContinueOnError)
	fs.SetOutput(stderr)

	pathFlag := fs.String("path", ".", "Path to repository or file to scan")
	thresholdFlag := fs.String("severity-threshold", string(types.SeverityError), "Minimum severity to fail the scan (warning|error)")
	customRulesFlag := fs.String("custom-rules", "", "Optional directory containing custom YAML rules")
	ignoreRulesFlag := fs.String("ignore-rules", "", "Comma-separated list of rule IDs to ignore")
	formatFlag := fs.String("format", string(types.FormatGitHub), "Output format (github|cli|json|sarif)")

	if err := fs.Parse(args); err != nil {
		return types.Config{}, err
	}

	threshold, err := types.ParseSeverity(*thresholdFlag)
	if err != nil {
		return types.Config{}, err
	}

	format, err := types.ParseFormat(*formatFlag)
	if err != nil {
		return types.Config{}, err
	}

	ignoreMap := make(map[string]bool)
	for _, raw := range strings.Split(*ignoreRulesFlag, ",") {
		id := strings.ToUpper(strings.TrimSpace(raw))
		if id != "" {
			ignoreMap[id] = true
		}
	}

	return types.Config{
		Path:              *pathFlag,
		SeverityThreshold: threshold,
		CustomRulesDir:    strings.TrimSpace(*customRulesFlag),
		IgnoreRules:       ignoreMap,
		Format:            format,
	}, nil
}
