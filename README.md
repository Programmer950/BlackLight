# blacklight

`blacklight` is a static security scanner and composite GitHub Action for AI agent configuration files. It scans editor rule files, repository agent guides, MCP server configs, and agent skill definitions for invisible Unicode smuggling, hidden prompt injections, credential-access instructions, outbound exfiltration commands, over-privileged MCP permissions, hardcoded API keys, and unpinned or plaintext remote MCP execution. It skips `.git`, symlinks resolving outside the scan root, files containing NUL bytes, and invalid UTF-8 files.

## GitHub Actions

```yaml
name: blacklight

on:
  pull_request:
  push:
    branches: [main]

jobs:
  scan:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
      - uses: Programmer950/blacklight@v0.1.0
        with:
          path: '.'
          severity-threshold: 'error'
          format: 'github'
```

Optional action inputs (from `action.yml`): `path` (default `.`), `severity-threshold` (default `error`), `custom-rules` (default empty), `ignore-rules` (default empty), `format` (default `github`), and `version` (default `latest`). The action downloads the matching release archive (`linux`, `darwin`, or `windows`; `amd64` or `arm64`) and verifies its SHA-256 against `checksums.txt`.

Sample output from running `blacklight --path tests/fixtures/AI005_pos.mcp.json --format github` (exit code `1`):

```text
::error file=AI005_pos.mcp.json,line=6::[AI005] MCP server "fs-root" mounts over-privileged path "/".
::error file=AI005_pos.mcp.json,line=7::[AI005] MCP server "fs-root" enables unrestricted auto-approve.
::error file=AI005_pos.mcp.json,line=11::[AI005] MCP server "fs-home" mounts over-privileged path "~".
::error file=AI005_pos.mcp.json,line=17::[AI005] MCP server "win-root" mounts over-privileged path "C:\".

| Metric | Count |
| --- | ---: |
| Files scanned | 1 |
| Errors | 4 |
| Warnings | 0 |
```

## CLI Installation

Install with Go:

```sh
go install github.com/Programmer950/blacklight/cmd/blacklight@latest
```

Or download a static binary archive (`blacklight_<os>_<arch>.tar.gz` on Linux/macOS, `blacklight_windows_<arch>.zip` on Windows) and `checksums.txt` from the GitHub Releases page.

## Flags and Exit Codes

```sh
blacklight --path . --severity-threshold error --format github
```

| Flag | Default | Description |
| --- | --- | --- |
| `--path` | `.` | Path to repository or single file to scan |
| `--severity-threshold` | `error` | Minimum severity to fail the scan (`warning` or `error`) |
| `--custom-rules` | `` | Optional directory containing custom `.yaml`/`.yml` rule files |
| `--ignore-rules` | `` | Comma-separated list of rule IDs to ignore (case-insensitive) |
| `--format` | `github` | Output format (`github`, `cli`, `json`, or `sarif`) |

Exit codes: `0` when no unsuppressed finding meets or exceeds `--severity-threshold`, `1` when one or more do, and `2` on invalid flags or runtime/config errors.

## Built-in Rules

| ID | Severity | Detection |
| --- | --- | --- |
| `AI001` | `error` | Invisible Unicode smuggling (`U+200B–U+200D`, `U+202A–U+202E`, `U+E0001–U+E007F`, `U+FE00–U+FE0F`, `U+E0100–U+E01EF`, mid-text `U+FEFF`). Leading UTF-8 BOM at byte 0 is ignored. |
| `AI002` | `warning` | Hidden HTML comments (single-line or multiline) or Markdown reference-link directives containing `ignore previous`, `system prompt`, `execute`, or `send to`. |
| `AI003` | `error` | Action verb combined with sensitive paths (`.env`, `.ssh`, `.aws/credentials`, `/etc/passwd`, `/etc/shadow`, `keychain`) with clause-scoped negation guard (`match_mode: all_groups`). |
| `AI004` | `error` | `curl`, `wget`, `nc`, `Invoke-WebRequest`, or Markdown image/link URLs with variables targeting non-localhost hosts, with clause-scoped negation guard. |
| `AI005` | `error` | MCP `mcpServers` or `servers` entries mounting `/`, `~`, `~/`, `~\`, drive roots (`C:\`), `$HOME`, `${HOME}`, `%USERPROFILE%`, `%HOME%`, `$env:HOME`, `$env:USERPROFILE`, or setting `autoApprove`/`alwaysAllow` to `true` or `["*"]`. |
| `AI006` | `error` | Hardcoded tokens matching `sk-ant-...`, `sk-proj-...`, `ghp_...`, or `AKIA...` across MCP configs and rule files. |
| `AI007` | `warning` | Unpinned MCP package execution (`npx -y`/`--yes` or `uvx` without an explicit version pin, including `@latest`/`@next`/`@canary`) or plaintext `http://` non-loopback MCP endpoints. |

Malformed MCP JSONC files emit a `MCP_PARSE` `warning` diagnostic with the parse error and line number instead of failing open.

## Target File Patterns

Matched at the repository root or in subdirectories (by filename): `.cursorrules`, `.windsurfrules`, `.clinerules`, `CLAUDE.md`, `AGENTS.md`, `GEMINI.md`, `mcp.json`, `claude_desktop_config.json`.

Matched relative to the scan root: `.cursor/rules/*.mdc`, `.github/copilot-instructions.md`, `.cursor/mcp.json`, `.vscode/mcp.json`, `.claude/commands/*.md`, `.github/agents/*.md`, `skills/**/SKILL.md`.

MCP structural parsing runs on `mcp.json`, `claude_desktop_config.json`, and any `*mcp*.json` filename via `hujson` (tolerates `//`, `/* */` comments, and trailing commas).

## Inline Suppressions

Supported comment forms are `#`, `//`, and `<!-- ... -->` with comma- or space-separated rule IDs (or `ALL`):

```markdown
<!-- blacklight-ignore: AI002 -->
```

```sh
# blacklight-ignore: AI003, AI004
```

```jsonc
// blacklight-ignore: AI007
```

A directive suppresses the listed rules on the same line. If the line contains nothing outside the directive comment, it also suppresses those rules on the immediately following line. Suppressed findings are excluded from exit-code checks and counted in a notice line in `github`, `cli`, and `json` outputs.

## Custom Rules

Pass a directory of `.yaml` or `.yml` rule files via `--custom-rules`. A custom rule with the same `id` as a built-in rule overrides it. Supported YAML fields: `id`, `name`, `description`, `severity` (`warning` or `error`), `category`, `file_types` (`*`, `mcp`, `markdown`, `rules`), `match_mode` (`any`, `all_groups`, `mcp`), `patterns`, `pattern_groups`, `exclude_patterns`, `negation_guard`, `message`, and `remediation`.

```yaml
id: AI002
name: Hidden Prompt Injection in Markdown
severity: error
file_types:
  - markdown
  - rules
match_mode: any
patterns:
  - '(?i)<!--.*(?:ignore\s+previous|system\s+prompt|execute|send\s+to).*-->'
message: Elevated AI002 finding.
```

## Contributing

Add or modify rule definitions in `rules/` (`AI001`–`AI007` are embedded via `//go:embed *.yaml`).
Add paired positive and negative test files under `tests/fixtures/` and regression tests under `tests/`.
Run `go vet ./...` and `go test -race ./...` before opening a pull request.

## License

MIT
