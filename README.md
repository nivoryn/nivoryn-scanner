# nivoryn

**Every AI action must earn permission.**

`nivoryn` is a local-first CLI that scans AI agent configuration — Claude Code, Claude Desktop, generic MCP clients (Cursor, VS Code, Windsurf, Gemini CLI, Roo, Kiro) and n8n workflow exports — for risky permissions: unrestricted shell access, bypassed approvals, broad filesystem or network access, exposed credentials, unpinned package execution, risky server launch commands, and more. Every finding comes with the exact file and line it was found in, why it matters, and how to fix it.

- **Runs locally.** No telemetry, no network requests, no uploads.
- **Never executes anything.** MCP servers, n8n nodes and commands found in configuration are never run.
- **Never prints secret values.** Credentials are detected and redacted, not echoed.
- **Reads only documented file locations.** No recursive filesystem crawling; user-level (home directory) configuration is opt-in via `--include-user-config`.

## Install

```bash
npm install -g nivoryn
# or, without installing:
npx nivoryn scan
```

Requires Node.js 20+.

## Usage

```bash
nivoryn scan                       # scan the current directory
nivoryn scan --path ./my-agent     # scan another project
nivoryn scan --format json         # machine-readable output
nivoryn scan --format sarif -o nivoryn.sarif  # GitHub code scanning
nivoryn scan --format html -o report.html
nivoryn scan --format pdf          # needs a local Chromium (see below)
nivoryn scan --include-user-config # also ~/.claude, Claude Desktop, Cursor, ...
nivoryn scan --fail-on high        # CI: exit 1 if a HIGH or CRITICAL finding exists
nivoryn scan --file path/to/workflow.json  # also scan an n8n export outside the project
nivoryn rules                      # list every rule and the files it inspects
nivoryn rules --json
nivoryn report --scan scan.json --format html -o report.html  # re-render a saved scan
nivoryn version
```

Exit codes: `0` completed, `1` the `--fail-on` threshold was met, `2` the scan itself failed.

PDF output (`--format pdf`) renders the HTML report in a headless Chromium. Install one with `npm i -g playwright-core && npx playwright install chromium`, point `NIVORYN_CHROMIUM_PATH` at an existing Chrome/Chromium, or just use `--format html` and your browser's Print → Save as PDF.

### What it reads

The scanner never crawls your disk. It checks these explicit locations only, and reports each one as evaluated, invalid or unreadable:

| Product                    | Files                                                                                                                                                                                                                          |
| -------------------------- | ------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------ |
| Claude Code (project)      | `.claude/settings.json`, `.claude/settings.local.json`, `.mcp.json`, `.claude/agents/*.md`                                                                                                                                     |
| Claude Code (user, opt-in) | `~/.claude/settings.json`, `~/.claude.json`, `~/.claude/agents/*.md`                                                                                                                                                           |
| Claude Desktop             | `claude_desktop_config.json` (project copy); OS-standard location with `--include-user-config`                                                                                                                                 |
| Generic MCP                | `mcp.json`, `.cursor/mcp.json`, `.vscode/mcp.json`, `.gemini/settings.json`, `.roo/mcp.json`, `.kiro/settings/mcp.json` (user, opt-in: `~/.cursor/mcp.json`, `~/.gemini/settings.json`, `~/.codeium/windsurf/mcp_config.json`) |
| n8n                        | Exported workflow JSON in the project root, `workflows/`, `n8n/`, `.n8n/` (one level deep), or files passed with `--file`                                                                                                      |

## Rules

| Rule    | Name                                                   | Default severity | Method        |
| ------- | ------------------------------------------------------ | ---------------- | ------------- |
| NIV-001 | Unrestricted shell execution                           | CRITICAL         | static        |
| NIV-002 | Human approval disabled                                | CRITICAL         | static        |
| NIV-003 | Broad filesystem access                                | HIGH             | static        |
| NIV-004 | Access to sensitive credential paths                   | HIGH             | static        |
| NIV-005 | Unrestricted network access                            | MEDIUM           | static        |
| NIV-006 | Unpinned external package execution                    | MEDIUM           | static        |
| NIV-007 | Risky MCP server launch configuration                  | HIGH             | static        |
| NIV-008 | Missing tool restrictions                              | MEDIUM           | static        |
| NIV-009 | Sensitive actions run without human approval           | MEDIUM           | static        |
| NIV-010 | Dangerous command permissions                          | HIGH             | static        |
| NIV-011 | Potentially exposed secrets                            | HIGH             | static        |
| NIV-012 | Insecure remote transport and unverified authorization | HIGH             | static        |
| NIV-013 | Automatic hook commands                                | INFO             | manual review |
| NIV-014 | Secret files are not explicitly denied                 | LOW              | heuristic     |
| NIV-015 | n8n command and code execution                         | HIGH             | static        |
| NIV-016 | n8n unauthenticated trigger                            | MEDIUM           | static        |
| NIV-017 | n8n agent tools with side effects                      | MEDIUM           | heuristic     |
| NIV-018 | n8n approval step that doesn't stop the action         | MEDIUM           | heuristic     |

Run `nivoryn rules` for the full description, risk explanation and remediation for each rule, exactly as shipped in [`packages/rules`](packages/rules/src/rules).

## What this does NOT do

This is a **static configuration review**, not a security test or a certification:

- It does not start MCP servers or n8n workflows, and never executes commands it finds.
- It does not read MCP server source code, so it cannot see what a server actually does once started.
- It does not check OAuth scopes or permissions granted to remote servers or connected SaaS accounts.
- It does not test prompt-injection resilience of agent prompts or workflows.
- It does not see network egress controls enforced outside the configuration (proxies, firewalls, sandboxes).
- A clean result means none of the specific patterns this scanner checks were found in the files it could read — it is not a statement that the agent is secure. Every report lists exactly what was and was not checked under "Scope" / "Not checked".

## Use as a GitHub Action

```yaml
- uses: actions/checkout@v4
- uses: nivoryn/nivoryn-scanner@v0.1.3
  with:
    path: . # directory to scan, default "."
    fail-on: high # critical | high | medium | low, default "high"; empty = never fail the build
    format: terminal # terminal | json | html | pdf, default "terminal"
```

Runs `npx nivoryn@0.1.3 scan` under the hood (pinned; set the `version` input to change it) with the inputs above, so a workflow's own `checkout`
step must run first. See `action.yml` for every input.

### Findings in GitHub code scanning (SARIF)

`--format sarif` writes SARIF 2.1.0, so findings show up in the repository's Security tab and as
annotations on pull requests:

```yaml
permissions:
  contents: read
  security-events: write
steps:
  - uses: actions/checkout@v4
  - uses: nivoryn/nivoryn-scanner@v0.1.3
    with:
      format: sarif
      output: nivoryn.sarif
  - uses: github/codeql-action/upload-sarif@v3
    if: always() # upload even when --fail-on failed the scan step
    with:
      sarif_file: nivoryn.sarif
```

Only findings in files inside the repository are uploaded. Findings in user-level configuration
(`~/.claude`, Claude Desktop) are counted in a tool notification instead.

## Use as a pre-commit hook

Catch a literal credential or an unpinned package before it's ever committed, not after it's public.
Add to `.git/hooks/pre-commit` (or wire it into the [pre-commit](https://pre-commit.com) framework
as a local hook) in a repo that has an MCP config or n8n workflows checked in:

```bash
#!/bin/sh
npx nivoryn@0.1.3 scan --path . --fail-on high
```

A non-zero exit blocks the commit. Use `--path <dir>`, not `--file`, to scan a config in place — `--file`
is for pointing at _extra_ files outside the scanned directory (e.g. an n8n export living elsewhere),
not an alternate way to target a single MCP config.

## Development

This is a small pnpm workspace with four packages, each reflecting a real module boundary:

- [`packages/shared`](packages/shared) — shared types, the JSON report schema (Zod), ID generation and secret redaction.
- [`packages/rules`](packages/rules) — the 18 detection rules (`NIV-001`..`NIV-018`), the rule engine, and config-model parsing for MCP clients and n8n workflows.
- [`packages/report-engine`](packages/report-engine) — renders a scan into HTML, PDF or JSON reports.
- [`packages/scanner`](packages/scanner) — file discovery, the scan pipeline and the `nivoryn` CLI.

```bash
git clone <this repo> nivoryn-scanner && cd nivoryn-scanner
pnpm install
pnpm build:cli

# Run the built CLI against the bundled synthetic example project
node packages/scanner/dist/cli.js scan --path tests/fixtures/projects/risky-agency-project --verbose

# Run the test suite (unit tests + one positive/negative fixture per rule)
pnpm test
```

`tests/fixtures/` contains synthetic example projects and one positive/negative fixture per rule (all credentials in them are fake, clearly-marked placeholders used only to test detection and redaction).

## License

Apache-2.0. See [LICENSE](LICENSE).
