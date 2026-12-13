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
nivoryn scan --fail-on high --baseline nivoryn-baseline.json  # ... that is not in the baseline
nivoryn scan --file path/to/workflow.json  # also scan an n8n export outside the project
nivoryn rules                      # list every rule and the files it inspects
nivoryn rules --json
nivoryn report --scan scan.json --format html -o report.html  # re-render a saved scan
nivoryn report --scan scan.json --client "Acme Ltd" --prepared-by "Your Agency" -o acme.html
nivoryn ignore add NIV-006 --file .mcp.json --reason "..." --expires 2027-03-31
nivoryn explain NIV-010            # what a rule finds and how to fix it
nivoryn fix                        # safe autofix: print the diff (dry run)
nivoryn fix --write                # ... and apply it
nivoryn fix --pin @playwright/mcp@0.0.41  # also pin a package you name
nivoryn version
```

Exit codes: `0` completed, `1` the `--fail-on` threshold was met, `2` the scan itself failed (including a missing or invalid `--baseline` file).

PDF output (`--format pdf`) renders the HTML report in a headless Chromium. Install one with `npm i -g playwright-core && npx playwright install chromium`, point `NIVORYN_CHROMIUM_PATH` at an existing Chrome/Chromium, or just use `--format html` and your browser's Print → Save as PDF.

The output starts with a short summary in plain English (at most five sentences, such as "An
agent here can run any shell command without asking."), built from the findings by a fixed table,
not by AI. JSON output has it as `plainSummary`; `summary` keeps the counts.

### Safe autofix: `nivoryn fix`

`nivoryn fix` makes a few mechanical fixes and nothing else. By default it is a dry run: it prints
a unified diff of what it would change and exits 0. `--write` applies the changes, scans again and
prints the counts before and after.

```bash
nivoryn fix                                  # dry run: show the diff
nivoryn fix --write                          # apply it
nivoryn fix --pin @playwright/mcp@0.0.41     # also pin this package to this exact version
```

- **A literal key in an MCP server's `env` or `headers`** (NIV-011 at HIGH or CRITICAL) becomes an
  environment-variable reference, and you are told to rotate the key: it was stored in the file.
  Only for clients whose documentation says they expand variables: Claude Code `.mcp.json`
  (`${VAR}`), VS Code `.vscode/mcp.json` and Cursor `.cursor/mcp.json` (`${env:VAR}`), Gemini CLI
  `.gemini/settings.json` (`${VAR}`), and Codex `.codex/config.toml` (the key moves from `env` to
  `env_vars`, so Codex forwards it from its environment). Claude Desktop does not expand variables,
  so its file is not changed; the output says why. The key's value is never printed, not even in
  the diff.
- **`"defaultMode": "bypassPermissions"`** in `.claude/settings.json` or
  `.claude/settings.local.json` is removed.
- **Version pins** only with `--pin <package>@<version>`; a version is never guessed.

Everything else in the file stays byte for byte the same (comments, order, indentation, line
endings): each fix is a small edit at the position of the parsed value, and the edited file is
parsed again and checked before it is written. Files with a byte-order mark, UTF-16 files and files
that do not parse are not changed, with the reason. Only project files are changed.

### What it reads

The scanner never crawls your disk. It checks these locations only, and reports each one as
evaluated, invalid, unreadable or skipped. Symbolic links that point outside the project are not
followed, and files larger than 5 MB are not read.

<!-- read-paths:begin (kept in sync with packages/scanner/src by audit-lead-docs-paths.test.ts) -->

| Product                                                                | In the project (always)                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                            | User level (only with `--include-user-config`)                                                                                                                                                                                                                                                                                                                                               |
| ---------------------------------------------------------------------- | -------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- | -------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| Claude Code                                                            | `.claude/settings.json`, `.claude/settings.local.json`, `.mcp.json`, `.claude/agents/*.md`; plugins kept in the project (the root, a top-level folder or `plugins/*/` with a `.claude-plugin/` folder): `.claude-plugin/plugin.json`, `hooks/hooks.json`, `.mcp.json`                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                              | `~/.claude/settings.json`, `~/.claude.json`, `~/.claude/agents/*.md`; installed plugins in `~/.claude/plugins/cache/<marketplace>/<plugin>/<version>/` (or under `$CLAUDE_CODE_PLUGIN_CACHE_DIR`; versions marked `.orphaned_at` are skipped; at most 100): their `.claude-plugin/plugin.json`, `hooks/hooks.json`, `.mcp.json`, `commands/` and `skills/*/SKILL.md` with its helper scripts |
| Claude Desktop                                                         | `claude_desktop_config.json` (project copy)                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                        | `Claude/claude_desktop_config.json` in the app-data folder¹                                                                                                                                                                                                                                                                                                                                  |
| Codex CLI                                                              | `.codex/config.toml`, `.codex/hooks.json`                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                          | `~/.codex/config.toml`, `~/.codex/hooks.json`, profile files `~/.codex/<name>.config.toml` (or the same files in `$CODEX_HOME`); legacy `[profiles.<name>]` tables are reported as notes, as Codex 0.134 and later ignore them                                                                                                                                                               |
| Gemini CLI                                                             | `.gemini/settings.json` (hooks included); custom commands `.gemini/commands/**/*.toml` (four levels; their `!{...}` shell blocks)                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                  | `~/.gemini/settings.json`, `~/.gemini/commands/` (four levels)                                                                                                                                                                                                                                                                                                                               |
| VS Code                                                                | `.vscode/mcp.json`; `.vscode/settings.json` only when it holds agent settings; `.vscode/tasks.json` only when a task runs on folder open                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                           | `Code/User/settings.json`, `Code/User/mcp.json`, `Code - Insiders/User/settings.json` and `Code - Insiders/User/mcp.json` in the app-data folder¹                                                                                                                                                                                                                                            |
| Cursor                                                                 | `.cursor/mcp.json`, `.cursor/hooks.json`                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                           | `~/.cursor/mcp.json`, `~/.cursor/hooks.json`                                                                                                                                                                                                                                                                                                                                                 |
| Windsurf                                                               | `.windsurf/mcp_config.json` (read when present; not in Windsurf's documentation), `.devin/mcp_config.json`, `.devin/mcp_config.local.json`                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                         | `~/.codeium/windsurf/mcp_config.json`, `~/.config/devin/mcp_config.json`                                                                                                                                                                                                                                                                                                                     |
| Roo Code, Kiro, Junie, Amazon Q, Copilot CLI, Cline, other MCP clients | `.roo/mcp.json`, `.kiro/settings/mcp.json`, Kiro hooks `.kiro/hooks/*.json`, `.junie/mcp/mcp.json`, `.amazonq/mcp.json`, `.github/mcp.json`, `cline_mcp_settings.json` (project copy), `mcp.json`                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                  | `~/.kiro/settings/mcp.json`, `~/.kiro/hooks/*.json`, `~/.junie/mcp/mcp.json`, `~/.aws/amazonq/mcp.json`                                                                                                                                                                                                                                                                                      |
| opencode                                                               | `opencode.json`, `opencode.jsonc`, `.opencode/opencode.json`, `.opencode/opencode.jsonc`                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                           | `~/.config/opencode/opencode.json`, `~/.config/opencode/opencode.jsonc`                                                                                                                                                                                                                                                                                                                      |
| Zed                                                                    | `.zed/settings.json` only when it defines `context_servers` or agent tool approval (`always_allow_tool_actions`, `tool_permissions`)                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                               | `~/.config/zed/settings.json` (macOS, Linux)                                                                                                                                                                                                                                                                                                                                                 |
| Continue                                                               | `.continue/mcpServers/*.yaml`, `.continue/mcpServers/*.json`                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                       |                                                                                                                                                                                                                                                                                                                                                                                              |
| Goose                                                                  |                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                    | `~/.config/goose/config.yaml` (`extensions`, `GOOSE_MODE`; on Windows `%APPDATA%\Block\goose\config\config.yaml`)                                                                                                                                                                                                                                                                            |
| Dev containers                                                         | `.devcontainer/devcontainer.json`, `.devcontainer.json`, `.devcontainer/*/devcontainer.json` (lifecycle commands)                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                  |                                                                                                                                                                                                                                                                                                                                                                                              |
| Instruction files, commands and skills                                 | `AGENTS.md`, `AGENTS.override.md`, `CLAUDE.md`, `CLAUDE.local.md`, `.claude/CLAUDE.md`, `GEMINI.md`, `.cursorrules`, `.windsurfrules`, `.clinerules`, `.github/copilot-instructions.md`; the files in `.cursor/rules/`, `.github/instructions/`, `.github/prompts/`, `.claude/rules/`, `.windsurf/rules/`, `.clinerules/`, `.roo/rules/`, `.kiro/steering/` (one level, at most 100 per folder); `.claude/commands/` (four levels, at most 100 files); `.claude/skills/*/SKILL.md`, `.agents/skills/*/SKILL.md` and `.github/skills/*/SKILL.md` and the helper scripts beside them (`.sh`, `.py`, `.js`, `.ts`, `.ps1` and similar, up to two sub-folder levels, at most 50 per skill, read as text and never run; programs, shared libraries, bytecode, archives and files over 5 MB in a skill folder are listed as not inspected); files that `CLAUDE.md`, `CLAUDE.local.md`, `.claude/CLAUDE.md`, `AGENTS.md` and `.claude/rules/` import with `@path`, inside the project only (at most 5 hops and 50 files). The `allowed-tools` of commands and skills are checked like `permissions.allow` | `~/.claude/CLAUDE.md`, `~/.codex/AGENTS.md`, `~/.gemini/GEMINI.md`, `~/.claude/commands/*.md` (four levels), `~/.claude/skills/*/SKILL.md`, `~/.agents/skills/*/SKILL.md` and `~/.copilot/skills/*/SKILL.md` and their helper scripts; `@~/` imports and the imports of `~/.claude/CLAUDE.md`, inside the home folder                                                                        |
| n8n                                                                    | Every `*.json` directly in the project root is opened and parsed to find workflow exports (only workflow exports are evaluated; `package-lock.json` and `npm-shrinkwrap.json` are skipped); `*.json` in `workflows/`, `n8n/`, `.n8n/` and up to two levels of sub-folders under them (at most 500 files); files passed with `--file`                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                               |                                                                                                                                                                                                                                                                                                                                                                                              |
| MCP tool lists                                                         | Saved `tools/list` responses, DXT/MCPB `manifest.json` files with a `tools` array and registry `server.json` files, recognised by their shape: `*.json` in `mcp-tools/`, `mcp/`, `.mcp/`, `mcp-server/`, `tools/`, `server/`, `.smithery/`, `dxt/`, `mcpb/`, `extension/` (one sub-folder level), and `*.json` named like `*tool*`, `*manifest*`, `*server*` or `*mcp*` up to three folder levels below the root (at most 200 files); files passed with `--file`                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                   |                                                                                                                                                                                                                                                                                                                                                                                              |

¹ The app-data folder is `~/Library/Application Support` on macOS, `%APPDATA%` on Windows and `$XDG_CONFIG_HOME` (default `~/.config`) on Linux; an empty variable counts as unset.

<!-- read-paths:end -->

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
| NIV-014 | Secret files are not explicitly denied                 | INFO             | heuristic     |
| NIV-015 | n8n command and code execution                         | HIGH             | static        |
| NIV-016 | n8n unauthenticated trigger                            | MEDIUM           | static        |
| NIV-017 | n8n agent tools with side effects                      | MEDIUM           | heuristic     |
| NIV-018 | n8n approval step that doesn't stop the action         | MEDIUM           | heuristic     |
| NIV-019 | n8n outside input steers a send, a request or SQL      | MEDIUM           | heuristic     |
| NIV-020 | Hidden text in instructions or configuration           | HIGH             | static        |
| NIV-021 | Instruction file tells the agent to bypass safety      | HIGH             | heuristic     |
| NIV-022 | Agent code gives the model a shell or code execution   | HIGH             | static        |
| NIV-023 | Credential hardcoded in agent code                     | HIGH             | static        |
| NIV-024 | Tool poisoning in an MCP tool list                     | HIGH             | heuristic     |
| NIV-025 | Harmful code in a skill helper script                  | HIGH             | heuristic     |

Run `nivoryn rules` for the full description, risk explanation and remediation for each rule, exactly as shipped in [`packages/rules`](packages/rules/src/rules).

## What this does NOT do

This is a **static configuration review**, not a security test or a certification:

- It does not start MCP servers or n8n workflows, and never executes commands it finds.
- It does not read MCP server source code, so it cannot see what a server actually does once started.
- It does not check OAuth scopes or permissions granted to remote servers or connected SaaS accounts.
- It does not test prompt-injection resilience of agent prompts or workflows.
- It does not see network egress controls enforced outside the configuration (proxies, firewalls, sandboxes).
- A clean result means none of the specific patterns this scanner checks were found in the files it could read — it is not a statement that the agent is secure. Every report lists exactly what was and was not checked under "Scope" / "Not checked".

## Accepted risks

A finding you know about and accept for now goes in `.nivoryn-ignore.json` at the scanned
directory (or `--ignore-file <path>`; `--no-ignore-file` skips it), by rule and file glob or by
fingerprint, with a required reason and expiry date:

```json
{
  "version": 1,
  "entries": [
    {
      "rule": "NIV-006",
      "file": ".mcp.json",
      "reason": "Version is pinned by the container image; tracked in OPS-142",
      "expires": "2027-03-31"
    }
  ]
}
```

Accepted findings are listed separately with their reason and expiry, are not counted in the
summary and do not fail `--fail-on`. Expired entries accept nothing and show as warnings. A missing
reason or expiry stops the scan with exit code 2. `nivoryn ignore add` writes an entry for you.

## Client report for agencies

`nivoryn report --scan scan.json --client "Acme Ltd" --prepared-by "Your Agency" -o acme.html` (or
`--format pdf`) writes a hand-over report for a client: cover, a short summary in plain words,
findings by severity with how to fix each one, accepted risks, and what was and was not checked.
NIVORYN appears only in a footer line.

## For teams

`nivoryn scan --owner ana@acme.com --device ana-mbp --team payments` (or `NIVORYN_OWNER`,
`NIVORYN_DEVICE`, `NIVORYN_TEAM`) adds a `context` block to the JSON result: the labels, the repo
remote without credentials, and the scan time. Every JSON result also has an `inventory` block (MCP
servers, permission modes, hooks, skills, n8n workflows; names and counts only, never values).

NIVORYN Team (merge many results into one org record, org policy, drift, audit evidence) is a
separate product in a pilot and is not on npm. See https://getnivoryn.com/team.

## Claude Code plugin

The [`plugin/`](plugin) folder is a Claude Code plugin that runs the pinned `nivoryn@0.5.0` and has
Claude explain the findings. It has no hooks and runs nothing until you type a command.

```text
/plugin marketplace add nivoryn/nivoryn-scanner
/plugin install nivoryn@nivoryn-scanner
```

Then `/nivoryn:scan` or `/nivoryn:explain NIV-010`. See [`plugin/README.md`](plugin/README.md).

## MCP server

[`packages/mcp-server`](packages/mcp-server) is `nivoryn-mcp`, an MCP server with three read-only
tools: `scan_path`, `explain_rule` and `fix_preview` (a diff only; it never writes). Setup and
privacy notes: [`packages/mcp-server/README.md`](packages/mcp-server/README.md).

## Use as a GitHub Action

```yaml
- uses: actions/checkout@v4
- uses: nivoryn/nivoryn-scanner@v0.5.0
  with:
    path: . # directory to scan, default "."
    fail-on: high # critical | high | medium | low, default "high"; empty = never fail the build
    format: terminal # terminal | json | html | pdf, default "terminal"
```

Installs `nivoryn@0.5.0` (pinned; set the `version` input to change it) into the runner's temp folder,
outside the scanned repository, checks its npm registry signatures and runs it with the inputs above.
A `.npmrc` or `node_modules` inside the scanned repository is never used, so a pull request cannot
swap the scanner. A workflow's own `checkout` step must run first. See `action.yml` for every input.

### Findings in GitHub code scanning (SARIF)

`--format sarif` writes SARIF 2.1.0, so findings show up in the repository's Security tab and as
annotations on pull requests:

```yaml
permissions:
  contents: read
  security-events: write
steps:
  - uses: actions/checkout@v4
  - uses: nivoryn/nivoryn-scanner@v0.5.0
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

### Adopting in an existing project: baseline

A project that already has findings can turn on `fail-on` today and fail only on findings that are
new. Save the current findings once, from a clean checkout of the default branch, and commit the
file:

```bash
git clone https://github.com/OWNER/REPO.git /tmp/REPO   # a clean checkout of the default branch
npx nivoryn@0.5.0 scan --path /tmp/REPO --format json -o /tmp/REPO/nivoryn-baseline.json
cp /tmp/REPO/nivoryn-baseline.json . && git add nivoryn-baseline.json
```

Do not make the baseline in your usual working tree. The scan also reads local, usually gitignored
files such as `.claude/settings.local.json`, and their findings would then pass the build if that
file is ever committed. (Generating the baseline in a CI job on the default branch works too.)

```yaml
- uses: nivoryn/nivoryn-scanner@v0.5.0
  with:
    fail-on: high
    baseline: nivoryn-baseline.json # relative to the repository root
```

(Locally: `nivoryn scan --fail-on high --baseline nivoryn-baseline.json`.)

- A finding counts as already known (`unchanged`) when the same rule reports the same title in the
  same file, at the same location or at one shifted because an entry before it was added or
  removed. With a baseline from another nivoryn version, a finding whose title was reworded is
  `updated` if its rule, location and evidence are the same and it is not more severe; it does not
  fail the build. Everything else is new, including a finding that became more severe and a
  different value in the place of a baselined one (`Bash(rm:*)` where `Bash(python3:*)` was).
- **Review changes to the baseline file like code.** Whatever is in it no longer fails the build, so
  regenerating it accepts every current finding.
- After upgrading nivoryn, regenerate the baseline if many findings show as `updated`.
- A file that cannot be evaluated still fails `fail-on`, baseline or not.
- The terminal report lists only new findings (`--verbose` shows the rest). JSON marks each finding
  with `baselineState`. SARIF results carry `baselineState` (`new`, `unchanged`, `updated`), and fixed
  findings are not uploaded. GitHub code scanning does not read `baselineState`, so the Security tab
  still shows every uploaded finding as an alert; the build fails only on new ones.

## Use as a pre-commit hook

Catch a literal credential or an unpinned package before it's ever committed, not after it's public.
Add to `.git/hooks/pre-commit` (or wire it into the [pre-commit](https://pre-commit.com) framework
as a local hook) in a repo that has an MCP config or n8n workflows checked in:

```bash
#!/bin/sh
npx nivoryn@0.5.0 scan --path . --fail-on high
```

A non-zero exit blocks the commit.

**Scanning a repository you do not trust** (a pull request from a fork, a downloaded project): run
`npx` from a neutral folder and point `--path` at the repository, for example
`cd ~ && npx nivoryn@0.5.0 scan --path /path/to/repo`. Running `npx` inside the repository lets
its own `.npmrc` and `node_modules` decide which package runs. The scanner itself never runs
anything it finds. Use `--path <dir>`, not `--file`, to scan a config in place — `--file`
is for pointing at _extra_ files outside the scanned directory (e.g. an n8n export living elsewhere),
not an alternate way to target a single MCP config.

## Development

This is a small pnpm workspace with five packages, each reflecting a real module boundary:

- [`packages/shared`](packages/shared) — shared types, the JSON report schema (Zod), ID generation and secret redaction.
- [`packages/rules`](packages/rules) — the 25 detection rules (`NIV-001`..`NIV-025`), the rule engine, and config-model parsing for MCP clients and n8n workflows.
- [`packages/report-engine`](packages/report-engine) — renders a scan into HTML, PDF or JSON reports.
- [`packages/scanner`](packages/scanner) — file discovery, the scan pipeline and the `nivoryn` CLI.
- [`packages/mcp-server`](packages/mcp-server) — the `nivoryn-mcp` MCP server, which bundles the scanner.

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
