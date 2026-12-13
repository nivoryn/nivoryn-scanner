# nivoryn

**Every AI action must earn permission.**

Local-first security scanner for AI agent configurations: Claude Code and its plugins, Codex CLI, Gemini CLI, VS Code (including tasks that run when a folder opens), Cursor, opencode, Zed, Claude Desktop, other MCP clients and n8n workflow exports. It also checks agent instruction files (AGENTS.md, CLAUDE.md, rules files) for hidden text. It finds risky permissions — unrestricted shell, bypassed approvals, broad filesystem access, credential paths, unpinned packages, risky server launch commands, exposed secrets — and explains each one with evidence and a fix.

- Runs locally. No telemetry, no network requests, no uploads.
- Never executes MCP servers or commands found in configuration.
- Never prints secret values.
- Reads only documented file locations; user-level config is opt-in.

```bash
npx nivoryn scan                       # scan the current directory
npx nivoryn scan --path ./my-agent --verbose
npx nivoryn scan --format html -o report.html
npx nivoryn scan --format json > scan.json
npx nivoryn scan --fail-on high        # CI: exit 1 on HIGH or CRITICAL
npx nivoryn scan --fail-on high --baseline nivoryn-baseline.json  # ... only if new since the baseline
npx nivoryn scan --include-user-config # also ~/.claude, Claude Desktop, Cursor
npx nivoryn rules                      # what is checked
npx nivoryn fix                        # safe autofix, dry run (--write applies)
npx nivoryn report -s scan.json --client "Acme Ltd" --prepared-by "Your Agency" -o acme.html
```

To scan a repository you do not trust, run `npx` from a neutral folder with `--path`
(`cd ~ && npx nivoryn scan --path /path/to/repo`): inside the repository, its own `.npmrc` and
`node_modules` decide which package `npx` runs. The scanner never runs anything it finds.

Terminal, HTML and JSON output start with a short summary in plain English (at most five
sentences, such as "An agent here can run any shell command without asking."), built from the
findings by a fixed table, not by AI. In JSON it is `plainSummary` (a list of strings); `summary`
keeps the counts.

Exit codes: `0` completed · `1` `--fail-on` met · `2` scan failed (or the `--baseline` file is missing or invalid).

## Safe autofix: `nivoryn fix`

`nivoryn fix` makes a few mechanical fixes and nothing else. By default it is a dry run: it prints
a unified diff of what it would change and exits 0. `--write` applies the changes, scans again and
prints the counts before and after.

```bash
npx nivoryn fix                                  # dry run: show the diff
npx nivoryn fix --write                          # apply it
npx nivoryn fix --pin @playwright/mcp@0.0.41     # also pin this package to this exact version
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
- **Version pins** only with `--pin <package>@<version>`; a version is never guessed. Only the
  package argument itself is changed, and only for runners that read `pkg@version` (npx, bunx,
  pnpm/yarn dlx, npm exec, uvx); docker and pipx entries are listed for you to pin by hand.

Two different keys never get the same variable name (the second becomes `<SERVER>_<KEY>`). Risks
accepted in `.nivoryn-ignore.json` are left alone. A file with a second hard link is not changed,
and a file is written through a temporary file that replaces it, so a failed write leaves the old
file. `--write` exits 1 if a planned change could not be written.

Everything else in the file stays byte for byte the same (comments, order, indentation, line
endings): each fix is a small edit at the position of the parsed value, and the edited file is
parsed again and checked before it is written. Files with a byte-order mark, UTF-16 files and files
that do not parse are not changed, with the reason. Only project files are changed.

## Adopting in an existing project: baseline

Save the current findings once with `npx nivoryn scan --format json -o nivoryn-baseline.json` and
commit the file. Run it in a fresh clone of the default branch, not your working tree: local,
usually gitignored files such as `.claude/settings.local.json` are scanned too, and their findings
would pass the build once that file is committed. With `--baseline nivoryn-baseline.json`,
`--fail-on` counts only findings that are not in it. The same rule and title in the same file is
known even if an entry before it was added or removed; with a baseline from another nivoryn
version, a reworded title at the same location with the same evidence is known (`updated`) unless
it became more severe. A different value in the place of a baselined one is new. Review changes to
the baseline like code, because whatever is in it no longer fails the build, and regenerate it
after upgrading if many findings show as updated. A file that cannot be evaluated still fails the
gate.

## Accepted risks: `.nivoryn-ignore.json`

Some findings are known and accepted for now. List them in `.nivoryn-ignore.json` at the scanned
directory (found automatically; `--ignore-file <path>` uses another file, `--no-ignore-file` none).
Each entry needs a reason and an expiry date:

```json
{
  "version": 1,
  "entries": [
    {
      "rule": "NIV-006",
      "file": ".mcp.json",
      "node": "browser",
      "reason": "Version is pinned by the container image; tracked in OPS-142",
      "expires": "2027-03-31",
      "acceptedBy": "Jane Doe"
    },
    {
      "rule": "NIV-005",
      "file": "**/settings.json",
      "pointer": "/permissions/allow",
      "reason": "Research agent; runs in a sandbox without credentials",
      "expires": "2027-01-15"
    },
    {
      "rule": "NIV-011",
      "fingerprint": "0123456789abcdef",
      "reason": "...",
      "expires": "2027-02-01"
    }
  ]
}
```

- `rule` (required): the rule ID. NIV-000 ("could not be evaluated") cannot be accepted.
- Location: `file`, a path relative to the project (`*` and `?` within one folder, `**` across
  folders), optionally narrowed by `pointer` (the JSON pointer shown in the report, or a parent of
  it) and `node` (MCP server, n8n node or subagent name). Or instead `fingerprint`: the finding's
  `partialFingerprints["nivoryn/v1"]` from `--format sarif`.
- `reason` and `expires` (`YYYY-MM-DD`) are required; `acceptedBy` is optional. An entry applies
  through its expiry day in UTC and stops the day after, on every machine alike.

Matching findings move to `accepted` in the JSON result, are listed under "Accepted risks" with
their reason and expiry in the terminal, HTML and PDF reports, are SARIF results with an
`accepted` suppression and the reason as justification, and do not count for `--fail-on`. An
expired entry accepts nothing (its findings fail the gate again) and is reported as a warning, as
are entries that match nothing and expiries more than a year ahead. An invalid file stops the scan
(exit code `2`); error messages name the entry and field, never the file's values.

`npx nivoryn ignore add NIV-006 --file .mcp.json --node browser --reason "..." --expires 2027-03-31`
adds an entry (and creates the file). Review changes to this file like code: whoever can edit it can
hide a finding from the gate until the entry expires. When scanning a repository you do not trust,
add `--no-ignore-file`.

## Client report for agencies

`npx nivoryn report -s scan.json --client "Acme Ltd" --prepared-by "Your Agency" -o acme.html`
(or `--format pdf`; `scan --format html|pdf` takes the same flags) writes a hand-over report for a
client: a cover with client, agency, date and scanner version; a one-paragraph summary in plain
words; findings grouped by severity with how to fix each one; the accepted risks with reason,
expiry and who accepted them; and what was and was not checked. The only mention of NIVORYN is a
footer line. Names and reasons are HTML-escaped, stripped of terminal escape codes and redacted
like every other report field.

PDF output (`--format pdf`) needs a headless Chromium: install `playwright-core` and run `npx playwright install chromium`, or set `NIVORYN_CHROMIUM_PATH`.

## For teams

For one repo and one person, this scanner is complete. For a company, `nivoryn scan --owner
ana@acme.com --device ana-mbp --team payments` (or `NIVORYN_OWNER`, `NIVORYN_DEVICE`,
`NIVORYN_TEAM`) adds a `context` block to the JSON result: the labels, the repo remote without
credentials, and the scan time. Without these flags nothing is added. Every JSON result also has an
`inventory` block (MCP servers with pinning and auth, permission modes, hook executables, skills,
n8n workflows; names and counts only, no values).

NIVORYN Team (merge many results into one org record, check an org policy in CI, report drift,
write an auditor evidence pack, all offline) is a separate product in a pilot. It is not part of
this package and is not on npm yet. `nivoryn team` only says so and points to the pilot page:
https://getnivoryn.com/team.

## Not a guarantee

This is a static configuration review. A clean result means none of the specific patterns NIVORYN checks were found in the files it could read. It does not test runtime behaviour, server code, OAuth scopes or prompt-injection resilience. Every report lists what was not checked.

Need a human-verified review for a client? See https://getnivoryn.com/security-review.

License: Apache-2.0
