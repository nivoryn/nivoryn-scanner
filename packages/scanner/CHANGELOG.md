# Changelog

## 0.1.4 (December 2026)

- **Baselines: fail CI only on new findings.** `nivoryn scan --baseline <file>` compares the scan
  with an earlier `nivoryn scan --format json -o <file>` result, so an existing project can adopt
  `--fail-on` without fixing every finding first. Each finding is marked:
  - `unchanged`: the same rule reports the same title in the same file as a baseline finding, at the
    same location (JSON pointer) or, after an entry before it was added or removed, at a shifted
    one (`/permissions/allow/3` becoming `/permissions/allow/2`, an n8n node index moving).
  - `updated`: only with a baseline from another nivoryn version: same rule, file, location and
    evidence as a baseline finding, a different title (the scanner's wording changed), and not
    more severe. Findings without a location are never matched this way.
  - `new`: everything else. That includes a finding that became more severe (fail closed) and a
    different value in the place of a baselined one, such as `Bash(rm:*)` replacing
    `Bash(python3:*)` in the same allow-list slot: within one version a different title at the same
    place means a different configured value, never a rewording.
  - Duplicates count: two identical findings against one in the baseline are one unchanged and one
    new. The result does not depend on the order of findings. "Configuration not evaluated"
    diagnostics (NIV-000) are not compared.
- **`--fail-on` with a baseline counts only new findings.** A file that cannot be evaluated still
  fails the gate, baseline or not (`--allow-incomplete` as before).
- **Exit codes:** a baseline that is missing (including an empty `--baseline ""`), unreadable,
  larger than 50 MB, not valid JSON (or UTF-16, as a PowerShell `>` redirect writes it) or not a
  NIVORYN scan result stops the scan with exit code 2 and says which file and what is wrong, without
  printing its contents. A baseline from another nivoryn version or another project only adds a
  note on stderr.
- **Output:** JSON keeps every finding, adds `baselineState` to each finding except NIV-000
  diagnostics, and adds a `baseline` summary (new, unchanged, updated, and baseline findings no
  longer present). SARIF results carry `baselineState` (`new`, `unchanged` or `updated`) for tools
  that read it. GitHub code scanning does not use this property, so findings already in the
  baseline still show as alerts there. Fixed findings are never written as `absent` results.
  Without `--baseline`, SARIF output is unchanged, fingerprints included. The terminal report shows
  a `Baseline` line and lists only new findings (`--verbose` also lists the others, tagged
  `[baseline]`); summary counts still cover every finding. Other formats print a one-line
  comparison on stderr. HTML and PDF reports are unchanged.
- **Report schema:** `baselineState` and `baseline` are optional additions; reports from 0.1.1 to
  0.1.3 still validate and work as baselines. The schema version stays 1.0.
- **GitHub Action:** new `baseline` input (passed to the scan as an environment variable, like the
  other inputs). The action runs `nivoryn@0.1.4` by default.
- **Rule text corrected (NIV-018).** The risk text no longer says that "about 1 in 4 approval steps"
  in public n8n templates had one of these gaps. Our own audit could not reproduce that figure, so
  it is removed. What the rule detects is unchanged.

## 0.1.3 (December 2026)

- **SARIF output.** `--format sarif` (also in `nivoryn report`) writes SARIF 2.1.0 for GitHub code
  scanning and other SARIF tools: every rule with its risk, fix and documentation link, one result
  per finding in a project file, stable fingerprints so GitHub tracks a finding across runs, and
  `security-severity` so GitHub ranks them. Findings in user-level files are counted in a
  notification instead of being uploaded. Validated against the OASIS SARIF 2.1.0 schema.
- **GitHub Action:** `actions/setup-node` is pinned by commit SHA (v4.4.0), and the action runs
  `nivoryn@0.1.3` by default.

## 0.1.2 (December 2026)

Packaging and GitHub Action hardening. No change to scan results.

- **GitHub Action:** inputs reach the scan step as environment variables instead of being pasted into
  the shell script, so a crafted input cannot run commands. The action now runs the npm version it
  was released with (`0.1.2`) instead of `latest`, and accepts only an exact version in `version`.
  Node 22.
- **npm package:** published with `pnpm publish` and npm provenance, so `workspace:*` development
  dependencies are no longer left in the published `package.json`, and the package links to the
  workflow run that built it.

## 0.1.1 (December 2026)

**Security fix: upgrade from 0.1.0.**

- **Secrets in output (fixed).** 0.1.0 could print a password verbatim in a finding title when it
  appeared in a command, for example `mysql -pSECRET` in a Claude Code permission rule. Passwords in
  `mysql`/`mysqldump -p…`, `curl -u user:…`, `*PASS=…` assignments and `user:password@` in any
  connection string (MySQL, MongoDB, Redis, AMQP, …) are now redacted everywhere and reported as
  NIV-011 credentials. MCP env keys such as `DB_PASS` now count as secret-like.
- **`--fail-on` fails closed.** A CI gate no longer passes when nothing was checked. If a file could
  not be evaluated (too large, invalid JSON in a workflow folder) or no supported configuration was
  found, `--fail-on` exits 1 and says why. `--allow-incomplete` restores the old behaviour.
- **NIV-018 (approval that doesn't stop the action) understands IF branches.** It now catches an
  action on the Decline branch that the Approved branch also reaches, swapped branches, and
  approvals hidden behind a formatting Code node or an unrelated IF. Decline-only notifications and
  retries stay quiet.
- **NIV-017 (agent tools with side effects) rebuilt from n8n's own node definitions.** Every
  operation of 292 node types is classified as read, write, send, delete or money, including the
  defaults that exports leave out. Severity follows impact. Tools exposed through an MCP Server
  Trigger, and tools on any node that accepts tools (not only the Agent node), are now checked.
  HTTP GET and model-chat tools are no longer flagged.
- Repository moved to https://github.com/nivoryn/nivoryn-scanner.
