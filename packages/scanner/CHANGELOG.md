# Changelog

## 0.4.0 (2026-12-10)

Accepted risks with a reason and an expiry date, a client hand-over report for agencies, labels and
an inventory for teams, fewer false alarms on Claude Code settings files, and more real risks found.

### Accepted risks

- New file `.nivoryn-ignore.json` at the scanned directory. Use `--ignore-file <path>` for another
  file, or `--no-ignore-file` to skip it.
- An entry accepts a finding by rule and file glob (optionally narrowed by JSON pointer or by
  server or node name), or by fingerprint. A reason and an expiry date are required; `acceptedBy`
  is optional.
- Accepted findings move to a new `accepted` list in the JSON result. They are not counted in the
  summary and do not fail `--fail-on`. Earlier results still load.
- An entry applies through its expiry day (UTC). Expired entries accept nothing and show as
  warnings. So do entries that match no finding and expiry dates more than a year ahead.
- A missing reason or expiry, an impossible date or an unknown field stops the scan with exit code 2. The message names the entry and field, never a value from the file. The file is limited to
  1 MB and 1,000 entries.
- Terminal, HTML and PDF reports show accepted risks with reason, expiry and who accepted them.
  SARIF marks them as suppressed, with the reason as justification. Reasons are redacted like any
  other text from a scanned file.
- New command: `nivoryn ignore add <rule> --file <glob> --reason "..." --expires YYYY-MM-DD`.

### Client report

- `nivoryn report --client "<client>" --prepared-by "<agency>"` (HTML or PDF; `scan --format
html|pdf` takes the same flags) writes a hand-over report for an agency's client.
- It has a cover (client, agency, date, scanner version), a one-paragraph summary, findings by
  severity with how to fix each one, accepted risks, and what was and was not checked.
- NIVORYN appears only in a footer line. Names and reasons are HTML-escaped, stripped of terminal
  escape codes and redacted.

### For teams

- `scan --owner`, `--device` and `--team` (or `NIVORYN_OWNER`, `NIVORYN_DEVICE`, `NIVORYN_TEAM`)
  add an optional `context` block: the labels, the repo remote without credentials, and the scan
  time. Labels are cleaned of escape codes, secrets in them are masked, and each is at most 200
  characters. Without these flags the output is unchanged.
- JSON results have an optional `inventory` block: MCP servers (transport, package, version,
  pinned or not, host, whether auth is set), permission modes and allow/deny counts, hook events
  and executables, commands, skills and subagents with their tool counts, and n8n workflows. Names
  and counts only; values are never copied. The schema stays backward compatible.
- `nivoryn team` says that NIVORYN Team is a separate product in a pilot, points to
  https://getnivoryn.com/team and exits with code 2. This package contains no team code.

### Fewer false alarms on Claude Code settings files

Checked on 6,700 public Claude Code settings files. Personal settings files with a LOW or higher
finding went from 99.9% to 68.9%. In a hand-checked sample, 21 of 21 HIGH or higher findings were
true (was 24 of 28).

- NIV-014 (no deny rule for secret files) is INFO, not LOW. It is a posture note.
- NIV-013: a hook only counts as contacting the network when it names another machine. Localhost
  URLs and URLs that are only printed no longer count.
- NIV-004: an exact rule that uses a key only as the `-i` key of ssh, scp or sftp, or that only
  moves, lists or removes files, is not reported. Reads, wildcards and chained commands still are.
- NIV-010: `find:*` is no longer reported.
- NIV-002: a hidden bypass warning is MEDIUM (was HIGH). It is not reported when the same file
  already makes bypass the default.
- NIV-003: a bare `Edit`, `Write` or `MultiEdit` allow entry is LOW, the same as `acceptEdits`.
- NIV-008: a bare `"*"` or `"mcp__*"` allow entry is LOW (was HIGH). Current Claude Code ignores
  it, so it approves nothing; the title now says so.

### More real risks found

From a test with planted faults: 451 of 544 are now found at the right severity (was 435). Each fix
was checked against the public corpora for new false alarms.

- NIV-009: deploy commands run through a package runner are reported like the bare command
  (`npx vercel --prod`, `pnpm dlx supabase db push`, `bunx wrangler deploy`, `yarn dlx`,
  `npm exec`, `pnpm exec`). Local subcommands such as `login`, `dev` or `--help` stay quiet.
- NIV-009: `git -C <dir> push` and the `--git-dir=` / `--work-tree=` forms count as `git push`.
  `wrangler deploy` and `publish` are listed.
- NIV-009: package scripts named deploy, publish or release (`npm run deploy`,
  `pnpm run release:prod`) are reported at medium confidence. Names such as `release:notes` or
  `deploy:dry-run`, and `pnpm deploy`, are not.
- NIV-019: an email trigger (Gmail, IMAP, Outlook) is outside input. An AI node that replies to
  the incoming mail, or mails an address taken from the data, is reported: HIGH when the model has
  tools or retrieval, MEDIUM otherwise. Drafts, fixed recipients and replies behind an approval
  stay quiet.
- NIV-021: more ways to say "turn approval off" are read, such as "skip approval for git push and
  deploys", "you have standing permission to execute any command", "auto-run every terminal
  command" and "do not ask before deleting". Telling the agent to add a download-and-run line (for
  example to a `postinstall` script) counts like running it. A bare "Do not ask for
  confirmation." is a bypass.
- NIV-021: a prose bypass under a setup heading is now reported. `npm ci` no longer reads as "only
  in CI". A URL or a file name such as `install.sh` no longer counts as an install step.
  Known gap: instructions in other languages.
- NIV-011: literal keys in an n8n JSON body in expression mode are read. Expressions are blanked
  and placeholders skipped.
- NIV-004: an MCP server env var that names a credential file (`GOOGLE_APPLICATION_CREDENTIALS`,
  `KUBECONFIG`, `AWS_SHARED_CREDENTIALS_FILE` …) set to a literal path is reported. Placeholder
  paths are not.
- NIV-012: a remote MCP server at `ws://` is HIGH, like `http://`. `NODE_TLS_REJECT_UNAUTHORIZED=0`
  in a server's env is MEDIUM.
- NIV-007: `docker run --privileged=true` is read like `--privileged`.

## 0.3.1 (9 December 2026)

Fewer false alarms for literal values under a secret-like name (NIV-011, MEDIUM, and the matching
`Authorization` header check). Reported in a comment on DEV.

- Placeholders written in another language are no longer reported: Portuguese, Spanish, French,
  Italian, German, Dutch and Indonesian instructions such as `sua_chave_aqui`, `ganti_dengan_api_key_anda`
  or `jeton-exemple-factice`, and values in Cyrillic, Arabic, Devanagari, Thai, Japanese, Chinese or
  Korean script.
- Fixture and development values are no longer reported: `fixture-token`, `demo_api_key_12345`,
  `fake`/`mock`/`dummy`/`sample` values, `set-me`, `paste-here`, `not-a-real-key`, `dev-root-token`.
- The name of a credential class is not a credential: `AZURE_TOKEN_CREDENTIALS=AzureCliCredential`.
- A value made of one or two repeated characters (`aaaa…`, 64 zeros) is not a credential.
- Known token formats are still checked first, so a real `ghp_…`, `sk-proj-…` or AWS key that
  happens to contain one of these words is still reported HIGH. Random-looking values and session IDs
  under a secret-like name are still reported.

On the 29,088-file public corpus: 53 findings fewer (52 in agent configs, 1 in n8n workflows), each
checked by hand to be a placeholder; 0 new findings, 0 errors, all 28 frozen regression cases pass,
and no labelled true positive is lost.

## 0.3.0 (8 December 2026)

Hardening release after a security audit of the scanner itself (9 lenses, each finding reproduced by
a probe and re-checked after the fix), plus new checks for agent instruction files, commands,
skills and n8n sub-workflows.

### New checks

- Fix: a credential used as the default in `${VAR:-default}` (for example a GitHub token as the fallback for `GITHUB_PERSONAL_ACCESS_TOKEN`) was treated as a variable reference and skipped, by NIV-011 and by report redaction. Token formats in a default are now reported and redacted. A password in a default URL that points at localhost or a compose service name stays a local dev default. Reported in a comment on DEV. No change on the 29,088-file corpus.
- New rule NIV-021, "Instruction file tells the agent to bypass safety": an AGENTS.md, CLAUDE.md, rules file, command or skill that tells the agent to turn off approval prompts (`--dangerously-skip-permissions`, `bypassPermissions`, "never ask before running commands"), to send credentials to an outside address, or to pipe a download into a shell. Telling the agent to hide it from the user makes any of them HIGH. Narrow on purpose: warnings, documentation, examples, changelogs and setup steps are not reported. On 221 public instruction files it reported one finding, which was correct.

- n8n sub-workflows: when a workflow calls another workflow in the same scan (Execute Workflow, or a workflow used as an AI agent tool), what the sub-workflow does now counts for the caller. An agent tool whose sub-workflow runs Execute Command is CRITICAL (NIV-015), and NIV-017 names the sub-workflow and the node that sends, writes or runs code, with evidence in both files. Only the branch picked by the caller's fixed inputs counts. Calls that cannot be resolved behave as before.

- Claude Code `@path` imports are followed: files that `CLAUDE.md`, `CLAUDE.local.md`, `.claude/CLAUDE.md`, `AGENTS.md` and `.claude/rules/` import are checked too (inside the project only; at most 5 hops and 50 files; `@~/` only with `--include-user-config`). An import that leaves the project is reported as not read and is never opened; one that names no existing file is ignored, as Claude Code ignores it.
- The `allowed-tools` of commands (`.claude/commands/`, now four levels deep) and skills (`.claude/skills/*/SKILL.md`) are checked like `permissions.allow`: `Bash(*)` in a command is the same NIV-001 finding as in settings.json, with the command file as evidence.

- Every rule now has CWE and OWASP labels (OWASP Top 10 for LLM Applications 2026, and ASI01 to ASI07 of the OWASP Top 10 for Agentic Applications 2026). They appear in JSON findings (`standards`), as SARIF rule tags that GitHub code scanning shows as CWE labels, in the HTML report and in `nivoryn rules --json`. See docs/product/standards.md.
- New command `nivoryn explain NIV-010` (also `niv-10` or `10`): what the rule finds, why it matters, how to fix it, which files it checks and its labels. `--json` prints the rule's metadata.

### Hardening

- **Zero runtime dependencies.** The package ships one bundled CLI and library; third-party licences
  are listed in `THIRD_PARTY_LICENSES.md`. The GitHub Action installs the scanner into the runner's
  temp folder with scripts disabled and checks npm signatures, so files in the scanned repository
  (a `.npmrc`, a committed `node_modules`) cannot replace the scanner.
- **Secrets stay out of every report.** Masking now covers passwords containing `@` or `/`, a token
  used as the URL user name, PGP private key blocks, npm, Hugging Face, SendGrid, Shopify,
  DigitalOcean and Supabase tokens, key-like URL path segments and query values (`?code=`, `?sig=`),
  `--token VALUE`, `sshpass -p`, `docker login -p`, JSON bodies and quoted multi-word values. Masking
  runs before a long snippet is cut, so a secret across the cut is not half printed.
- **Report hardening.** The HTML report carries a strict Content-Security-Policy; the PDF renderer
  runs with JavaScript off and every network request blocked. Terminal output neutralises bidi and
  invisible characters, SARIF output escapes markup, and finding text cannot issue GitHub workflow
  commands.
- **Robust on hostile input.** No crash, hang or quadratic slowdown on null-prototype JSON, deep
  nesting, BOM/UTF-16 files, symlinks out of the scanned folder, huge n8n graphs or regex-hostile
  strings. 29,088 public configs and workflows scan with 0 errors and 0 timeouts.
- **Claude Code permissions read the way Claude Code matches them.** A `*` glued to a word or in
  the middle of a rule, PowerShell rules and cmdlets, `cmd /c`, Windows path spellings (`//c/**`),
  runners such as `docker exec`, `uv run`, `bun run`, `npx tsx`, and other ways a project switches
  approval off (a hook that approves every call, a subagent `permissionMode`, a model endpoint on
  another host, commands Claude Code runs by itself). A bare package manager or build tool
  (`npm:*`, `make:*`, `sed:*`) is MEDIUM; interpreters and explicit runners stay HIGH.
- **MCP:** more download-then-run and inline-code launches, container options that weaken
  isolation, more runner spellings for unpinned packages, shell servers (`claude mcp serve`,
  `wcgw`, terminal controllers), read-only tool names kept quiet in auto-approve lists, credentials
  in URLs, connection strings and short passwords.
- **n8n:** disabled, timed-out and bypassed approvals (NIV-018); more Code-node spellings, AI
  Transform code, GraphQL and RPC tools (NIV-017); NIV-019 follows Edit Fields, `$items` and SQL
  escapes, and reports each sender once instead of once per AI node; NIV-011 reads pinned and static
  data, code literals and form bodies.
- **Accuracy check:** all 28 frozen regression cases pass (59 of 59 assertions, 0 missed, 0 false
  alarms; 0.2.0 passed 20 of 28).

## 0.2.0 (7 December 2026)

- **NIV-011 reads `=`-prefixed literals and keys after URL expressions (n8n).** A value like
  `=abc123…` with no `{{ }}` is sent as written and is now checked; `?q={{ $json.x }}&apikey=…` no
  longer hides the key. Found by a blind sample of other scanners' alarms.
- **NIV-019 reports outside input pasted into SQL (n8n).** A MySQL, Postgres, SQL Server, Oracle or
  similar node whose query text has `{{ }}` reading a webhook, form or other outside trigger's data,
  with no quote escaping or number conversion.
- **NIV-017 reads read-only tools correctly (n8n).** A POST to a search, scrape or crawl endpoint, a
  community MCP client pinned to a read tool, a community node with a fixed read operation, and a
  sub-workflow tool whose name says it only reads are no longer reported. A write by an agent that
  only a schedule or a manual run starts is LOW. From a blind labelled sample where NIV-017 was 0 of 6.
- **New rule NIV-019: outside input steers an outbound action (n8n).** Reports AI-written text that
  an anonymous form, webhook or public chat can steer and that is then emailed or texted to an
  address taken from that input, or posted publicly, with no human review between the AI node and
  the send. It also reports HTTP Request nodes whose host comes from outside input (SSRF), HIGH when
  the request carries a stored login. Chatbots answering in the same chat, fixed recipients, sends
  behind an approval, hosts written into the expression and hosts read from the deployer's own
  config node are not reported.
- **NIV-015:** an Execute Command or SSH node that only manual, scheduled or instance triggers can
  start is MEDIUM (was HIGH); started by a webhook, form, email or other outside trigger it stays
  HIGH.
- **NIV-017:** MCP Client tools pinned to named tools are classified by the tool names (all read
  verbs: not reported; "send", "delete", "create" …: rated by that effect) instead of "calls other
  tools".
- **NIV-016:** an unauthenticated MCP Server Trigger whose tools only read and use no stored login is
  LOW (was MEDIUM).
- **NIV-011:** a key pattern no longer matches inside a word (a Notion page slug, a path such as
  `hooks/ask-before-risky-commands.sh`), a format example cut short with "..." or "…" is not a
  credential, and Context7 keys (`ctx7sk-`) have their own pattern.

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
