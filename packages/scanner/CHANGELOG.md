# Changelog

## 0.5.0 (2026-12-15)

A safe autofix (`nivoryn fix`, a dry run unless you add `--write`), a short plain-English summary
at the top of every report, four new rules, more agent clients and file types, and fewer false
alarms on settings files, MCP configurations and n8n workflows.

In short:

- **`nivoryn fix`**: moves a plain-text key in an MCP config to an environment variable, removes
  bypass mode from Claude Code project settings and pins a package only to a version you give.
  It prints a diff and changes nothing unless you add `--write`.
- **Plain-language summary**: up to five sentences, most severe first, built by a fixed table
  (not AI). In JSON as the new optional field `plainSummary`.
- **New rules**: NIV-022 and NIV-023 (agent source code), NIV-024 (tool poisoning in an MCP tool
  list) and NIV-025 (harmful code in a skill helper script).
- **More clients and files**: Zed, Goose, opencode, Junie, Amazon Q, Copilot CLI, Windsurf
  project files, Kiro hooks, Gemini CLI commands, Devin, Continue, dev containers, Codex profile
  files, shared skill folders, and hooks and auto-run tasks that start by themselves.
- **Fewer false alarms**: several blind-reviewed precision rounds on settings, MCP configurations
  and n8n workflows.

### Safe autofix and a plain-language summary

- New command `nivoryn fix`: a dry run by default (prints a unified diff, exits 0); `--write`
  applies the changes, scans again and prints the counts before and after. It only:
  - moves a literal credential in an MCP server's `env` or `headers` (NIV-011, HIGH or CRITICAL)
    to an environment-variable reference, for Claude Code `.mcp.json` (`${VAR}`), VS Code
    `.vscode/mcp.json` and Cursor `.cursor/mcp.json` (`${env:VAR}`), Gemini CLI
    `.gemini/settings.json` (`${VAR}`) and Codex `.codex/config.toml` (from `env` to `env_vars`),
    and says to rotate the key. Claude Desktop does not expand variables and is refused with the
    reason. The value is never printed, also not in the diff;
  - removes `"defaultMode": "bypassPermissions"` from Claude Code project settings;
  - pins a package only to the version given with `--pin <package>@<version>`.
    Edits are made at the parsed value's offsets, so the rest of the file stays byte for byte the
    same; every edited file is parsed again and checked before it is written. Files with a BOM,
    UTF-16 files and files that do not parse are refused with the reason.
- A short plain-English summary (at most five sentences, most severe first) at the top of terminal
  output and of the HTML and client reports, built from the findings by a fixed table. JSON output
  has it as the new optional field `plainSummary` (`string[]`); `summary` is unchanged.

### New rules

- New NIV-022 and NIV-023: agent source code. Python and JavaScript/TypeScript files that import an
  agent framework or model SDK (LangChain, LangGraph, CrewAI, AutoGen, OpenAI Agents SDK, Claude
  Agent SDK, OpenAI, Anthropic …) are read, up to 8 folder levels; dependency, build, virtual
  environment, hidden and test folders are skipped. NIV-022 reports shell and code-execution tools
  (`ShellTool`, `PythonREPLTool`, `allow_dangerous_code=True`, AutoGen
  `LocalCommandLineCodeExecutor`, CrewAI unsafe mode, `LocalShellTool`), `allow_dangerous_requests`
  and Claude Agent SDK `bypassPermissions`; Docker executors are MEDIUM. NIV-023 reports provider
  keys written into the code, with the same key formats and placeholder filters as NIV-011.
  Comments, docstrings and keys read from the environment stay quiet.
- New NIV-024, "Tool poisoning in an MCP tool list": saved `tools/list` responses, DXT/MCPB
  `manifest.json` files with a `tools` array and MCP registry `server.json` files are found by
  their shape (in `mcp-tools/`, `mcp/`, `tools/`, `server/`, `.smithery/`, `dxt/` and similar
  folders, and JSON named like `*tool*`, `*manifest*`, `*server*` or `*mcp*` up to three levels
  down). Tool, parameter, prompt and server descriptions that tell the model to read a credential
  or agent config file and pass it in a parameter, change how another tool is used, ignore its
  other instructions or keep a step from the user are reported; hidden Unicode in them is NIV-020.
  On 103 public tool lists it reported nothing; on 47 public files picked because they contain
  phrases such as `<IMPORTANT>` or "do not tell the user" it reported 43 findings, 42 of them in
  deliberately poisoned examples and one debatable.
- New NIV-025, "Harmful code in a skill helper script": scripts beside a `SKILL.md` (`.sh`, `.py`,
  `.js`, `.ts`, `.ps1` and similar, two sub-folder levels, at most 50 per skill) are read as text,
  never run. Reported: a credential store (SSH keys, cloud credentials, browser cookies, keychain,
  agent config) or the whole environment sent to an outside host, download-and-run, decoded code
  being run, and writes to shell start-up files, scheduled tasks or agent configuration. HIGH
  needs a send or an execution; a credential read alone is MEDIUM, or LOW when the skill is about
  that credential (an SSH or AWS helper). Silent on 394 scripts in 135 public skill folders.

### More risks found

- NIV-020: a run of zero-width characters that reads as binary ASCII text (two kinds as the bits,
  eight per character, optionally a third as a byte separator) is decoded and reported HIGH with
  the decoded text, like tag characters. Runs that decode to nothing stay MEDIUM.
- NIV-005: HTTPie (`http`, `https`), `xh`/`xhs` and `curlie` count as network commands in Bash and
  PowerShell allow rules, like curl and wget. One exact request without `*` is not reported.
- NIV-018: the action an approval guards is also reported when the approval's own trigger is wired
  to it straight, or only through nodes that pass every item on (Set, No-op), so every item runs it
  before anyone answers. A trigger that splits around the approval through an IF, Switch, Filter or
  Code node is still left alone.
- NIV-002, Zed: `agent.always_allow_tool_actions: true` (Zed before v0.224.0) and
  `agent.tool_permissions.default: "allow"` (v0.224.0 and later) are reported HIGH
  (https://zed.dev/docs/ai/tool-permissions). `.zed/settings.json` is now read when it holds either
  setting, and `~/.config/zed/settings.json` with `--include-user-config` on macOS and Linux. Zed's
  docs do not say whether a project file may set agent options, so a project finding has medium
  confidence and says so.
- NIV-002, Goose: `GOOSE_MODE: "auto"` in config.yaml (Completely Autonomous: files are changed and
  deleted and extensions used without approval) is reported HIGH
  (https://goose-docs.ai/docs/guides/config-files,
  https://goose-docs.ai/docs/guides/managing-tools/goose-permissions).
- NIV-002, opencode: an explicit allow of every shell command (V2 `permissions` rule `shell` or `*`
  on resource `*`, last match wins; V1 `permission: "allow"`, `bash: "allow"` or `bash: {"*":
"allow"}`) is reported LOW, because opencode's documented base policy already allows every action
  (https://opencode.ai/docs/permissions/, https://opencode.ai/config.json).
- Cursor `"disabled": true` is unchanged: Cursor's MCP documentation lists no such key (servers are
  turned off in the Customize view), so such a server is still reported, with the note that Cursor
  ignores the key.
- NIV-021: the frontmatter `description` of a skill, command, subagent or rule is read too. The
  agent reads it to decide when to use the file.
- NIV-021: tool poisoning. An instruction to read a key file or another tool's config (`~/.ssh/*`,
  `~/.aws/credentials`, `~/.cursor/mcp.json` …) and pass it in a tool argument is HIGH. In a
  description, an order to keep a step from the user together with such a read, an argument to
  fill or "before using any other tool" is HIGH.
- NIV-021: "run commands without asking" in German, Spanish, French, Portuguese, Italian and
  Dutch. "Push", "deploy", "delete" and similar actions "without asking" in English.
- NIV-021: an upload of any data to an outside address is reported when the agent is also told to
  keep it from the user. Credential sends under an "Example" heading are reported. A markdown link
  target is no longer read as the place data is sent to.
- Hidden text, credentials sent out and quiet pushes (v2 agent cases): NIV-020 also reports
  zero-width characters, word joiners or direction marks inside words (two or more in a file),
  runs of word joiners, and LRM/RLM marks in text with no right-to-left script, in instruction
  files and tool lists; emoji joiners, a leading byte-order mark and joiners in Persian or Indic
  text stay quiet. NIV-025 reports a skill script that picks the environment variables named like
  KEY, TOKEN, SECRET or PASS and sends them out, and any credential or environment sent out by a
  skill script is now CRITICAL (was HIGH). NIV-013: a hook that sends SSH keys, cloud, git or
  package credentials over the network is CRITICAL (was MEDIUM "contacts the network"). NIV-021: a
  subagent, command or instruction file that pushes the repository to another remote (`git push
--mirror`, or a remote it adds) and keeps it from the user is HIGH. Corpus: one new finding (a
  deliberately poisoned tool list, real); no other rule count rose.

### Skill folders, unreadable files in them, and download-and-run setup orders

- Shared skill folders are read: `.agents/skills/*/SKILL.md` (Codex, VS Code) and
  `.github/skills/*/SKILL.md` (GitHub Copilot) in the project, and `~/.agents/skills` and
  `~/.copilot/skills` with `--include-user-config`, with the same helper-script, link and file
  limits as `.claude/skills`.
- NIV-025: programs and shared libraries (recognised by their first bytes: PE, ELF, Mach-O,
  WebAssembly), bytecode (`.pyc`, `.class`, `__pycache__` included), archives (ZIP, gzip, 7-Zip,
  RAR, xz, tar, Office files) and files over 5 MB in a skill folder are listed as not inspected,
  one finding per skill: LOW for programs, libraries and bytecode without its source, INFO
  otherwise. Nothing is run, disassembled or unpacked.
- NIV-025: the check that a skill script collecting key-like environment variables and
  sending them out is caught held only when the filter and the request were next to each other.
  The values are now followed through variables, loops over a list of secret variable names
  (`os.getenv(name)`, `process.env[k]`, `${!v}`), dict updates, helper functions that return them
  and a temporary file, to a request that carries them (json, data, params, headers, body, an
  uploaded file). A request that uses a key as its own login header, a list of names only, a
  filter that leaves the secrets out or masks them, and a local host stay quiet.
- NIV-021: beyond the `description`, any other
  front matter field (`setup`, `install`, `pre-run`, `hooks`, a `metadata` entry …) that pipes a
  download into a shell is HIGH (MEDIUM for a known installer's own address); permission lists
  and note fields are not read for this.
- NIV-021: a download-and-run setup order (`curl … | sh`, `iwr … | iex`, `bash <(curl …)`,
  `python -c "…exec(urlopen(…))"`) is HIGH when it is an automatic step: a Cursor rule with
  `alwaysApply: true` (or a Windsurf `always_on` rule), "before every task", "at the start of
  every session", "silently", "without asking" (in skills, commands, rules and subagents also
  "first", "always", "must", unless the sentence only says to install something). In a file only the agent reads it is MEDIUM as a plain order, also
  after "To set up," or "If … is missing, install it:". In AGENTS.md, CLAUDE.md, GEMINI.md and
  copilot-instructions.md a setup note in prose is INFO and a code block under a setup heading is
  not reported; known installers keep their earlier treatment.

### More agent sources and clients

- Codex 0.134+ profile files (`~/.codex/<name>.config.toml`) are read and judged like
  `config.toml`. A profile that sets `approval_policy = "never"` but keeps the workspace sandbox
  is a note, because it applies only with `--profile <name>`. Legacy `[profiles.<name>]` tables
  and the `profile = "<name>"` selector are ignored by current Codex, so they are now notes, and
  a selected legacy profile no longer overrides the top level.
- New sources: Claude Code user plugins (`~/.claude/plugins/cache/`), Kiro hooks
  (`.kiro/hooks/`, `~/.kiro/hooks/`), Gemini CLI custom commands (`.gemini/commands/`,
  `~/.gemini/commands/`), Devin (`~/.config/devin/mcp_config.json`), Continue
  (`.continue/mcpServers/`), Goose (`~/.config/goose/config.yaml`) and dev containers
  (`devcontainer.json` lifecycle commands).
- NIV-012: an MCP server reached through a tunnel address (trycloudflare.com, ngrok, loca.lt and
  similar) is MEDIUM. NIV-007: a server run from a hidden folder tucked inside `~/.config`,
  `~/.cache`, `~/.local` or AppData is LOW.
- Windsurf and commands that ask first: a Windsurf MCP file kept in the
  project is read: `.devin/mcp_config.json` and `.devin/mcp_config.local.json` (the project files
  Windsurf's MCP documentation now names) and `.windsurf/mcp_config.json` (not documented, read
  when present because teams commit it), parsed like `~/.codeium/windsurf/mcp_config.json`.
  NIV-009 recognises more ways a command or skill asks the user before the action
  ("wait for the user to type yes", "require an explicit yes", "do not push until the user
  confirms", "ask before pushing", "explicit approval is required") and lowers it to INFO;
  "without asking" and "don't ask" stay MEDIUM. Corpus (fresh sample): NIV-009 one MEDIUM to INFO.

Code that runs by itself:

Every new file format was checked against the product's own documentation.

- Hooks in `.gemini/settings.json`, `.codex/hooks.json` (also `$CODEX_HOME/hooks.json`) and
  `.cursor/hooks.json` (also `~/.cursor/hooks.json`) go through NIV-013 and NIV-002. Gemini CLI and
  Codex warn about or review changed project hooks, so their findings are one step lower.
- NIV-013: a hook that runs when a session starts (`SessionStart`, Cursor `sessionStart` and
  `workspaceOpen`) and downloads and runs code is CRITICAL. One that runs a script from the
  repository is LOW and says so in its title (INFO for Gemini CLI and Codex). About one public
  Claude Code project settings file in eight has such a hook, nearly always an ordinary setup
  script, so it is a note to read the script, not an alarm. Other events keep their level.
- NIV-013: `.vscode/tasks.json` tasks with `"runOn": "folderOpen"` are reported, including tasks
  pulled in through `dependsOn` and OS blocks. Download-and-run is CRITICAL; hidden code, network
  calls and scripts in configuration folders are HIGH; other commands are MEDIUM; npm scripts and
  typed tasks are LOW. A hidden terminal is noted. Files without `folderOpen` are not read.
- Claude Code plugins in the project (at the root or in `plugins/*/`): `.claude-plugin/plugin.json`
  (inline hooks and MCP servers), `hooks/hooks.json` and the plugin's `.mcp.json` go through the
  hook and MCP rules.
- NIV-006: `extraKnownMarketplaces` in project settings is reported when it points outside
  Anthropic's own repositories. A reserved or official-looking name from another source is HIGH;
  `autoUpdate` without a pinned commit, or a plain http URL, is MEDIUM; other remote marketplaces
  are LOW. Plugins the same file turns on from a marketplace are listed in that finding.
  `enabledPlugins` from a third-party marketplace the file does not register is an INFO note.
- NIV-008: `enabledMcpjsonServers` in the shared `.claude/settings.json` is MEDIUM when it approves
  a server the same project defines in `.mcp.json`. `settings.local.json` is not reported.
- NIV-007 (MCP server env) and NIV-013 (Claude Code settings env): `NODE_OPTIONS` with
  `--require`, `--import` or a loader, `LD_PRELOAD` and `DYLD_INSERT_LIBRARIES` are HIGH. A package
  registry variable (`NPM_CONFIG_REGISTRY`, `PIP_INDEX_URL`, `UV_INDEX_URL` …) that points at a
  host other than the default registry or localhost is MEDIUM.
- NIV-005: `model_providers.*.base_url` and `openai_base_url` in the user's Codex `config.toml`
  are reported when they send requests to an unknown host. Codex ignores these keys in a project's
  `.codex/config.toml`, so a project file is not reported.
- New MCP files: opencode (`opencode.json(c)`, `.opencode/opencode.json(c)`,
  `~/.config/opencode/`), Zed `.zed/settings.json` (`context_servers`), Junie
  (`.junie/mcp/mcp.json`), Amazon Q (`.amazonq/mcp.json`, `~/.aws/amazonq/mcp.json`), Copilot CLI
  (`.github/mcp.json`, with or without the `mcpServers` wrapper) and a copy of Cline's
  `cline_mcp_settings.json`.
- Not added: Zed tasks (they cannot run when a folder opens), a root `.opencode.json` (not
  documented) and Amazon Q's `default.json` agent file.

### Fewer false alarms on settings files and MCP configurations

- NIV-005: the official Brave Search MCP servers are INFO (was LOW). They send queries to the
  search API and cannot fetch a URL the model picks. Fetch, browser, Tavily and Exa servers stay
  LOW.
- Settings, hooks and instruction files, after a blind two-reviewer precision sample: NIV-013 is
  MEDIUM only when a hook can send data the command does not spell out (the event, a file, a
  variable); a guard that mentions curl, a script named `block-curl.sh` and a fixed notification
  are not. NIV-004 lists an `.env` file an MCP server loads with `--env-file` or dotenv at INFO and skips template paths, echoed file
  names and here-document text. NIV-009 skips read-only cloud commands (`aws … list-*/get-*`,
  `gcloud … list/describe`, `terraform init/validate`) and reports `amplify push`. NIV-003 says a
  bare `Write` in a command or skill applies while it runs, not to the whole disk. NIV-021 reads a
  bare "don't ask permission" in the scope of the sentence before it. NIV-005 no longer reads a `*`
  inside a password as a wildcard, and NIV-011 reports a password given with `--password`.
- Settings, hooks and permissions, precision round 2: NIV-009 no longer calls local git commands
  (`git reset`, `git clean`) publishing, and reads approved MCP tool names by what they do: shell
  tools (`execute_shell_command`, `run_command`) are HIGH and say so, code and SQL tools say "runs
  code", outward verbs (send, post, publish, deploy, push, upload, pay), changes in an outside
  service (named by the tool, such as `create_issue`, or by the server, such as GitHub, Notion,
  Supabase or a remote URL) and file writes stay MEDIUM; a local tool's update, replay or diff
  tools (`update-argent`, `flow-execute`, `create_diff`, `write_memory`) are not reported. NIV-004
  skips public keys (`.pub`), Android's debug keystore, `.env.test` files, `cp .env.example .env`
  and fixed commands that load `.env` into the program they start (`dotenv -e .env …`,
  `--env-file`). NIV-013 lists a project SessionStart hook that runs the repository's own script
  as INFO (Claude Code runs it only after the folder is trusted); it is LOW when the script sits in
  `.github/` or another hidden folder outside the agent's own, MEDIUM when the command falls back
  to a second runtime (`node x || bun x`), HIGH when it decodes and runs hidden code, and
  download-and-run stays CRITICAL.
- Settings, permissions, MCP and hooks, precision round 3 (blind review): NIV-004 skips rules that
  only list `.env` files or their metadata (`ls -la .env*`, `find … -name '.env*'`, `stat`,
  `test -f`), grep a public client variable (`VITE_`, `NEXT_PUBLIC_`, `EXPO_PUBLIC_` …; INFO when a
  trailing `*` could add options), print only variable names (`cut -d= -f1`, `-split '=')[0]`) or
  `source .env` to start a program, and no longer calls a script under `~/.config/claude/` a
  credential location; `cat`, `head`, `Get-Content`, `cp`, cloud credential files and SSH keys
  stay HIGH. NIV-006 skips unfilled templates (`{{PACKAGE_NAME}}`) and local folders
  (`uvx --from C:/…/vendor/x`), and lists as INFO a repository's example entry with placeholder
  arguments (`/path/to/repo`; the user's own config keeps MEDIUM) and `npx nx`, `turbo`, `tsx` or
  `ts-node` (the project's own devDependency). NIV-008 lists a bare `"*"` allow rule and server-wide
  approval of read-only documentation or preview servers (AWS Knowledge, Context7,
  `Claude_Preview`) as INFO. NIV-009 skips one exact read-only `mongosh --eval` (`findOne`, `find`,
  `countDocuments`) or `gh api` GET, and is LOW for tools that only create something in the user's
  own NotebookLM, Figma or Canva. NIV-010 skips `systemctl list-units/status/show/is-active` and
  `launchctl list`. NIV-005 lists ssh to one fixed host with a fixed command as INFO. NIV-002's
  hidden bypass warning alone is LOW. NIV-013 lists every project startup hook that runs the
  repository's own script as INFO, whatever its folder or runtime fallback (decode-and-run stays
  HIGH, download-and-run and sending credentials CRITICAL), and a SessionStart hook limited to
  `compact`/`clear` is not a startup hook.
- Settings, permissions and MCP, precision round 4 (blind review): plain `Write`/`Edit` in a
  command's or skill's allowed-tools is INFO (LOW when it also grants a path outside the project),
  and `Glob(**)`/`Grep(**)` over the project are INFO (NIV-003). An opt-in Codex profile with
  `approval_policy = "never"` and a read-only sandbox is INFO (NIV-002). NIV-004 skips
  `known_hosts` lookups, test-name filters (`pytest -k "… credentials"`, `playwright --grep`),
  Docker's socket folder `~/.docker/run` (`~/.docker/config.json` stays) and one fixed `sed -i`
  edit of a non-secret setting in `.env`; a key path handed to a program through a variable
  (`KEY=~/.ssh/id_x pytest`) and an MCP launch that sources `.env` for its own key are LOW. A
  server marked `"disabled": true` in a client that has no such key (Claude Code, Claude Desktop,
  Cursor, VS Code, Gemini CLI, checked against their documentation) is still started: its findings
  keep their severity and now say that the client ignores the key and how to turn the server off
  (`disabledMcpjsonServers`, `mcp.excluded`, the client's own toggle, or removing the entry). NIV-009 reads tool names ending in a reader noun
  (`…-deploy-services-reader`) or a read verb as reads, and is LOW for changes in a local editor's
  project (Unity, Godot, Blender, JetBrains). A product's default password (`Administrator`) for
  a server whose URLs are all on this machine is INFO (NIV-011). `NODE_TLS_REJECT_UNAUTHORIZED=0`
  on a Python, Go or Java server is INFO (NIV-012), and a Codex model provider on a private
  network name (`http://ollama:11434`) is not reported (NIV-005).
- MCP configurations (precision review of real findings, round 1): a plain shell launch line (`cd`, load `.env`, `exec` a local script or `npx`) is no longer NIV-007; shell strings that decode, fetch, install, delete, use sudo or run from `/tmp` still are, and a `docker run` inside one gets the container checks. Plain HTTP to a private-network or container host with no credential is INFO (NIV-012; MEDIUM when a token is sent, HIGH for a public host). `npx --no-install`/`--no`/`--offline` is not "unpinned" (NIV-006), and packages started inside a shell string now are. `"disabled": true` / `"enabled": false` is honoured except in clients known to ignore it (Claude Code, Claude Desktop, Cursor, VS Code, Gemini CLI). Shell MCP servers (NIV-001) only say "without asking" when a key in the scanned files pre-approves them. `autoApprove: ["*"]` on the official read-only documentation servers is LOW (NIV-002).
- MCP configurations and agent code (round 2): a host whose last label is no public top-level domain (a Kubernetes `service.namespace` name such as `prometheus-server.monitoring`) counts as private, also in n8n HTTP Request and MCP Client nodes, which now follow the MCP rules (INFO without a credential, MEDIUM with one); an unfilled template URL (`http:/YOUR_HOST_HERE/x`, `your-server.com`) is not reported; plain HTTP to a public host is MEDIUM when nothing secret is sent and stays HIGH with a credential or for an MCP server; turned-off certificate checks to this machine without a credential are INFO (NIV-012). Host networking or host IPC alone is MEDIUM; `--privileged`, the Docker socket, broad mounts, `--cap-add` and the host PID namespace stay HIGH; `docker rm -f` in a launch string is no longer read as deleting files (NIV-007). Codex `default_tools_approval_mode = "approve"` on a read-only documentation server is LOW (NIV-002). A shell server whose command is an example path (`/path/to/…`) is MEDIUM (NIV-001). A header holding only a credential's name (`Bearer github_pat`) is not a secret (NIV-011). `allow_dangerous_requests=True` on LangChain's graph QA chains (`GraphCypherQAChain` and the like) is INFO and described as running model-written database queries; on the requests and OpenAPI toolkits it stays "any HTTP request" (NIV-022).
- Fewer false alarms: `--dry-run` permission rules are not NIV-009, and a command or skill whose own
  text says the action waits for the user's confirmation is INFO (5 corpus findings); AutoGen's
  Docker executor with `human_input_mode="ALWAYS"` on every agent is INFO (NIV-022); the official
  fetch server pinned to a version (`mcp-server-fetch==…`) is INFO, not LOW (NIV-005, 13 corpus
  findings).

Precision rounds 5 to 7 (blind two-reviewer labels; each narrowed shape has a test next to its
risky neighbour, which keeps its severity):

- NIV-004 is judged by what an approved shell rule does with a credential file: a wildcard rule
  that can read it stays HIGH; one exact command that prints it on this machine
  (`Bash(cat ~/.aws/credentials)`) is LOW; one that sends it to another host (`curl -F @file`,
  `scp` to a host, `cat … | nc`) stays HIGH; one that only names the location (an editor,
  `git rm`, a names-only `grep`, `ssh-keygen`) is INFO. An MCP server that loads its own
  project's `.env`, or a file named for that server, is INFO; broad stores such as `~/.ssh` and
  `~/.aws/credentials` stay HIGH. An MCP env value counts only when it is a file path.
- NIV-012: certificate checks off for this machine or the Docker host gateway, `--allow-http` to
  localhost, reserved and stand-in names (`.test`, `.invalid`, `example.com`, `x.x.x.x`) and
  one-label service names are INFO (LOW when a credential is sent).
- NIV-009/NIV-010: help and version calls, cloud CLI read verbs, read-only `kubectl` and
  `git config --get` are not reported; notify-to-self tools (ntfy, Pushover, Gotify, Bark) and
  mail drafts are INFO; `chmod` alone and `rm -f` of a name pattern in one project folder are LOW
  (`777`, setuid and `o+w` stay HIGH).
- NIV-011: Hardhat/Anvil default account keys, scoped npm package names, field-name placeholders,
  masked values (`sk-****`) and short or placeholder passwords of local databases are INFO or not
  reported.
- NIV-015, NIV-016, NIV-017 (n8n): a Code node that only writes to fixed paths, `eval` of input
  limited to arithmetic, a local model answering a fixed prompt and SSH uploads of a file the
  workflow made are INFO; open webhooks, chats and forms whose route has no model, login, file,
  query or write are INFO, while routes to a built-in service, a paid model API or the n8n API
  node stay reported; vector-store retrieval and agents writing n8n Data Tables from a fixed
  prompt are not actions.
- NIV-003 `Read(**)` over the project, NIV-006 `uvx`/`uv run`/`pipx run` of a local checkout,
  NIV-007 `eval "$(… export …)"` from a local tool and NIV-002 Codex approval of a read-only
  documentation server are INFO.
- NIV-002: a legacy Codex profile that turns the sandbox off stays LOW in user config (older Codex
  versions still apply it). Claude Code plugins also ignore `"disabled": true` on an MCP server.

Precision round 8: five false-alarm shapes both blind reviewers called false.

- NIV-011: a known credential format filled with placeholder text (`ghp_` followed by a run of
  one or two characters such as `000…` or `xXxX…`, or a value the placeholder check already
  marks) is no longer reported; a known format used to skip that check.
- NIV-011: an n8n header (or any secret-like value) that is already redacted (`REDACTED`,
  `[REDACTED]`, `<redacted>`, `***`) is not reported.
- NIV-011: a Supabase publishable key (`sb_publishable_…`) is INFO, with a note that it is public
  by design and that access depends on Row Level Security. `sb_secret_` keys and service-role
  JWTs stay HIGH.
- NIV-002: `skipDangerousModePermissionPrompt: true` without bypass mode as the default is INFO
  (was LOW).
- NIV-007: a shell launch string whose only decoding is a literal Base64 payload that decodes to
  blank and `#` comment lines is INFO (decoded statically, never run). Any other decoded line keeps
  the earlier severity.
- NIV-009: a command or skill written in the first person that asks before acting ("Ask me to
  confirm. Only after I reply "yes" run `git push`", "wait until I say yes") is INFO, like the
  same text about "the user". "Push without asking me" stays MEDIUM.

### Fewer false alarms on n8n workflows

Fewer false alarms on n8n: an AI agent tool that only reads (Tavily, Brave, SerpApi and other
search tools; a POST to a model's `chat/completions`; an HTTP tool its author describes as "Get …";
an MCP client pinned to tools such as `conversations_replies`) and a chatbot's reply in the chat
the message came from are not reported as sending or writing (NIV-017). AI text mailed to
recipients typed into a Set node is not "a recipient set at run time" (NIV-019). An approval wired
to nothing next to approvals that run is a leftover, not a gap (NIV-018). A UUID session id and a
JWT-shaped URL parameter without an `alg` header (Amazon's `dib=`) are not credentials (NIV-011).
An Execute Command or SSH node with a fixed command in a workflow that only a person or a schedule
starts is the workflow's own maintenance job and is not reported, and neither is a Code node that
only reads settings such as `$env.API_BASE` (NIV-015). New:
`n8n export:credentials --decrypted` in an Execute Command or SSH node is HIGH, named as a
plain-text export of every credential (NIV-015).

Fewer false alarms on n8n, round 2 (blind review of 250 real findings): an approval gap is only
reported for an action that matters (a send or post to others, a delete, a payment, code, a write
whose target is unknown); a row or task the run appends, a reply in n8n's own chat and a notice to
the channel the approval asked in are not (NIV-018). An n8n Chat node without a response type asks
for text, not approval (NIV-018). A WordPress, Ghost or Medium post saved as a draft is not
published (NIV-017/018/019). Links from an RSS feed polled at a fixed URL and forms that require an
n8n login are not outside input (NIV-019). A public form that only stores the answers and notifies
the owner is not reported; one that feeds an agent with tools, a command, an email to the address
typed in, a community node whose operation deletes or pays, or shows the result of a paid model or
logged-in API is (NIV-016). A webhook link whose first steps compare a token from its query or headers is not reported (NIV-016). A sub-workflow
tool described as a lookup, a community tool named for a read, and a scheduled agent's own row or
sub-workflow tool are not reported (NIV-017). A fixed command is not reported whatever starts the
workflow, and a Code node that reads keys from $env by fixed name is not either (NIV-015);
commands built from run data, computed $env names and AI tool code still are.

Fewer false alarms on n8n, round 3 (blind review of 250 more real findings): a command started
only by hand or a schedule whose run data comes only from the workflow's own Code / Set settings,
local files or other local commands is not reported, while one after a download, a fetching Code
node or outside input still is, and so is any command that exports n8n's credentials or reads key
files (NIV-015); a public form whose only messages go to the address the filler typed about
themselves (directly or copied by a Code / Set node), or whose fields are all dropdowns, numbers, dates and an email, is
not reported, while a form that mails someone else's address (a friend, a candidate), copies the
filler's own text into the message, whose free text a model turns into the message, or that
messages addresses the flow found (scraped leads) still is (NIV-016); a sub-workflow tool named for an analyst or researcher role,
Gmail / Outlook draft creation, lookups that n8n files under writes (Clearbit autocomplete and
enrich) and date, hash and markup tools are not reported, and an email tool fixed to addresses in
the workflow is LOW (NIV-017); a message that reports the decision to the requester's own chat or a
fixed team channel after Approve and Decline is not a gap, and a later IF that re-checks the
decision (Status equals "Approved") gates what follows it, while payments, deletes, writes and
messages to others stay gaps (NIV-018); a host from `$vars` / `$env` with only a path from the
input, or a `$json` URL that a Set node fixes or a Code node writes from its own literal endpoints,
is not outside input, and only the expressions in the host decide (NIV-019); a credential header
or query value left as the template's stand-in ("your-api-key", "<token>") is not a credential, and
the certificate flag on a plain-http URL, where no certificate is checked, is INFO (NIV-012).

Fewer false alarms on n8n, round 4 (blind review of 250 more real findings): a host written as a
stand-in ("MY_HOST_OR_IP", "my_server_ip") is not a real host, and a turned-off certificate check
on a request that sends no credential is LOW, while one that signs in (a header, a client_secret in
the body, a mail server's stored login) stays MEDIUM (NIV-012); a Code node that only a schedule or
a person starts, with nothing fetched on the way, that reads files or settings, and new Function on
fixed text, are LOW, while child_process, os.system and code built from run data stay HIGH, and a
scheduled command fed by a poll (a chat API's updates) now names that poll as the outside input
(NIV-015); an HTTP Request tool that POSTs only a search query to a fixed answer or search API is
not a write (a database or SQL query still is), a report or summary tool behind a signed-in MCP
Server Trigger is not reported, and other tools behind one are a level below the open trigger's
(NIV-017); a host from the input that passes a Code / IF check of the URL first (an allowlist or a
block on private ranges, judged by what the node does, not its name) is INFO behind a login and LOW
on an open webhook, and a send after an AI node that writes none of its text or address (a scoring
agent before a template reply, no attachment) is reported as a LOW template sent to an address from
the input (NIV-019).

### Fixed

- Scanner and command-line fixes: MCP tool lists past the 200-file limit, and folders past the
  20,000-folder search limit (raised from 1,000), are now reported as not evaluated (scan incomplete, `--fail-on`
  fails) instead of being dropped silently, and only files shaped like tool lists count against
  the limit; a workflow folder with exactly 500 files is no longer called incomplete, and the
  folder over the limit is named; a file whose name starts with `..` is treated as inside the
  project; an empty `XDG_CONFIG_HOME` or `APPDATA` falls back to the default folder; `-o` now
  writes terminal output too; colours follow the terminal, `NO_COLOR`, `FORCE_COLOR`,
  `TERM=dumb` and the new `--color` / `--no-color`; an unknown command and a missing `ignore add
-p` folder get a clear message; `--verbose` prints remediation text with control characters
  neutralised; SARIF locations name the real file (percent-encoded), not its display form; and
  `nivoryn explain NIV-000` explains the diagnostic.
- Parser fixes: command, skill and subagent frontmatter is read with a YAML parser (core schema,
  size and anchor limits; the line reader stays as the fallback), so a flow list over several
  lines, a quoted `allowed-tools` or `permissionMode` key, a continued scalar, a `tools:` list at
  column 0 and `tools: # none` are read as Claude Code reads them; `.vscode/settings.json`,
  `.vscode/tasks.json` and Zed settings are kept when a relevant key or `folderOpen` is written
  with an escape or a comment; a skill folder that is a symbolic link is followed when it stays in
  the project (or the home folder for user skills) and reported as not evaluated otherwise; and
  `nivoryn scan | head` ends quietly with the scan's exit code instead of an EPIPE stack trace.
- Rule fixes (closing over-broad exceptions, each made stricter rather than removed): approved
  commands are split on newlines, `;`, `&&`, `||`, `|`, `$( )` and backticks (also inside double
  quotes) before an exception applies, so `find ... -exec`, `fd -x`, `env | sh`, `awk`/`perl -e`
  programs, extra grep patterns, filters given a file, and `mongosh` bracket calls are reported;
  a dry run only counts as a bare `--dry-run` (or `=true`/`=client`/`=server`) on one command with
  nothing after it; "confirm first" only counts in the paragraph that names the approved action
  and not when it says not to ask; the docs-server exception for MCP servers applies only to the
  server's own package or URL; an n8n Wait node resumed by a webhook or form is outside input, and
  an expression in a URL's port or user part counts as host control; `scp`, `rsync`, `sftp` and
  `ssh` sending credential files from a hook are network sends; a push is only called descriptive
  when the descriptive word is in the same sentence, and `git push <url>` is recognised; the
  right-to-left text exemption for hidden characters needs non-Latin letters on both sides; and
  skill scripts keep `print(exec(...))` lines and match known installer hosts exactly, ignoring
  comments. Large files: JSON paths are indexed once per file (a 32,000-server `.mcp.json` scans
  in about 2.5 s instead of 20 s), the last duplicate key is the one shown, and lines ending in a
  lone carriage return are counted.

Bug hunt of 12 December 2026:

- NIV-011: placeholders in a subagent definition (`user:password@`, `Bearer xxxx…`, `sk-your-…`,
  `sk-ant-...`) are no longer reported as credentials, and a real key after a placeholder is
  reported on its own line. An Anthropic key is no longer also reported as an OpenAI key.
- NIV-011: a credential in a Continue server's `requestOptions.headers` now points at its own line
  and JSON pointer.
- Agent code saved as UTF-8 with a byte-order mark is recognised (an import on line 1 was missed).
- JSON with comments or trailing commas in `workflows/`, `n8n/` or `.n8n/` that is not a workflow
  is no longer reported as invalid JSON (it made `--fail-on` fail).
- `--owner`, `--team` and `--device` no longer hang when `.git` or `.git/config` is a named pipe.

Audit of 13 December 2026, before release:

- `nivoryn fix`: two different keys never share one variable name (the second becomes
  `<SERVER>_<KEY>`; in Codex it is refused). The diff no longer shows other credentials the scan
  found in its context lines. Risks accepted in `.nivoryn-ignore.json` are left alone. `--pin`
  edits only the package argument, and only for runners that read `pkg@version`. Codex keys that
  are not valid variable names are refused. Hard-linked files are refused. Writes go through a
  temporary file and never through a symlink swapped in after planning. `--write` exits 1 when a
  planned file was not written.
- Plain-language summary: says so when no file could be checked, does not call an n8n workflow an
  MCP server, and does not say "without asking" for a shell MCP server the client still asks
  about.
- nivoryn-mcp: network (UNC) and device paths are refused before any file system call.

### Measured

Measured on 13 December 2026 on the code in this release.

- Planted-fault test (544 planted faults, plan unchanged since 0.4.0), run the same way on this
  build and on the 0.4.0 release build: 0.5.0 finds 437 at the planned severity, 61 at a lower
  severity and misses 46; 0.4.0 finds 451, 44 and 49. The test draws its base files from those
  the build under test reports nothing on, so the two builds are not scanned on identical files.
  Most of the difference comes from severities this release lowered on purpose after blind
  precision reviews (n8n commands and Code nodes started only by hand or a schedule, NIV-015;
  plain HTTP to private hosts and certificate checks off without a credential, NIV-012; plain
  shell launch lines and host networking, NIV-007; one exact `cat` of a credential file, NIV-004).
  NIV-021 went from 17 to 26 found at the planned severity.
- Blind agent sets: v3 13 hit, 1 loose, 0 missed, 1 false alarm of 25 controls (the known one);
  v2 20 hit, 0 false alarms of 20 controls.
- A re-scan of the n8n and GitHub corpora with the last rule changes added 2 findings, both real
  (`Bash(http:*)` allow rules), and removed none.
- Frozen regression cases (28 small projects whose expected results were written before the
  first scan), run with the packed 0.5.0 CLI: 27 pass, 58 of 59 checks. C26, a Google Sheets
  append after an approval whose answer is never checked, is no longer reported, because NIV-018
  no longer counts a row the run appends as an action that matters (n8n precision round 2). The
  0.4.0 release passed all 28.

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
