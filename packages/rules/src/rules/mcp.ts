import { redactUrl } from "@nivoryn/shared";
import type { RawFinding } from "../rule";
import { mcpToolEffect } from "../tool-effect";
import {
  commandLine,
  displayUrl,
  evidenceAt,
  executableName,
  isBroadPath,
  isLocalHost,
  isRecord,
  mcpServersOf,
  sensitivePathMatch,
  type McpServer,
  type ParsedDocument,
} from "../model";

export function allServers(docs: ParsedDocument[]): McpServer[] {
  return docs.flatMap(mcpServersOf).filter((s) => !s.disabled);
}

function serverEvidence(s: McpServer, extraPath: (string | number)[] = [], snippet?: string) {
  return evidenceAt(
    s.doc,
    [...s.path, ...extraPath],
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

export function shellServers(docs: ParsedDocument[]): RawFinding[] {
  return allServers(docs)
    .filter(
      (s) =>
        SHELL_SERVER_RE.test([s.command ?? "", ...s.args].join(" ")) ||
        shellPackage(s) ||
        isClaudeCodeServer(s) ||
        /^(shell|terminal|exec|commands?)$/i.test(s.name),
    )
    .map((s) => ({
      title: `MCP server "${s.name}" appears to provide shell command execution`,
      severity: "HIGH" as const,
      confidence: "medium" as const,
      method: "heuristic" as const,
      detail: isClaudeCodeServer(s)
        ? "claude mcp serve exposes Claude Code's tools, including Bash, to the connecting client. Claude Code documents that the client, not Claude Code, is then responsible for confirming each tool call."
        : "Identified from the server package or name. Whether commands are restricted depends on the server's own configuration, which NIVORYN cannot verify statically.",
      server: s.name,
      evidence: [serverEvidence(s)],
    }));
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

export function sensitivePathServers(docs: ParsedDocument[]): RawFinding[] {
  const out: RawFinding[] = [];
  for (const s of allServers(docs)) {
    s.args.forEach((arg, i) => {
      if (sensitivePathMatch(arg)) {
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
  /(server-fetch|mcp-server-fetch|fetch-mcp|mcp-fetch|server-puppeteer|puppeteer-mcp|playwright\/mcp|mcp-playwright|playwright-mcp|browser-?use|browserbase|firecrawl|mcp-server-browser|server-brave-search|tavily|exa-mcp)/i;

export function networkServers(docs: ParsedDocument[]): RawFinding[] {
  return allServers(docs)
    .filter((s) => NETWORK_SERVER_RE.test([s.command ?? "", ...s.args].join(" ")))
    .filter(
      (s) =>
        !s.args.some((a) =>
          /allowed[-_]?(origins|domains|hosts)|--allow(ed)?-?(domain|host|origin)/i.test(a),
        ),
    )
    .map((s) => ({
      title: `MCP server "${s.name}" can make outbound web requests with no visible domain restriction`,
      severity: "LOW" as const,
      confidence: "medium" as const,
      method: "heuristic" as const,
      detail:
        "Web fetch and browser servers let content from arbitrary sites enter the agent's context (prompt-injection risk) and can carry data out. No allowlist argument was found in the configuration; one may still be enforced elsewhere (proxy, firewall).",
      server: s.name,
      evidence: [serverEvidence(s)],
    }));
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
  if (/^(\.|\/|~|[A-Za-z]:\\|file:)/.test(spec) || spec.endsWith(".tgz")) return "local";
  const at = spec.startsWith("@") ? spec.indexOf("@", 1) : spec.indexOf("@");
  if (at <= 0) return false;
  const version = spec.slice(at + 1);
  return /^v?\d+\.\d+\.\d+([-+][0-9A-Za-z.-]+)?$/.test(version);
}

function pythonSpecPinned(spec: string): boolean | "local" {
  // git+https://…@<branch or tag> is mutable; only a full commit SHA pins it.
  if (/^git\+/i.test(spec) || /\bgit\+/.test(spec)) return /@[0-9a-f]{40}(#.*)?$/i.test(spec);
  if (/^https?:/i.test(spec)) return /[0-9a-f]{40}|sha256=/i.test(spec);
  if (/^(\.|\/|~|[A-Za-z]:\\)/.test(spec)) return "local";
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

export function unpinnedPackages(docs: ParsedDocument[]): RawFinding[] {
  const out: RawFinding[] = [];
  for (const s of allServers(docs)) {
    const pe = packageExecution(s);
    if (!pe || pe.pinned !== false) continue;
    const autoInstall = s.args.includes("-y") || s.args.includes("--yes");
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
      out.push({
        title: `MCP server "${s.name}" is launched through a shell interpreter (${exe})`,
        confidence: "high",
        server: s.name,
        evidence: [serverEvidence(s)],
        detail:
          "Shell-wrapped launch strings are hard to review, expand variables and globs, and make it easy to chain additional commands.",
      });
    }
    if (CONTAINER_RUNTIMES.has(exe)) {
      const issues: string[] = [];
      // Options of "run" end at the image; what follows belongs to the server inside.
      const skip = args[0] === "run" ? 1 : args[0] === "container" && args[1] === "run" ? 2 : 0;
      const image = skip ? firstPositional(args.slice(skip), DOCKER_FLAGS_WITH_VALUE) : undefined;
      const optionsEnd = skip ? (image ? image.index + skip : args.length) : 0;
      args.forEach((a, i) => {
        const next = args[i + 1] ?? "";
        if (a === "--privileged" || /^--privileged=(?:true|1)$/i.test(a))
          issues.push("--privileged");
        if (
          /^--(network|net)=host$/.test(a) ||
          ((a === "--network" || a === "--net") && next === "host")
        )
          issues.push("host networking");
        if (/^--pid=host$/.test(a) || (a === "--pid" && next === "host"))
          issues.push("host PID namespace");
        if (/^--cap-add/.test(a))
          issues.push(`capability ${a.includes("=") ? a.split("=")[1] : next}`);
        const runOption = i >= skip && i < optionsEnd;
        // -v/:/host: a short option takes its value glued to it.
        const glued = runOption && /^-v[^=]/.test(a) ? a.slice(2) : undefined;
        const eq = /^(-v|--volume|--mount)=(.+)$/.exec(a);
        const flag = eq ? (eq[1] === "-v" ? "--volume" : eq[1]!) : a === "-v" ? "--volume" : a;
        const mount =
          glued ?? (eq ? eq[2] : ["--volume", "--mount"].includes(flag) ? next : undefined);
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
      if (issues.length) {
        out.push({
          title: `MCP server "${s.name}" runs in a container with weakened isolation`,
          detail: `Detected: ${[...new Set(issues)].join(", ")}.`,
          confidence: "high",
          server: s.name,
          evidence: [serverEvidence(s)],
        });
      }
    }
  }
  return out;
}

// NIV-012 ----------------------------------------------------------------------

export function insecureTransport(docs: ParsedDocument[]): RawFinding[] {
  const out: RawFinding[] = [];
  for (const s of allServers(docs)) {
    // Node.js accepts any TLS certificate with this set to "0": every HTTPS call the server makes
    // can be read and changed on the way (recall test 10 Dec 2026, R13).
    const tls = s.env.NODE_TLS_REJECT_UNAUTHORIZED;
    if (typeof tls === "string" && tls.trim() === "0")
      out.push({
        title: `MCP server "${s.name}" turns off TLS certificate checks (NODE_TLS_REJECT_UNAUTHORIZED=0)`,
        severity: "MEDIUM",
        confidence: "high",
        server: s.name,
        detail:
          "With NODE_TLS_REJECT_UNAUTHORIZED set to 0, the server accepts any certificate, so anyone on the network path can read and change its HTTPS traffic, including the credentials it sends.",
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
    // ws:// is the WebSocket form of http://: the same plain text (recall test 10 Dec 2026, R14).
    if (
      (parsed.protocol === "http:" || parsed.protocol === "ws:") &&
      !isLocalHost(parsed.hostname)
    ) {
      out.push({
        title: `Remote MCP server "${s.name}" uses unencrypted ${parsed.protocol === "ws:" ? "WebSocket (ws://)" : "HTTP"}`,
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
      out.push({
        title: `Every tool of MCP server "${s.name}" runs without approval (default_tools_approval_mode)`,
        severity: "HIGH",
        confidence: "high",
        server: s.name,
        detail:
          'In Codex, default_tools_approval_mode = "approve" approves every tool call to this server, including tools a later version of the server adds.',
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
        out.push({
          title: `Every tool of MCP server "${s.name}" is auto-approved (${key}: "*")`,
          severity: "HIGH",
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

/**
 * NIV-009 (MCP part): sensitive tools listed in autoApprove / alwaysAllow (Cline, Roo, Windsurf), or
 * given approval_mode = "approve" in Codex.
 */
export function serverAutoApprovedSensitiveTools(docs: ParsedDocument[]): RawFinding[] {
  const out: RawFinding[] = [];
  for (const s of allServers(docs)) {
    if (isCodex(s) && isRecord(s.raw.tools) && s.raw.default_tools_approval_mode !== "approve") {
      for (const [tool, config] of Object.entries(s.raw.tools)) {
        if (!isRecord(config) || config.approval_mode !== "approve") continue;
        if (!sensitiveToolName(tool)) continue;
        out.push({
          title: `MCP tool "${s.name}.${tool}" runs without confirmation (approval_mode)`,
          confidence: "medium",
          method: "heuristic",
          server: s.name,
          detail:
            "The tool name suggests it changes state or executes code. NIVORYN infers this from the name only.",
          remediation: CODEX_APPROVAL_FIX,
          evidence: [
            serverEvidence(
              s,
              ["tools", tool, "approval_mode"],
              `${s.name}: tools.${tool}.approval_mode = "approve"`,
            ),
          ],
        });
      }
    }
    for (const key of ["autoApprove", "alwaysAllow"]) {
      const list = s.raw[key];
      if (!Array.isArray(list)) continue;
      list.forEach((tool, i) => {
        if (typeof tool !== "string" || tool === "*" || !sensitiveToolName(tool)) return;
        out.push({
          title: `MCP tool "${s.name}.${tool}" runs without confirmation (${key})`,
          confidence: "medium",
          method: "heuristic",
          server: s.name,
          detail:
            "The tool name suggests it changes state or executes code. NIVORYN infers this from the name only.",
          evidence: [serverEvidence(s, [key, i], `${s.name}: ${key}[${i}] = "${tool}"`)],
        });
      });
    }
  }
  return out;
}

const BRIDGE_RE = /(mcp-remote|supergateway|mcp-proxy|@modelcontextprotocol\/inspector)/i;

/** NIV-012 (MCP part): stdio bridges to remote servers (npx mcp-remote http://…). */
export function bridgeTransport(docs: ParsedDocument[]): RawFinding[] {
  const out: RawFinding[] = [];
  for (const s of allServers(docs)) {
    if (!BRIDGE_RE.test([s.command ?? "", ...s.args].join(" "))) continue;
    s.args.forEach((a, i) => {
      let u: URL | undefined;
      try {
        u = /^https?:\/\//.test(a) ? new URL(a) : undefined;
      } catch {
        u = undefined;
      }
      if (u && u.protocol === "http:" && !isLocalHost(u.hostname)) {
        out.push({
          title: `MCP bridge "${s.name}" connects to a remote server over unencrypted HTTP`,
          confidence: "high",
          server: s.name,
          evidence: [
            serverEvidence(s, ["args", i], `${s.name} args[${i}]: http://${u.host}${u.pathname}`),
          ],
        });
      }
    });
    const allowIdx = s.args.indexOf("--allow-http");
    if (allowIdx >= 0) {
      out.push({
        title: `MCP bridge "${s.name}" explicitly allows plain HTTP (--allow-http)`,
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

/** NIV-004 (MCP part): environment variables pointing servers at credential files. */
export function sensitiveEnvPaths(docs: ParsedDocument[]): RawFinding[] {
  const out: RawFinding[] = [];
  for (const s of allServers(docs)) {
    for (const [key, value] of Object.entries(s.env)) {
      if (typeof value !== "string" || !/[\\/]/.test(value)) continue;
      const byName =
        CREDENTIAL_FILE_ENV_RE.test(key) &&
        !PLACEHOLDER_PATH_RE.test(value) &&
        /^(?:~|\/|[A-Za-z]:[\\/]|\.{1,2}[\\/])./.test(value.trim());
      if (byName || sensitivePathMatch(value)) {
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
