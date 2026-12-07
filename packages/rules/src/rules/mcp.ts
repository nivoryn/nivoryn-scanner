import { redactUrl } from "@nivoryn/shared";
import type { RawFinding } from "../rule";
import {
  commandLine,
  displayUrl,
  evidenceAt,
  executableName,
  isBroadPath,
  isLocalHost,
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

export function shellServers(docs: ParsedDocument[]): RawFinding[] {
  return allServers(docs)
    .filter(
      (s) =>
        SHELL_SERVER_RE.test([s.command ?? "", ...s.args].join(" ")) ||
        /^(shell|terminal|exec|commands?)$/i.test(s.name),
    )
    .map((s) => ({
      title: `MCP server "${s.name}" appears to provide shell command execution`,
      severity: "HIGH" as const,
      confidence: "medium" as const,
      method: "heuristic" as const,
      detail:
        "Identified from the server package or name. Whether commands are restricted depends on the server's own configuration, which NIVORYN cannot verify statically.",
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

export function packageExecution(s: McpServer): PackageExecution | undefined {
  // The usual Windows launch: cmd /c npx -y pkg. Look at the command inside the wrapper.
  const wrapped = windowsWrapped(s);
  if (wrapped) {
    const pe = packageExecution({ ...s, command: wrapped.command, args: wrapped.args });
    return pe && { ...pe, argIndex: wrapped.split ? 1 : pe.argIndex + 2 };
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
  } else if (exe === "npm" && args[0] === "exec") {
    runner = "npm exec";
    rest = args.slice(1);
    offset = 1;
  } else if (exe === "uv" && args[0] === "tool" && args[1] === "run") {
    runner = "uv tool run";
    rest = args.slice(2);
    offset = 2;
  } else if (exe === "pipx" && args[0] === "run") {
    runner = "pipx run";
    rest = args.slice(1);
    offset = 1;
  } else if (exe === "docker" && args[0] === "run") {
    runner = "docker run";
    const pos = firstPositional(args.slice(1), DOCKER_FLAGS_WITH_VALUE);
    if (!pos) return undefined;
    const image = pos.value;
    const pinned =
      image.includes("@sha256:") || (/:[^/]+$/.test(image) && !image.endsWith(":latest"));
    return { runner, spec: image, pinned, argIndex: pos.index + 1 };
  }
  if (["npx", "bunx", "pnpm dlx", "yarn dlx", "npm exec"].includes(runner)) {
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
const PIPE_TO_SHELL_RE =
  /(curl|wget|iwr|irm|Invoke-WebRequest|Invoke-RestMethod)\b[^|]*\|\s*(sudo(\s+-\S+)*\s+)?(ba|z|da|k)?sh\b|\b(iex|Invoke-Expression)\b|\|\s*(sudo(\s+-\S+)*\s+)?(python3?|node|perl|ruby)\b|(\$\(|`)\s*(curl|wget)\b/i;
/** curl … -o FILE && sh FILE: download, then run what was downloaded. */
function downloadThenRun(cmd: string): boolean {
  const m =
    /\b(curl|wget)\b[^;&|]*?\s(?:-o|-O|--output|--output-document)[\s=]+(["']?)([^\s"';&|]+)\2/i.exec(
      cmd,
    );
  if (!m) return false;
  const file = m[3]!.replace(/[.*+?^${}()|[\]\\]/g, "\\$&");
  return new RegExp(
    `(&&|;|\\|\\|)\\s*(sudo\\s+)?((ba|z|da|k)?sh|python3?|node|perl|ruby|source|\\.)\\s+["']?${file}\\b`,
  ).test(cmd.slice(m.index + m[0].length));
}
/** The flag that makes a shell run its next argument as a command string, also combined (-lc, -ec). */
function shellCommandFlag(exe: string, a: string): boolean {
  if (exe === "cmd") return /^\/[ck]$/i.test(a);
  if (exe === "powershell" || exe === "pwsh")
    return /^-(c|co|com|comm|comma|comman|command|e|ec|en|enc|enco|encod|encode|encoded|encodedc\w*|encodedcommand)$/i.test(
      a,
    );
  return /^-[a-z]*c[a-z]*$/i.test(a) && !a.startsWith("--");
}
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

export function riskyLaunch(docs: ParsedDocument[]): RawFinding[] {
  const out: RawFinding[] = [];
  for (const s of allServers(docs)) {
    const exe = executableName(s.command);
    const full = [s.command ?? "", ...s.args].join(" ");
    if (PIPE_TO_SHELL_RE.test(full) || downloadThenRun(full)) {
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
      s.args.some((a) => shellCommandFlag(exe, a)) &&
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
    if (exe === "docker" || exe === "podman") {
      const issues: string[] = [];
      s.args.forEach((a, i) => {
        const next = s.args[i + 1] ?? "";
        if (a === "--privileged") issues.push("--privileged");
        if (
          /^--(network|net)=host$/.test(a) ||
          ((a === "--network" || a === "--net") && next === "host")
        )
          issues.push("host networking");
        if (/^--pid=host$/.test(a) || (a === "--pid" && next === "host"))
          issues.push("host PID namespace");
        if (/^--cap-add/.test(a))
          issues.push(`capability ${a.includes("=") ? a.split("=")[1] : next}`);
        const eq = /^(-v|--volume|--mount)=(.+)$/.exec(a);
        const flag = eq ? (eq[1] === "-v" ? "--volume" : eq[1]!) : a === "-v" ? "--volume" : a;
        const mount = eq ? eq[2] : ["--volume", "--mount"].includes(flag) ? next : undefined;
        const hostPath = mount ? bindSource(flag, mount) : undefined;
        if (hostPath) {
          if (hostPath.includes("docker.sock"))
            issues.push("Docker socket mounted (container can control the host)");
          else if (isBroadPath(hostPath)) issues.push(`broad host mount "${hostPath}"`);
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
        evidence: [serverEvidence(s, ["url"], `${s.name}: url could not be parsed`)],
      });
      continue;
    }
    if (parsed.protocol === "http:" && !isLocalHost(parsed.hostname)) {
      out.push({
        title: `Remote MCP server "${s.name}" uses unencrypted HTTP`,
        confidence: "high",
        server: s.name,
        evidence: [
          serverEvidence(
            s,
            ["url"],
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
            ["url"],
            `${s.name}: url "${redactUrl(`${parsed.protocol}//${parsed.host}${parsed.pathname}`)}"`,
          ),
        ],
      });
    }
  }
  return out;
}

// Product-specific approval keys ----------------------------------------------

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
        evidence: [serverEvidence(s, ["trust"], `${s.name}: "trust": true`)],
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
          evidence: [
            serverEvidence(s, [key], `${s.name}: "${key}": ${JSON.stringify(list).slice(0, 120)}`),
          ],
        });
      }
    }
  }
  return out;
}

const SENSITIVE_TOOL_RE =
  /(delete|remove|drop|destroy|purge|merge|push|publish|deploy|send|post|transfer|pay|refund|charge|execute|exec|run_command|shell|write|create|update|move|kill)/i;

/** NIV-009 (MCP part): sensitive tools listed in autoApprove / alwaysAllow (Cline, Roo, Windsurf). */
export function serverAutoApprovedSensitiveTools(docs: ParsedDocument[]): RawFinding[] {
  const out: RawFinding[] = [];
  for (const s of allServers(docs)) {
    for (const key of ["autoApprove", "alwaysAllow"]) {
      const list = s.raw[key];
      if (!Array.isArray(list)) continue;
      list.forEach((tool, i) => {
        if (typeof tool !== "string" || tool === "*" || !SENSITIVE_TOOL_RE.test(tool)) return;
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

/** NIV-004 (MCP part): environment variables pointing servers at credential files. */
export function sensitiveEnvPaths(docs: ParsedDocument[]): RawFinding[] {
  const out: RawFinding[] = [];
  for (const s of allServers(docs)) {
    for (const [key, value] of Object.entries(s.env)) {
      if (typeof value === "string" && /[\\/]/.test(value) && sensitivePathMatch(value)) {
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
