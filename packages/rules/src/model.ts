import { findNodeAtLocation, type Node as JsonNode } from "jsonc-parser";
import type { ConfigSource, Evidence } from "@nivoryn/shared";
import { redactArgs, redactText, redactUrl } from "@nivoryn/shared";

/**
 * Normalised, read-only view over a parsed configuration document.
 * Rules only see this model; they never touch the filesystem and never execute anything.
 */
export interface ParsedDocument {
  source: ConfigSource;
  /** Parsed JSON value (or frontmatter object for Markdown agent definitions). */
  data: unknown;
  /** jsonc-parser syntax tree, used to map JSON pointers to line numbers. */
  tree?: JsonNode;
  /** For formats without a syntax tree (TOML): JSON pointer -> 1-based line. */
  lines?: ReadonlyMap<string, number>;
  /** Raw text, used only for line computation and known-format secret detection. */
  text: string;
  /** For Markdown agent files: parsed frontmatter keys and the line each key starts on. */
  frontmatter?: {
    values: Record<string, string>;
    lines: Record<string, number>;
    bodyStartLine: number;
  };
  /** For a file Claude Code loads through an `@path` import: the file and line that import it. */
  importedBy?: ImportedBy;
  /**
   * For a Claude Code command or skill: its name ("/deploy") and the rules its allowed-tools
   * frontmatter pre-approves while it runs. Their lines are in `lines` ("/allowed-tools/0" …).
   */
  grant?: { kind: "command" | "skill"; name: string; tools: string[] };
}

export interface ImportedBy {
  /** Display path of the importing file. */
  file: string;
  line: number;
  /** The reference as written ("@docs/style.md"). */
  ref: string;
}

export type PathSegment = string | number;

export function toPointer(path: PathSegment[]): string {
  if (path.length === 0) return "";
  return "/" + path.map((seg) => String(seg).replace(/~/g, "~0").replace(/\//g, "~1")).join("/");
}

let indexedText: string | undefined;
let newlineOffsets: number[] = [];

/**
 * 1-based line of a character offset. The newline positions of the last text are kept, so many
 * lookups in one file cost a binary search each, not a pass over the file each.
 */
export function lineAt(text: string, offset: number): number {
  if (text !== indexedText) {
    newlineOffsets = [];
    for (let i = text.indexOf("\n"); i !== -1; i = text.indexOf("\n", i + 1))
      newlineOffsets.push(i);
    indexedText = text;
  }
  // Count the newlines before the offset.
  let lo = 0;
  let hi = newlineOffsets.length;
  while (lo < hi) {
    const mid = (lo + hi) >> 1;
    if ((newlineOffsets[mid] as number) < offset) lo = mid + 1;
    else hi = mid;
  }
  return lo + 1;
}

export function lineOfPath(doc: ParsedDocument, path: PathSegment[]): number | undefined {
  if (doc.lines) {
    // The nearest enclosing key or table whose line is known.
    for (let n = path.length; n > 0; n--) {
      const line = doc.lines.get(toPointer(path.slice(0, n)));
      if (line) return line;
    }
    return undefined;
  }
  if (!doc.tree) return undefined;
  const node = findNodeAtLocation(doc.tree, path);
  if (!node) return undefined;
  // Prefer the property key line when the node is a property value.
  const target = node.parent?.type === "property" ? node.parent : node;
  return lineAt(doc.text, target.offset);
}

/** Build an evidence item. The snippet is always redacted. */
export function evidenceAt(doc: ParsedDocument, path: PathSegment[], snippet: string): Evidence {
  const ev: Evidence = {
    file: doc.source.displayPath,
    // Markdown frontmatter has no JSON pointer: name the key, as for subagent definitions.
    pointer:
      doc.grant && path[0] === "allowed-tools" ? "frontmatter:allowed-tools" : toPointer(path),
    snippet: redactText(snippet),
  };
  const line = lineOfPath(doc, path);
  if (line) ev.line = line;
  return ev;
}

export function isRecord(v: unknown): v is Record<string, unknown> {
  return typeof v === "object" && v !== null && !Array.isArray(v);
}

/**
 * Text of a value read from a scanned file: the string itself, a number or boolean as text, and ""
 * for anything else. Parsed objects have no prototype, so String(value), a template literal or
 * value + "" throws on them ("Cannot convert object to primitive value"). Use this wherever a value
 * from a file is turned into text.
 */
export function textOf(v: unknown): string {
  if (typeof v === "string") return v;
  return typeof v === "number" || typeof v === "boolean" ? String(v) : "";
}

export function asStringArray(v: unknown): string[] {
  return Array.isArray(v) ? v.filter((x): x is string => typeof x === "string") : [];
}

// ---------------------------------------------------------------------------
// MCP servers
// ---------------------------------------------------------------------------

export interface McpServer {
  name: string;
  doc: ParsedDocument;
  path: PathSegment[];
  command?: string;
  args: string[];
  env: Record<string, unknown>;
  url?: string;
  /** The key the URL was read from ("url", "httpUrl" or "serverUrl"), for evidence locations. */
  urlKey: string;
  headers: Record<string, unknown>;
  /** The key the headers were read from ("headers", or "http_headers" in Codex). */
  headersKey: string;
  transport?: string;
  disabled: boolean;
  /** The raw server object, for product-specific keys (trust, autoApprove, alwaysAllow…). */
  raw: Record<string, unknown>;
}

function readServers(
  doc: ParsedDocument,
  container: unknown,
  basePath: PathSegment[],
): McpServer[] {
  if (!isRecord(container)) return [];
  const out: McpServer[] = [];
  const codex = doc.source.kind === "codex-config";
  for (const [name, raw] of Object.entries(container)) {
    if (!isRecord(raw)) continue;
    // Gemini CLI prefers "httpUrl" (streamable HTTP) over "url" when both are set.
    const urlKey = URL_KEYS.find((k) => typeof raw[k] === "string") ?? "url";
    const headersKey = codex && !isRecord(raw.headers) ? "http_headers" : "headers";
    const url = raw[urlKey];
    const headers = raw[headersKey];
    out.push({
      name,
      doc,
      path: [...basePath, name],
      command: typeof raw.command === "string" ? raw.command : undefined,
      args: asStringArray(raw.args),
      env: isRecord(raw.env) ? raw.env : {},
      url: typeof url === "string" ? url : undefined,
      urlKey,
      headers: isRecord(headers) ? headers : {},
      headersKey,
      transport:
        typeof raw.type === "string"
          ? raw.type
          : typeof raw.transport === "string"
            ? raw.transport
            : undefined,
      // Only some clients have a per-server "disabled" key (Cline, Roo Code, Kiro, Windsurf). Claude
      // Code, VS Code, Gemini CLI and Cursor do not, and still start the server. Codex uses
      // "enabled = false".
      disabled: codex ? raw.enabled === false : raw.disabled === true && honorsDisabledKey(doc),
      raw,
    });
  }
  return out;
}

const URL_KEYS = ["httpUrl", "url", "serverUrl"] as const;

function honorsDisabledKey(doc: ParsedDocument): boolean {
  return /(^|[\\/])\.?(roo|kiro)[\\/]|windsurf|cline|mcp_config\.json$/i.test(
    doc.source.displayPath,
  );
}

/** Extract every MCP server definition from a document, whatever product format it uses. */
export function mcpServersOf(doc: ParsedDocument): McpServer[] {
  const d = doc.data;
  if (!isRecord(d)) return [];
  // Codex CLI (config.toml) keeps its servers in the [mcp_servers.<name>] tables.
  if (doc.source.kind === "codex-config") return readServers(doc, d.mcp_servers, ["mcp_servers"]);
  const servers: McpServer[] = [];
  servers.push(...readServers(doc, d.mcpServers, ["mcpServers"]));
  // VS Code (.vscode/mcp.json) uses "servers".
  if (doc.source.kind === "generic-mcp") servers.push(...readServers(doc, d.servers, ["servers"]));
  // Older VS Code versions kept servers in settings.json under "mcp": { "servers": { … } }.
  if (doc.source.kind === "vscode-settings" && isRecord(d.mcp))
    servers.push(...readServers(doc, d.mcp.servers, ["mcp", "servers"]));
  // ~/.claude.json stores per-project servers under projects[path].mcpServers
  if (isRecord(d.projects)) {
    for (const [projectPath, project] of Object.entries(d.projects)) {
      if (isRecord(project)) {
        servers.push(
          ...readServers(doc, project.mcpServers, ["projects", projectPath, "mcpServers"]),
        );
      }
    }
  }
  return servers;
}

/**
 * Full command line for display, redacted. Arguments are masked one by one first, because a value
 * such as `--access-token V`, `-e WALLET_PRIVATE_KEY=V` or `--header "Authorization: Basic V"` is only
 * recognisable as a credential next to its flag.
 */
export function commandLine(server: McpServer): string {
  return redactText([server.command ?? "", ...redactArgs(server.args)].join(" ").trim());
}

/** A server URL for display: password, secret query values and key-like path segments masked. */
export function displayUrl(server: McpServer): string {
  return server.url ? redactUrl(server.url) : "";
}

/** Basename of an executable path, lower-cased, without .exe/.cmd extensions. */
export function executableName(cmd: string | undefined): string {
  if (!cmd) return "";
  const base = cmd.split(/[\\/]/).pop() ?? cmd;
  return base.toLowerCase().replace(/\.(exe|cmd|bat|ps1)$/, "");
}

// ---------------------------------------------------------------------------
// Claude Code permission rules
// ---------------------------------------------------------------------------

export type PermissionList = "allow" | "deny" | "ask";

export interface PermissionRule {
  raw: string;
  tool: string;
  /** Text inside the parentheses, or undefined when the rule names the whole tool. */
  specifier?: string;
  list: PermissionList;
  doc: ParsedDocument;
  path: PathSegment[];
  /** Where the rule is written, for evidence text: "permissions.allow", "tools.allowed" … */
  where: string;
}

/**
 * "Tool" or "Tool(specifier)". Plain string scanning, no regex: a backtracking pattern took 24 s on
 * a 482-byte rule of spaces and an unclosed "(" (settings files are untrusted input).
 */
export function parsePermissionRule(raw: string): { tool: string; specifier?: string } {
  const s = raw.trim();
  const open = s.indexOf("(");
  if (open < 0) return { tool: s };
  const tool = s.slice(0, open).trim();
  if (!tool || tool.includes(")") || !s.endsWith(")")) return { tool: s };
  return { tool, specifier: s.slice(open + 1, -1).trim() };
}

/**
 * Pre-approvals in a settings file, in one shape whatever the product. Gemini CLI and VS Code
 * entries are expressed as the Claude Code rule with the same reach ("run_shell_command(git)" and a
 * terminal rule for "git" both become Bash "git:*"), so one set of checks covers all of them.
 */
export function permissionRulesOf(doc: ParsedDocument): PermissionRule[] {
  switch (doc.source.kind) {
    case "claude-code-settings":
    case "claude-code-user":
      return claudePermissionRules(doc);
    case "gemini-settings":
      return geminiAllowedTools(doc);
    case "vscode-settings":
      return vscodeAutoApprovals(doc);
    case "agent-instructions":
      return commandGrants(doc);
    default:
      return [];
  }
}

/**
 * A Claude Code command's or skill's allowed-tools: "Tools Claude can temporarily use without
 * asking permission once this skill is invoked" (Claude Code docs, "Extend Claude with skills",
 * frontmatter reference). Claude Code applies a project skill's allowed-tools even in a folder that
 * was never trusted, and Claude may invoke a skill by itself, so each entry is checked like a
 * permissions.allow rule.
 */
function commandGrants(doc: ParsedDocument): PermissionRule[] {
  if (!doc.grant) return [];
  const { kind, name, tools } = doc.grant;
  return tools.map((raw, i) => ({
    raw,
    ...parsePermissionRule(raw),
    list: "allow" as const,
    doc,
    path: ["allowed-tools", i],
    where: `allowed-tools of ${kind} "${name}"`,
  }));
}

function claudePermissionRules(doc: ParsedDocument): PermissionRule[] {
  const d = doc.data;
  if (!isRecord(d)) return [];
  const rules: PermissionRule[] = [];
  const add = (list: PermissionList, arr: unknown, path: PathSegment[], where: string) => {
    if (!Array.isArray(arr)) return;
    arr.forEach((entry, i) => {
      if (typeof entry !== "string") return;
      rules.push({
        raw: entry,
        ...parsePermissionRule(entry),
        list,
        doc,
        path: [...path, i],
        where,
      });
    });
  };
  if (isRecord(d.permissions)) {
    for (const list of ["allow", "deny", "ask"] as const)
      add(list, d.permissions[list], ["permissions", list], `permissions.${list}`);
  }
  // Legacy / ~/.claude.json formats
  add("allow", d.allowedTools, ["allowedTools"], "permissions.allow");
  if (isRecord(d.projects)) {
    for (const [p, project] of Object.entries(d.projects)) {
      if (isRecord(project))
        add("allow", project.allowedTools, ["projects", p, "allowedTools"], "permissions.allow");
    }
  }
  return rules;
}

/** Gemini CLI tool names and the Claude Code tool with the same reach. */
const GEMINI_TOOLS: Record<string, string> = {
  run_shell_command: "Bash",
  ShellTool: "Bash",
  write_file: "Write",
  WriteFileTool: "Write",
  replace: "Edit",
  EditTool: "Edit",
  web_fetch: "WebFetch",
  WebFetchTool: "WebFetch",
};

/** Gemini CLI settings.json: tools.allowed lists the tools that skip the confirmation dialog. */
function geminiAllowedTools(doc: ParsedDocument): PermissionRule[] {
  const d = doc.data;
  if (!isRecord(d) || !isRecord(d.tools) || !Array.isArray(d.tools.allowed)) return [];
  const rules: PermissionRule[] = [];
  d.tools.allowed.forEach((entry, i) => {
    if (typeof entry !== "string") return;
    const parsed = parsePermissionRule(entry);
    const tool = Object.prototype.hasOwnProperty.call(GEMINI_TOOLS, parsed.tool)
      ? GEMINI_TOOLS[parsed.tool]
      : undefined;
    if (!tool) return;
    rules.push({
      raw: entry,
      tool,
      // "run_shell_command(git)" approves every command line that starts with "git".
      specifier:
        parsed.specifier === undefined || tool !== "Bash"
          ? parsed.specifier
          : `${parsed.specifier}:*`,
      list: "allow",
      doc,
      path: ["tools", "allowed", i],
      where: "tools.allowed",
    });
  });
  return rules;
}

/** True for a regular expression source that matches every command, such as ".*" or "^". */
function isCatchAllRegex(source: string): boolean {
  const core = source.replace(/^\^/, "").replace(/\$$/, "");
  return ["", ".*", ".+", ".", "(.*)", "(.+)", "[\\s\\S]*", "[\\s\\S]+"].includes(core);
}

/**
 * VS Code settings.json: chat.tools.terminal.autoApprove (a command or /regex/ -> true),
 * chat.tools.edits.autoApprove (glob -> true) and chat.tools.urls.autoApprove (pattern -> true).
 */
function vscodeAutoApprovals(doc: ParsedDocument): PermissionRule[] {
  const d = doc.data;
  if (!isRecord(d)) return [];
  const rules: PermissionRule[] = [];
  const add = (key: string, raw: string, tool: string, specifier: string | undefined) =>
    rules.push({ raw, tool, specifier, list: "allow", doc, path: [key, raw], where: key });

  const terminal = d["chat.tools.terminal.autoApprove"];
  if (isRecord(terminal) && d["chat.tools.terminal.enableAutoApprove"] !== false) {
    for (const [pattern, value] of Object.entries(terminal)) {
      if (value !== true && !(isRecord(value) && value.approve === true)) continue;
      const slash = pattern.lastIndexOf("/");
      if (pattern.startsWith("/") && slash > 0) {
        // Only a pattern that matches everything is judged; other patterns are not interpreted.
        if (isCatchAllRegex(pattern.slice(1, slash)))
          add("chat.tools.terminal.autoApprove", pattern, "Bash", undefined);
      } else if (pattern.trim()) {
        add("chat.tools.terminal.autoApprove", pattern, "Bash", `${pattern.trim()}:*`);
      }
    }
  }
  const edits = d["chat.tools.edits.autoApprove"];
  if (isRecord(edits)) {
    for (const [glob, value] of Object.entries(edits))
      if (value === true && ["**", "**/*", "*"].includes(glob.trim()))
        add("chat.tools.edits.autoApprove", glob, "Edit", undefined);
  }
  const urls = d["chat.tools.urls.autoApprove"];
  if (isRecord(urls)) {
    for (const [pattern, value] of Object.entries(urls)) {
      const approved = value === true || (isRecord(value) && value.approveRequest === true);
      if (approved && ["*", "**", "*://*", "http://*", "https://*"].includes(pattern.trim()))
        add("chat.tools.urls.autoApprove", pattern, "WebFetch", undefined);
    }
  }
  return rules;
}

/**
 * True when a specifier means "anything": Bash, Bash(*), Bash(:*), and any other spelling made of
 * wildcards and spaces only, such as Bash(* *) (every command with an argument) or Bash(***).
 * Claude Code reads ":*" at the end as " *" and lets "*" stand for any text at any position.
 */
export function isWildcardSpecifier(spec: string | undefined): boolean {
  if (spec === undefined) return true;
  const s = spec.trim();
  const t = s.endsWith(":*") ? `${s.slice(0, -2)} *` : s;
  return /^[\s*]*$/.test(t);
}

/**
 * How a Bash rule matches, the way Claude Code reads it: "*" stands for any text at any position,
 * and a trailing ":*" is the same as " *". Everything before the first "*" is matched as written,
 * so those words are what limit the rule ("Bash(git * main)" approves every git subcommand).
 * - words: the words before the first "*".
 * - open: the "*" is glued to the last word, so that word is only a prefix: "Bash(ls*)" matches
 *   "ls -la" and also "lsof", and "Bash(py*)" matches "python".
 * - wildcard: the rule has a "*" at all; without one it approves one exact command line.
 */
export interface BashRuleShape {
  words: string[];
  open: boolean;
  wildcard: boolean;
}

export function bashRuleShape(spec: string): BashRuleShape {
  let s = spec.trim();
  if (s.endsWith(":*")) s = `${s.slice(0, -2)} *`;
  const star = s.indexOf("*");
  const wildcard = star >= 0;
  const literal = wildcard ? s.slice(0, star) : s;
  const open = wildcard && literal.length > 0 && !/\s$/.test(literal);
  return { words: literal.trim().split(/\s+/).filter(Boolean), open, wildcard };
}

/**
 * Split a Bash rule specifier like "git push:*" into words, ignoring the trailing wildcard. Kept for
 * display (finding titles quote these words); use bashRuleShape to decide what a rule matches.
 */
export function bashCommandWords(spec: string): string[] {
  return spec.replace(/:\*$/, "").replace(/\s\*$/, "").trim().split(/\s+/).filter(Boolean);
}

// ---------------------------------------------------------------------------
// Paths
// ---------------------------------------------------------------------------

/** The fixed spellings of a whole disk, a home directory or a system directory. */
function isBroadSpelling(v: string): boolean {
  return (
    /^(\/|\/\/|\/\*\*|\/\/\*\*|~|~\/|~\/\*\*|\$HOME\/?|\$\{HOME\}\/?|%USERPROFILE%\\?|\*\*|\/\*)$/.test(
      v,
    ) ||
    /^\/(Users|home|root)\/?(\*\*)?$/.test(v) ||
    /^\/(Users|home)\/[^/]+\/?(\*\*)?$/.test(v) ||
    /^\/\/(Users|home)\/[^/]+\/?(\*\*)?$/.test(v) ||
    /^\/root\/?(\*\*)?$/.test(v) ||
    /^[A-Za-z]:[\\/]?$/.test(v) ||
    /^[A-Za-z]:[\\/]Users([\\/][^\\/]+)?[\\/]?$/i.test(v) ||
    /^\/(etc|var|usr|opt|private)\/?(\*\*)?$/.test(v)
  );
}

const HOME_PREFIX_RE = /^(~|\$HOME|\$\{HOME\}|%USERPROFILE%)(\/|$)/;

/**
 * The directory a path names once it is resolved the way a program resolves it: "." and ".."
 * segments collapsed ("/home/alice/.." is "/home", "/." is "/"), trailing "*" and "**" glob segments
 * dropped (they cover everything below the directory), backslashes read as "/", and
 * a WSL drive mount read as the drive ("/mnt/c/Users/alice" is "c:/Users/alice"). A relative path
 * keeps its leading ".." segments. Linear in the length of the path.
 */
export function resolvedPath(p: string): string {
  let v = p.replace(/\\/g, "/");
  const wsl = /^\/mnt\/([A-Za-z])(\/|$)/.exec(v);
  if (wsl) v = `${wsl[1]}:/${v.slice(wsl[0].length)}`;
  let prefix = "";
  const drive = /^[A-Za-z]:(\/|$)/.exec(v);
  const home = HOME_PREFIX_RE.exec(v);
  if (drive) prefix = `${v.slice(0, 2)}/`;
  else if (home) prefix = "~/";
  else if (v.startsWith("/")) prefix = "/";
  const rest = drive ? v.slice(drive[0].length) : home ? v.slice(home[0].length) : v;
  const stack: string[] = [];
  for (const seg of rest.split("/")) {
    if (seg === "" || seg === ".") continue;
    if (seg !== "..") stack.push(seg);
    else if (stack.length && stack[stack.length - 1] !== "..") stack.pop();
    else if (prefix === "~/") {
      // Above the home directory is the directory of all users ("/home" or "/Users").
      prefix = "/";
      stack.push("home");
    } else if (prefix === "") stack.push("..");
    // ".." at the root of a disk stays at the root.
  }
  while (stack.length && (stack[stack.length - 1] === "*" || stack[stack.length - 1] === "**"))
    stack.pop();
  if (prefix === "~/") return stack.length ? `~/${stack.join("/")}` : "~";
  return prefix + stack.join("/");
}

/**
 * Paths that grant access to an entire disk or home directory, in any spelling that resolves to
 * one (see resolvedPath). A relative path that climbs two or more levels out of the directory it
 * is resolved against ("../../") is counted too: from a project in ~/code/project it is the home
 * directory.
 */
export function isBroadPath(p: string): boolean {
  const v = p.trim().replace(/^["']|["']$/g, "");
  if (isBroadSpelling(v)) return true;
  const r = resolvedPath(v);
  if (r !== v && isBroadSpelling(r)) return true;
  const segs = r.split("/");
  return segs.length >= 2 && segs.every((s) => s === "..");
}

/**
 * Claude Code Read/Edit rule paths. "//path" is absolute, "~/path" is in the home directory, "/path"
 * is relative to the settings file (not the disk root) and "path" to the current directory; on
 * Windows "//c/..." is drive C. Only the absolute and home forms are resolved; the other spellings
 * keep the fixed-spelling test they always had.
 */
export function isBroadRulePath(spec: string): boolean {
  const v = spec.trim();
  if (isBroadSpelling(v)) return true;
  if (v.startsWith("//")) {
    const abs = v.slice(1);
    const drive = /^\/([A-Za-z])(\/|$)/.exec(abs);
    return isBroadPath(drive ? `${drive[1]}:/${abs.slice(drive[0].length)}` : abs);
  }
  return HOME_PREFIX_RE.test(v) && isBroadPath(v);
}

const SENSITIVE_PATH_RE =
  /(^|[\s/\\~*:(="'])\.(ssh|aws|gnupg|kube|azure|docker|password-store|vault-token)([\\/\s*)"']|$)|(^|[\\/\s*(])\.config[\\/](gcloud|gh|op)([\\/\s*)]|$)|(^|[\\/\s*(])\.env(\.(?!example|sample|template|dist)[A-Za-z0-9_-]+)?([\s*)"']|$)|(^|[\\/\s*(])\.(npmrc|pypirc|netrc|pgpass|git-credentials)([\s*)"']|$)|id_(rsa|dsa|ecdsa|ed25519)\b|(^|[\\/\s(])credentials(\.json|\.csv)?([\s*)"']|$)|\.(pem|p12|pfx|key|keystore|jks)([\s*)"']|$)|(^|[\\/\s(])(secrets?)\.(json|ya?ml|toml|env)([\s*)"']|$)|Library[\\/]Keychains|login\.keychain|\.claude\.json\b|\.config[\\/]Claude/i;

export function sensitivePathMatch(value: string): boolean {
  return SENSITIVE_PATH_RE.test(value);
}

// ---------------------------------------------------------------------------
// Misc
// ---------------------------------------------------------------------------

/**
 * True when a URL host name is this machine: localhost and *.localhost, the loopback range
 * 127.0.0.0/8 written as an address, ::1 (also as an IPv4-mapped loopback), 0.0.0.0 and Docker's
 * host alias. A public DNS name that only starts like an address ("127.0.0.1.evil.example") is not.
 */
export function isLocalHost(host: string): boolean {
  const h = host
    .toLowerCase()
    .replace(/^\[|\]$/g, "")
    .replace(/\.$/, "");
  return (
    h === "localhost" ||
    h.endsWith(".localhost") ||
    h === "::1" ||
    h === "0:0:0:0:0:0:0:1" ||
    h === "0.0.0.0" ||
    /^127\.\d{1,3}\.\d{1,3}\.\d{1,3}$/.test(h) ||
    /^::ffff:(127\.\d{1,3}\.\d{1,3}\.\d{1,3}|7f[0-9a-f]{2}:[0-9a-f]{1,4})$/.test(h) ||
    h === "host.docker.internal"
  );
}

export const PLACEHOLDER_RE =
  /^(<[^>]*>|\[[^\]]*\]|your[-_ ].*|.*[-_ ]here|x{3,}|\*{3,}|changeme|change[-_ ]me|replace[-_ ]?me|todo|tbd|placeholder|example.*|dummy|test|none|null|undefined|true|false|\.\.\.|-)$/i;
