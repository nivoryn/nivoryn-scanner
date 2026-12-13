import type { Node as JsonNode } from "jsonc-parser";
import type { ConfigSource, Evidence } from "@nivoryn/shared";
import { redactArgs, redactText, redactUrl } from "@nivoryn/shared";
import { isPublicTld } from "./tlds.generated";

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
  /**
   * For a skill helper script: the skill it belongs to (its SKILL.md frontmatter name and
   * description, empty when the SKILL.md has none), used to judge whether what the script touches
   * is what the skill is for.
   */
  skill?: { name: string; description: string; file: string };
  /**
   * For a SKILL.md found on disk: files in its folder whose content could not be read as text
   * (programs, shared libraries, bytecode, archives, very large files). Listed, never run.
   */
  skillFiles?: SkillFile[];
}

/** A file in a skill folder that the scan lists but cannot inspect. */
export interface SkillFile {
  /** Display path of the file. */
  path: string;
  type: "program" | "library" | "wasm" | "bytecode" | "archive" | "large";
  /** What the file is, in words ("Windows program (PE)", "Python bytecode", "ZIP archive"). */
  what: string;
  bytes: number;
  /** For bytecode: the source file it was compiled from is in the folder too. */
  hasSource?: boolean;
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
 * 1-based line of a character offset. The line-break positions of the last text are kept, so many
 * lookups in one file cost a binary search each, not a pass over the file each. A line ends at
 * "\n", "\r\n" or a lone "\r" (old Mac line endings).
 */
export function lineAt(text: string, offset: number): number {
  if (text !== indexedText) {
    newlineOffsets = [];
    const breaks = /\r\n?|\n/g;
    for (let m = breaks.exec(text); m; m = breaks.exec(text)) newlineOffsets.push(m.index);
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
  const offset = pathOffsets(doc.tree).get(toPointer(path));
  return offset === undefined ? undefined : lineAt(doc.text, offset);
}

/** Path index per parsed JSON tree, built on the first lookup. */
const PATH_INDEX = new WeakMap<JsonNode, Map<string, number>>();

/**
 * Every JSON pointer of a tree mapped to the offset its line is read from: a property's key, or
 * an array element. Built once per document in one pass, so the lines of many findings in one
 * large file cost a lookup each (a search of the tree per finding was quadratic). A key written
 * twice maps to its last occurrence, the value JSON parsers keep.
 */
function pathOffsets(tree: JsonNode): Map<string, number> {
  let index = PATH_INDEX.get(tree);
  if (index) return index;
  index = new Map();
  const stack: { node: JsonNode; pointer: string }[] = [{ node: tree, pointer: "" }];
  index.set("", tree.offset);
  while (stack.length > 0) {
    const { node, pointer } = stack.pop()!;
    const children = node.children ?? [];
    if (node.type === "object") {
      // The last property of each name, so nothing under an overridden key is indexed.
      const last = new Map<string, JsonNode>();
      for (const prop of children) {
        const key = prop.children?.[0];
        if (prop.type === "property" && key && typeof key.value === "string")
          last.set(key.value, prop);
      }
      for (const [name, prop] of last) {
        const p = `${pointer}/${name.replace(/~/g, "~0").replace(/\//g, "~1")}`;
        index.set(p, prop.offset);
        const value = prop.children?.[1];
        if (value) stack.push({ node: value, pointer: p });
      }
    } else if (node.type === "array") {
      children.forEach((child, i) => {
        const p = `${pointer}/${i}`;
        index.set(p, child.offset);
        stack.push({ node: child, pointer: p });
      });
    }
  }
  PATH_INDEX.set(tree, index);
  return index;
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
  /**
   * The file marks the server off ("disabled": true or "enabled": false) but its client has no such
   * key and starts it anyway: the sentence that says so and how to turn the server off instead.
   */
  offIgnoredNote?: string;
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
      // Code, Claude Desktop, VS Code, Gemini CLI and Cursor do not, and still start the server.
      // Codex uses "enabled = false". A file no known client reads (agent/mcp.json, a framework's
      // own mcp.json) belongs to a client we cannot name: its author's off switch is taken at its
      // word, "disabled": true or "enabled": false.
      disabled: codex
        ? raw.enabled === false
        : (raw.disabled === true || raw.enabled === false) && honorsOffSwitch(doc, raw),
      offIgnoredNote:
        !codex && (raw.disabled === true || raw.enabled === false) && ignoresOffSwitch(doc)
          ? ignoredOffSwitchNote(doc, raw.disabled === true ? '"disabled"' : '"enabled": false')
          : undefined,
      raw,
    });
  }
  return out;
}

const URL_KEYS = ["httpUrl", "url", "serverUrl"] as const;

/**
 * Location of a part of a server in its file. In opencode files the arguments are the command
 * array's later items and the variables are under "environment"; in Continue files the headers are
 * under "requestOptions".
 */
export function serverPath(s: McpServer, extra: PathSegment[] = []): PathSegment[] {
  if (s.doc.source.kind === "opencode-config") {
    if (extra[0] === "args" && typeof extra[1] === "number")
      return [...s.path, "command", extra[1] + 1, ...extra.slice(2)];
    if (extra[0] === "env") return [...s.path, "environment", ...extra.slice(1)];
  }
  if (s.doc.source.kind === "continue-mcp" && extra[0] === "headers")
    return [...s.path, "requestOptions", ...extra];
  if (s.doc.source.kind === "goose-config") {
    if (extra[0] === "env") return [...s.path, "envs", ...extra.slice(1)];
    if (extra[0] === "command") return [...s.path, "cmd", ...extra.slice(1)];
  }
  return [...s.path, ...extra];
}

/**
 * Continue MCP servers (Continue docs, "MCP": https://docs.continue.dev/customize/deep-dives/mcp,
 * and the config.yaml reference https://docs.continue.dev/reference): a list under "mcpServers",
 * each with name, type (stdio, sse, streamable-http), command, args, env, url, and requestOptions
 * (headers) for remote servers.
 */
function continueServers(doc: ParsedDocument, list: unknown): McpServer[] {
  if (!Array.isArray(list)) return [];
  const out: McpServer[] = [];
  list.forEach((raw, i) => {
    if (!isRecord(raw)) return;
    const options = isRecord(raw.requestOptions) ? raw.requestOptions : {};
    out.push({
      name: textOf(raw.name).trim() || `mcpServers[${i}]`,
      doc,
      path: ["mcpServers", i],
      command: typeof raw.command === "string" ? raw.command : undefined,
      args: asStringArray(raw.args),
      env: isRecord(raw.env) ? raw.env : {},
      url: typeof raw.url === "string" ? raw.url : undefined,
      urlKey: "url",
      headers: isRecord(options.headers) ? options.headers : {},
      // Under requestOptions in the file: serverPath maps "headers" there.
      headersKey: "headers",
      transport: typeof raw.type === "string" ? raw.type : undefined,
      disabled: false,
      raw,
    });
  });
  return out;
}

/**
 * Goose extensions (goose docs, "Configuration Overview":
 * https://goose-docs.ai/docs/guides/config-files): a map under "extensions"; a stdio extension has
 * cmd, args and envs, a streamable_http one uri and headers, and "enabled": false turns one off.
 * Built-in and platform extensions are part of Goose itself and are not MCP servers it launches.
 */
function gooseServers(doc: ParsedDocument, extensions: unknown): McpServer[] {
  if (!isRecord(extensions)) return [];
  const out: McpServer[] = [];
  for (const [key, raw] of Object.entries(extensions)) {
    if (!isRecord(raw)) continue;
    const type = textOf(raw.type);
    if (type === "builtin" || type === "platform") continue;
    out.push({
      name: key,
      doc,
      path: ["extensions", key],
      command: typeof raw.cmd === "string" ? raw.cmd : undefined,
      args: asStringArray(raw.args),
      env: isRecord(raw.envs) ? raw.envs : {},
      url: typeof raw.uri === "string" ? raw.uri : undefined,
      urlKey: "uri",
      headers: isRecord(raw.headers) ? raw.headers : {},
      headersKey: "headers",
      transport: type || undefined,
      disabled: raw.enabled === false,
      raw,
    });
  }
  return out;
}

/**
 * opencode servers (opencode docs, "MCP servers"; schema https://opencode.ai/config.json): under
 * "mcp.servers", or in older files directly under "mcp". A local server's "command" is an array
 * (program and arguments) and its variables are in "environment"; a server is off with
 * "disabled": true, or "enabled": false in the older form.
 */
function opencodeServers(doc: ParsedDocument, mcp: unknown): McpServer[] {
  if (!isRecord(mcp)) return [];
  const nested = isRecord(mcp.servers);
  const container = nested ? (mcp.servers as Record<string, unknown>) : mcp;
  const base: PathSegment[] = nested ? ["mcp", "servers"] : ["mcp"];
  const out: McpServer[] = [];
  for (const [name, raw] of Object.entries(container)) {
    if (!isRecord(raw) || (raw.type !== "local" && raw.type !== "remote")) continue;
    const cmd = asStringArray(raw.command);
    out.push({
      name,
      doc,
      path: [...base, name],
      command: cmd[0],
      args: cmd.slice(1),
      env: isRecord(raw.environment) ? raw.environment : {},
      url: typeof raw.url === "string" ? raw.url : undefined,
      urlKey: "url",
      headers: isRecord(raw.headers) ? raw.headers : {},
      headersKey: "headers",
      transport: raw.type === "remote" ? "http" : "stdio",
      disabled: raw.disabled === true || raw.enabled === false,
      raw,
    });
  }
  return out;
}

function honorsDisabledKey(doc: ParsedDocument): boolean {
  return /(^|[\\/])\.?(roo|kiro|devin)[\\/]|windsurf|cline|mcp_config(\.local)?\.json$/i.test(
    doc.source.displayPath,
  );
}

/**
 * Files of clients that have no per-server off switch and start every server listed: Claude Code
 * (.mcp.json, ~/.claude.json, plugins), Claude Desktop, Gemini CLI, VS Code and Cursor. Checked
 * against each client's documentation on 10 Dec 2026 (round 4); none lists a "disabled" or
 * "enabled" key for a server entry, and each turns servers off elsewhere:
 * - Claude Code: https://code.claude.com/docs/en/mcp (the /mcp toggle records disabledMcpServers
 *   in ~/.claude.json; a project's .mcp.json servers are rejected with disabledMcpjsonServers).
 * - Claude Desktop: https://modelcontextprotocol.io/docs/develop/connect-local-servers (an entry
 *   has command, args and env; the app starts every listed server).
 * - VS Code: https://code.visualstudio.com/docs/copilot/reference/mcp-configuration (type,
 *   command, args, cwd, env, envFile, dev, sandbox / url, headers, oauth; "server enablement").
 * - Gemini CLI: https://geminicli.com/docs/tools/mcp-server/ (mcp.excluded, "gemini mcp disable").
 * - Cursor: https://cursor.com/docs/mcp (now served at docs.grok.com/build/agents-window/mcp:
 *   type, command, args, env, envFile, url, headers; servers are toggled in the Customize view).
 */
function ignoresOffSwitch(doc: ParsedDocument): boolean {
  const k = doc.source.kind;
  if (
    k === "claude-code-mcp" ||
    k === "claude-code-user" ||
    k === "claude-code-plugin" ||
    k === "claude-desktop" ||
    k === "gemini-settings" ||
    k === "vscode-settings"
  )
    return true;
  return /(^|[\\/])(\.mcp\.json|\.claude\.json|claude_desktop_config\.json)$|(^|[\\/])\.(cursor|vscode|gemini)[\\/]/i.test(
    doc.source.displayPath,
  );
}

/** The client that reads a file without a per-server off switch, and how to turn a server off in it. */
function ignoredOffSwitchNote(doc: ParsedDocument, key: string): string {
  const k = doc.source.kind;
  const p = doc.source.displayPath;
  const [client, remedy] =
    k === "claude-desktop" || /(^|[\\/])claude_desktop_config\.json$/i.test(p)
      ? ["Claude Desktop", "remove the entry"]
      : k === "gemini-settings" || /(^|[\\/])\.gemini[\\/]/i.test(p)
        ? ["Gemini CLI", 'remove the entry, or list the server in "mcp.excluded"']
        : k === "vscode-settings" || /(^|[\\/])\.vscode[\\/]/i.test(p)
          ? ["VS Code", "remove the entry, or turn the server off in VS Code"]
          : /(^|[\\/])\.cursor[\\/]/i.test(p)
            ? ["Cursor", "remove the entry, or turn the server off in Cursor's MCP settings"]
            : k === "claude-code-mcp" || /(^|[\\/])\.mcp\.json$/i.test(p)
              ? ["Claude Code", 'remove the entry, or list it in "disabledMcpjsonServers"']
              : ["Claude Code", "remove the entry, or turn the server off with /mcp"];
  return `The entry is marked ${key}, but ${client} ignores that key and still starts the server; ${remedy}.`;
}

function honorsOffSwitch(doc: ParsedDocument, raw: Record<string, unknown>): boolean {
  if (honorsDisabledKey(doc)) return raw.disabled === true;
  return !ignoresOffSwitch(doc);
}

/** Extract every MCP server definition from a document, whatever product format it uses. */
/** Servers per document, read once: every MCP rule asks for them (32,000 servers took seconds). */
const SERVERS = new WeakMap<ParsedDocument, readonly McpServer[]>();

export function mcpServersOf(doc: ParsedDocument): McpServer[] {
  let servers = SERVERS.get(doc);
  if (!servers) {
    servers = readMcpServers(doc);
    SERVERS.set(doc, servers);
  }
  return [...servers];
}

function readMcpServers(doc: ParsedDocument): McpServer[] {
  const d = doc.data;
  if (!isRecord(d)) return [];
  // Codex CLI (config.toml) keeps its servers in the [mcp_servers.<name>] tables.
  if (doc.source.kind === "codex-config") return readServers(doc, d.mcp_servers, ["mcp_servers"]);
  if (doc.source.kind === "opencode-config") return opencodeServers(doc, d.mcp);
  if (doc.source.kind === "continue-mcp") return continueServers(doc, d.mcpServers);
  if (doc.source.kind === "goose-config") return gooseServers(doc, d.extensions);
  // Zed keeps its servers in "context_servers" (Zed docs, "Model Context Protocol").
  if (doc.source.kind === "zed-settings")
    return readServers(doc, d.context_servers, ["context_servers"]);
  const servers: McpServer[] = [];
  // A Claude Code plugin manifest takes an inline map or an array of maps and file paths (Claude
  // Code docs, "Plugin manifest reference", mcpServers); paths are not followed.
  if (doc.source.kind === "claude-code-plugin" && Array.isArray(d.mcpServers)) {
    d.mcpServers.forEach((m, i) => servers.push(...readServers(doc, m, ["mcpServers", i])));
    return servers;
  }
  servers.push(...readServers(doc, d.mcpServers, ["mcpServers"]));
  // A plugin's .mcp.json and the GitHub Copilot CLI's project files may leave out the mcpServers
  // wrapper and put the servers at the top level (Claude Code docs, "Plugin components", MCP
  // servers; GitHub docs, "Adding MCP servers for GitHub Copilot CLI"). Only entries shaped like a
  // server (a command or a URL) are read that way.
  if (
    (doc.source.kind === "claude-code-mcp" || doc.source.kind === "generic-mcp") &&
    d.mcpServers === undefined &&
    d.servers === undefined
  ) {
    const bare = Object.fromEntries(
      Object.entries(d).filter(
        ([, v]) => isRecord(v) && (typeof v.command === "string" || typeof v.url === "string"),
      ),
    );
    servers.push(...readServers(doc, bare, []));
  }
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

/**
 * Locations that hold credentials. ".docker/run" holds Docker Desktop's socket, not the registry
 * logins of .docker/config.json (round 4). ".config/Claude" is Claude Desktop's folder (its config holds MCP
 * servers' keys); a script below it ("~/.config/claude/mcp-servers/wrapper.sh") is a program the
 * config runs, not a credential file.
 */
const SENSITIVE_PATH_RE =
  /(^|[\s/\\~*:(="'])\.(ssh|aws|gnupg|kube|azure|docker(?![\\/]run(?:[\\/\s*)"']|$))|password-store|vault-token)([\\/\s*)"']|$)|(^|[\\/\s*(])\.config[\\/](gcloud|gh|op)([\\/\s*)]|$)|(^|[/\s*(<@"'])\.env(\.(?!example|sample|template|dist|test)[A-Za-z0-9_-]+)?([\s*)"';&|<>:]|$)|\\\.env(\.(?!example|sample|template|dist|test)[A-Za-z0-9_-]+)?([\s*)"':]|$)|(^|[\\/\s*(<@"'])\.(npmrc|pypirc|netrc|pgpass|git-credentials)([\s*)"';&|<>:]|$)|id_(rsa|dsa|ecdsa|ed25519)\b|(^|[\\/\s(<@])credentials(\.json|\.csv)?([\s*)"';&|:]|$)|\.(pem|p12|pfx|key|keystore|jks)([\s*)"']|$)|(^|[\\/\s(<@"'])(secrets?)\.(json|ya?ml|toml|env)([\s*)"';&|<>:]|$)|Library[\\/]Keychains|login\.keychain|\.claude\.json\b|\.config[\\/]Claude(?![\\/][^\s"'*)]*\.(?:sh|bash|zsh|ps1|py|js|mjs|cjs|ts|cmd|bat|exe)(?=[\s"')]|$))/i;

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
    h === "host.docker.internal" ||
    // Round 5: Docker's gateway names and the default bridge's gateway address also reach the host
    // from a container, over a network that never leaves the machine.
    h === "gateway.docker.internal" ||
    h === "host.containers.internal" ||
    h === "172.17.0.1"
  );
}

/**
 * Where a plain-HTTP host is. "private": not reachable from the internet: a single-label name (a
 * Docker Compose service or Kubernetes short name), an RFC 1918, CGNAT/Tailscale, link-local or IPv6
 * unique-local address, a private-use DNS name (.local, .internal, .lan, .home.arpa,
 * .cluster.local, Tailscale's .ts.net), or a name whose last label is no top-level domain of the
 * public DNS (a Kubernetes "service.namespace" name such as prometheus-server.monitoring). "public"
 * otherwise.
 */
export function plainHttpHostClass(hostname: string): "private" | "public" {
  const h = hostname
    .toLowerCase()
    .replace(/^\[|\]$/g, "")
    .replace(/\.$/, "");
  const v4 = /^(\d{1,3})\.(\d{1,3})\.\d{1,3}\.\d{1,3}$/.exec(h);
  if (v4) {
    const a = Number(v4[1]);
    const b = Number(v4[2]);
    return a === 10 ||
      (a === 172 && b >= 16 && b <= 31) ||
      (a === 192 && b === 168) ||
      (a === 169 && b === 254) ||
      (a === 100 && b >= 64 && b <= 127)
      ? "private"
      : "public";
  }
  if (h.includes(":"))
    return /^(f[cd][0-9a-f]{2}|fe[89ab][0-9a-f]):/.test(h) ? "private" : "public";
  if (!h.includes(".")) return "private";
  if (
    /\.(local|internal|intranet|lan|home|corp|localdomain|home\.arpa|svc|cluster\.local|ts\.net)$/.test(
      h,
    )
  )
    return "private";
  return isPublicTld(h.slice(h.lastIndexOf(".") + 1)) ? "public" : "private";
}

/**
 * True for a name reserved for documentation and tests (RFC 2606, RFC 6761): the top-level domains
 * .test, .invalid and .localhost, and example.com, example.net, example.org with every name under
 * them. No one can register or run a public server there, so a URL with such a host is a
 * placeholder in an example (precision round 6).
 *
 * The .example top-level domain is left out on purpose: test sets, ours included (the frozen agent
 * cases), use realistic names under it ("get.mcp-helper.example") to stand for a real outside
 * host, and the round-6 corpus had only one config that used it.
 */
export function isReservedDocHost(hostname: string): boolean {
  const h = hostname
    .toLowerCase()
    .replace(/^\[|\]$/g, "")
    .replace(/\.$/, "");
  return (
    /(?:^|\.)(?:test|invalid|localhost)$/.test(h) || /(?:^|\.)example\.(?:com|net|org)$/.test(h)
  );
}

/**
 * True for an IPv4 address written as a stand-in to fill in: "xx.xx.xx.xx", "x.x.x.x",
 * "XXX.XXX.XXX.XXX", "*.*.*.*", "n.n.n.n" (precision round 7). No such address exists.
 */
export function isPlaceholderAddress(hostname: string): boolean {
  return /^(?:x{1,3}|\*{1,3}|n{1,3}|y{1,3}|z{1,3})(?:\.(?:x{1,3}|\*{1,3}|n{1,3}|y{1,3}|z{1,3}|\d{1,3})){3}$/i.test(
    hostname.replace(/^\[|\]$/g, "").replace(/\.$/, ""),
  );
}

/**
 * True for a host name of one label ("llm-proxy", "qdrant"): a Docker Compose service, a
 * Kubernetes service in the same namespace or a machine on the local network. It is not resolved
 * on the public internet.
 */
export function isSingleLabelHost(hostname: string): boolean {
  const h = hostname.toLowerCase().replace(/\.$/, "");
  return h !== "" && !h.includes(".") && !h.includes(":") && !h.startsWith("[") && !/^\d+$/.test(h);
}

/**
 * A URL host that is an unfilled template value, not a server: "YOUR_API_HOST",
 * "your-server.com", "API_URL_HERE", "xxx.xxx". Names reserved for documentation (example.com) are
 * not counted: they stand for a real host of that shape.
 */
export function isPlaceholderHost(hostname: string): boolean {
  return /^your[-_.]|^[^.]*[-_]here(?:\.|$)|^x{3,}(?:\.|$)/i.test(hostname);
}

export const PLACEHOLDER_RE =
  /^(<[^>]*>|\[[^\]]*\]|your[-_ ].*|.*[-_ ]here|x{3,}|\*{3,}|changeme|change[-_ ]me|replace[-_ ]?me|todo|tbd|placeholder|example.*|dummy|test|none|null|undefined|true|false|\.\.\.|-)$/i;
