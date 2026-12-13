import { randomBytes } from "node:crypto";
import { lstat, open, readFile, realpath, rename, unlink } from "node:fs/promises";
import { basename, dirname, join, resolve, sep } from "node:path";
import {
  createScanner,
  findNodeAtLocation,
  getNodeValue,
  modify,
  parseTree,
  printParseErrorCode,
  type Node,
  type ParseError,
} from "jsonc-parser";
import {
  redactText,
  scrubValues,
  SEVERITY_RANK,
  type Finding,
  type ScanResult,
  type SourceStatus,
} from "@nivoryn/shared";
import { lineAt } from "@nivoryn/rules";
import { parseToml } from "./toml";
import { printable } from "./terminal";

/**
 * `nivoryn fix`: a few safe, mechanical fixes, each a targeted text edit at the offsets of the
 * parsed node. The rest of the file is kept byte for byte (comments, order, indentation, line
 * endings). Every edited file is parsed again and compared with the expected value before anything
 * is written; a file that does not check out is left alone.
 *
 * Fixes:
 * - a literal credential in an MCP server's env or headers (NIV-011, HIGH or CRITICAL) becomes an
 *   environment-variable reference, only for clients whose documentation says they expand one;
 * - "defaultMode": "bypassPermissions" in Claude Code settings (NIV-002) is removed;
 * - an unpinned package (NIV-006) is pinned, only to a version the user gives with --pin.
 */

/** A text edit: replace text[start, end) with `text`. */
export interface TextEdit {
  start: number;
  end: number;
  text: string;
}

/** How a client reads an environment variable in its configuration file. */
type Client = {
  name: string;
  /** Official documentation of the variable syntax (also cited in the code comment below). */
  docs: string;
  style: "brace" | "env-colon" | "codex";
};

/*
 * Clients whose configuration expands environment variables, each checked against its own
 * documentation (December 2026):
 * - Claude Code .mcp.json: "${VAR}" and "${VAR:-default}" in command, args, env, url and headers.
 *   https://code.claude.com/docs/en/mcp#environment-variable-expansion-in-mcp-json
 * - VS Code .vscode/mcp.json ("servers" format, editor-managed): "${env:NAME}" (and ${input:...}).
 *   https://code.visualstudio.com/docs/copilot/reference/mcp-configuration
 * - Cursor .cursor/mcp.json: "${env:NAME}" in command, args, env, url and headers ("Config
 *   interpolation"). https://cursor.com/docs/context/mcp
 * - Gemini CLI settings.json: "$VAR" or "${VAR}" in the env block of an MCP server, and in every
 *   string value of settings.json. https://github.com/google-gemini/gemini-cli/blob/main/docs/tools/mcp-server.md
 *   and https://geminicli.com/docs/reference/configuration/
 * - Codex config.toml: no interpolation; `env` values are literal. `env_vars` lists variables to
 *   forward from Codex's own environment, so the key moves from `env` to `env_vars`.
 *   https://developers.openai.com/codex/mcp
 *
 * Not supported:
 * - Claude Desktop claude_desktop_config.json: no variable expansion is documented, and its own
 *   setup guide writes expanded values into "env" literally.
 *   https://modelcontextprotocol.io/docs/develop/connect-local-servers
 */
const CLAUDE_CODE: Client = {
  name: "Claude Code",
  docs: "https://code.claude.com/docs/en/mcp#environment-variable-expansion-in-mcp-json",
  style: "brace",
};
const VSCODE: Client = {
  name: "VS Code",
  docs: "https://code.visualstudio.com/docs/copilot/reference/mcp-configuration",
  style: "env-colon",
};
const CURSOR: Client = {
  name: "Cursor",
  docs: "https://cursor.com/docs/context/mcp",
  style: "env-colon",
};
const GEMINI: Client = {
  name: "Gemini CLI",
  docs: "https://github.com/google-gemini/gemini-cli/blob/main/docs/tools/mcp-server.md",
  style: "brace",
};
const CODEX: Client = {
  name: "Codex CLI",
  docs: "https://developers.openai.com/codex/mcp",
  style: "codex",
};

export const CLAUDE_DESKTOP_REASON =
  "Claude Desktop does not expand environment variables in claude_desktop_config.json (none is documented, and its setup guide at https://modelcontextprotocol.io/docs/develop/connect-local-servers writes values into env literally). A reference would be passed to the server as the literal text, so the server would stop working. Move the key to the server's own configuration or a secret store by hand, and rotate it.";

/** The client of a project file, or why its credentials are not changed. */
export function clientOf(
  source: Pick<SourceStatus, "displayPath" | "kind" | "label">,
): { client: Client } | { reason: string } {
  const p = source.displayPath;
  if (source.kind === "claude-code-mcp" && p === ".mcp.json") return { client: CLAUDE_CODE };
  if (p === ".vscode/mcp.json") return { client: VSCODE };
  if (p === ".cursor/mcp.json") return { client: CURSOR };
  if (source.kind === "gemini-settings" && p === ".gemini/settings.json") return { client: GEMINI };
  if (source.kind === "codex-config" && p === ".codex/config.toml") return { client: CODEX };
  if (source.kind === "claude-desktop") return { reason: CLAUDE_DESKTOP_REASON };
  return {
    reason: `nivoryn fix has not verified that ${source.label} reads environment-variable references, so it does not change this file. Move the key out of the file by hand and rotate it.`,
  };
}

/** The reference text for variable `name` in a client's syntax. */
function reference(client: Client, name: string): string {
  return client.style === "env-colon" ? `\${env:${name}}` : `\${${name}}`;
}

/** An environment-variable name from a key: "GITHUB_TOKEN" stays, "x-api-key" -> "X_API_KEY". */
export function variableName(...parts: string[]): string {
  const name = parts
    .join("_")
    .replace(/[^A-Za-z0-9]+/g, "_")
    .replace(/^_+|_+$/g, "")
    .toUpperCase();
  const safe = name || "MCP_SECRET";
  return /^[0-9]/.test(safe) ? `_${safe}` : safe;
}

/** RFC 6901 pointer -> path segments. */
export function pointerSegments(pointer: string): string[] {
  if (!pointer.startsWith("/")) return [];
  return pointer
    .slice(1)
    .split("/")
    .map((s) => s.replace(/~1/g, "/").replace(/~0/g, "~"));
}

/** A --pin argument: "<package>@<exact version>". */
export interface Pin {
  name: string;
  version: string;
}

const NPM_NAME_RE = /^(?:@[a-z0-9][a-z0-9._-]*\/)?[a-z0-9][a-z0-9._-]*$/i;
const EXACT_VERSION_RE = /^\d+\.\d+\.\d+(?:-[0-9A-Za-z.-]+)?(?:\+[0-9A-Za-z.-]+)?$/;

/** Parse --pin; throws with a message (never guesses a version). */
export function parsePin(spec: string): Pin {
  const at = spec.lastIndexOf("@");
  const name = at > 0 ? spec.slice(0, at) : "";
  const version = at > 0 ? spec.slice(at + 1) : "";
  if (!name || !NPM_NAME_RE.test(name) || !EXACT_VERSION_RE.test(version))
    throw new Error(
      `--pin ${printable(spec, 80)}: write it as <package>@<exact version>, e.g. @playwright/mcp@0.0.41 (a range or tag such as "latest" is not a pin).`,
    );
  return { name, version };
}

/** The package an npx-style argument names, with its version or tag if one is given. */
function packageOf(arg: string): { name: string; spec?: string } | undefined {
  const m = /^((?:@[a-z0-9][a-z0-9._-]*\/)?[a-z0-9][a-z0-9._-]*)(?:@(.+))?$/i.exec(arg);
  return m ? { name: m[1]!, spec: m[2] } : undefined;
}

export interface FileChange {
  /** Display path (relative to the project). */
  file: string;
  absPath: string;
  before: string;
  after: string;
  /** What was changed, in words. Never contains a secret value. */
  notes: string[];
  /** Credentials removed from the file: printed nowhere, used to scrub the diff. */
  secrets: string[];
  /** True when a credential was moved out: the key must be rotated. */
  rotate: boolean;
}

export interface FixPlan {
  changes: FileChange[];
  /** Findings nivoryn fix will not change, with the reason. */
  skipped: { file: string; what: string; reason: string }[];
  /** --pin packages for which no unpinned use was found. */
  unusedPins: Pin[];
}

type Action =
  | { kind: "secret"; finding: Finding; segments: string[]; where: "env" | "headers" }
  | { kind: "bypass"; finding: Finding; segments: string[] }
  | { kind: "pin"; finding: Finding; segments: string[]; index: number; runner: string; pin: Pin };

/** A valid environment-variable name in every shell: what a key must be to be used as one as is. */
const ENV_NAME_RE = /^[A-Za-z_][A-Za-z0-9_]*$/;

/**
 * Variable names chosen in one run, with the value each one stands for. Two different keys must
 * never share a name: the user can set one value per name, so one server would get the other's key.
 */
type Names = Map<string, string>;

/** The first candidate that is free or already stands for `value`; else the last one numbered. */
function claimName(names: Names, value: string, candidates: string[]): string {
  for (const c of candidates)
    if (!names.has(c) || names.get(c) === value) {
      names.set(c, value);
      return c;
    }
  const base = candidates[candidates.length - 1]!;
  for (let i = 2; ; i++) {
    const c = `${base}_${i}`;
    if (!names.has(c) || names.get(c) === value) {
      names.set(c, value);
      return c;
    }
  }
}

/**
 * Package runners that read "<package>@<version>" (npm's, Bun's and uv's), the only ones --pin edits.
 * docker takes image:tag, pipx and deno their own syntax: a wrong spelling would stop the server.
 */
const AT_VERSION_RUNNERS = new Set([
  "npx",
  "bunx",
  "bun x",
  "pnpm dlx",
  "pnpx",
  "yarn dlx",
  "npm exec",
  "npm x",
  "uvx",
  "uv tool run",
]);

/** The runner an NIV-006 title names: `… runs an unpinned package (<runner> <spec>)`. */
function runnerOf(title: string): string {
  const m = / runs an unpinned package \(([^()]*)\)$/.exec(title);
  if (!m) return "";
  const words = m[1]!.split(" ");
  return words.slice(0, -1).join(" ");
}

/** The node at `segments`, reading array indexes; for a key given twice, the last one (as parsers do). */
function nodeAt(tree: Node, segments: string[]): Node | undefined {
  let node: Node | undefined = tree;
  for (const seg of segments) {
    if (!node) return undefined;
    if (node.type === "object")
      node = node.children?.filter((p) => p.children?.[0]?.value === seg).pop()?.children?.[1];
    else if (node.type === "array" && /^\d+$/.test(seg)) node = node.children?.[Number(seg)];
    else return undefined;
  }
  return node;
}

/** The value at `segments` of parsed data (TOML). */
function valueAt(data: unknown, segments: string[]): unknown {
  let cur = data;
  for (const seg of segments) {
    if (!cur || typeof cur !== "object" || !Object.prototype.hasOwnProperty.call(cur, seg))
      return undefined;
    cur = (cur as Record<string, unknown>)[seg];
  }
  return cur;
}

/** Why a file cannot be edited safely, or its text. */
async function readEditable(absPath: string): Promise<{ text: string } | { reason: string }> {
  const st = await lstat(absPath).catch(() => null);
  if (!st) return { reason: "the file could not be read." };
  if (st.isSymbolicLink())
    return { reason: "the file is a symbolic link; edit the file it points to by hand." };
  if (!st.isFile()) return { reason: "not a regular file." };
  // Another name for the same file (a hard link) may sit outside the project: editing one edits both.
  if (st.nlink > 1)
    return {
      reason:
        "the file has more than one hard link, so the same file may also be used outside this project; edit it by hand.",
    };
  const buf = await readFile(absPath);
  if (
    buf.length >= 2 &&
    ((buf[0] === 0xff && buf[1] === 0xfe) || (buf[0] === 0xfe && buf[1] === 0xff))
  )
    return {
      reason:
        "the file is UTF-16. nivoryn fix only edits UTF-8 files, so that every other byte stays the same. Save it as UTF-8 and run it again.",
    };
  if (buf.length >= 3 && buf[0] === 0xef && buf[1] === 0xbb && buf[2] === 0xbf)
    return {
      reason:
        "the file starts with a byte-order mark (BOM). nivoryn fix does not edit such files, so that every other byte stays the same. Save it as UTF-8 without a BOM and run it again.",
    };
  let text: string;
  try {
    text = new TextDecoder("utf-8", { fatal: true }).decode(buf);
  } catch {
    return { reason: "the file is not valid UTF-8." };
  }
  return { text };
}

function jsonTree(text: string): { tree: Node } | { reason: string } {
  const errors: ParseError[] = [];
  const tree = parseTree(text, errors, { allowTrailingComma: true, disallowComments: false });
  if (errors.length || !tree) {
    const e = errors[0];
    return {
      reason: `the file has a parse error${e ? ` at line ${lineAt(text, e.offset)} (${printParseErrorCode(e.error)})` : ""}; fix it first.`,
    };
  }
  return { tree };
}

/** JSON.stringify with sorted keys, to compare two parsed documents. */
function stable(value: unknown): string {
  return JSON.stringify(value, (_k, v: unknown) =>
    v && typeof v === "object" && !Array.isArray(v)
      ? Object.fromEntries(
          Object.entries(v as Record<string, unknown>).sort(([a], [b]) =>
            a < b ? -1 : a > b ? 1 : 0,
          ),
        )
      : v,
  );
}

export function applyEdits(text: string, edits: TextEdit[]): string {
  const sorted = [...edits].sort((a, b) => a.start - b.start || a.end - b.end);
  for (let i = 1; i < sorted.length; i++)
    if (sorted[i]!.start < sorted[i - 1]!.end) throw new Error("overlapping edits");
  let out = "";
  let last = 0;
  for (const e of sorted) {
    out += text.slice(last, e.start) + e.text;
    last = e.end;
  }
  return out + text.slice(last);
}

/** Set a value at `path` inside a parsed JSON value (a deep copy is made by the caller). */
function setAt(root: unknown, path: string[], value: unknown): void {
  let cur = root as Record<string, unknown>;
  for (const seg of path.slice(0, -1)) cur = cur[seg] as Record<string, unknown>;
  const last = path[path.length - 1]!;
  if (value === undefined) delete cur[last];
  else cur[last] = value;
}

/** jsonc-parser SyntaxKind values (a const enum, which isolated modules cannot read). */
const COMMA_TOKEN = 5;
const LINE_COMMENT = 12;
const BLOCK_COMMENT = 13;
const EOF_TOKEN = 17;

/** Edits that remove one property of a JSON object, keeping the lines around it as they are. */
function deleteProperty(text: string, prop: Node, path: string[]): TextEdit[] {
  const obj = prop.parent;
  const siblings = obj?.children ?? [];
  const i = siblings.indexOf(prop);
  const lineStart = text.lastIndexOf("\n", prop.offset - 1) + 1;
  const before = text.slice(lineStart, prop.offset);
  const end = prop.offset + prop.length;
  const rest = /^[ \t]*(,?)[ \t]*(?:\/\/[^\r\n]*)?(\r?\n|$)/.exec(text.slice(end));
  if (/^[ \t]*$/.test(before) && rest) {
    const edits: TextEdit[] = [{ start: lineStart, end: end + rest[0].length, text: "" }];
    if (!rest[1] && i === siblings.length - 1 && i > 0) {
      // The last property goes: the comma after the one before it must go too.
      const prev = siblings[i - 1]!;
      const scanner = createScanner(text, true);
      scanner.setPosition(prev.offset + prev.length);
      for (let t = scanner.scan(); t !== EOF_TOKEN; t = scanner.scan()) {
        if (scanner.getTokenOffset() >= lineStart) break;
        if (t === COMMA_TOKEN) {
          const at = scanner.getTokenOffset();
          edits.push({ start: at, end: at + 1, text: "" });
          break;
        }
        if (t !== LINE_COMMENT && t !== BLOCK_COMMENT) break;
      }
    }
    return edits;
  }
  // The property shares its line with others: the smallest edit that removes it.
  return modify(text, path, undefined, {}).map((e) => ({
    start: e.offset,
    end: e.offset + e.length,
    text: e.content,
  }));
}

/** A string value with "Bearer " (or Basic, Token, Bot) keeps the scheme; only the token moves. */
function headerScheme(value: string): string {
  const m = /^(Bearer|Basic|Token|Bot)\s+\S/i.exec(value);
  return m ? `${m[1]} ` : "";
}

interface JsonResult {
  edits: TextEdit[];
  notes: string[];
  secrets: string[];
  rotate: boolean;
  skipped: { what: string; reason: string }[];
  pinned: Set<Pin>;
}

/** Plan the edits of one JSON file. */
function planJson(
  file: string,
  text: string,
  tree: Node,
  actions: Action[],
  client: Client | undefined,
  names: Names,
): JsonResult & { expected: unknown } {
  const out: JsonResult = {
    edits: [],
    notes: [],
    secrets: [],
    rotate: false,
    skipped: [],
    pinned: new Set(),
  };
  const expected = JSON.parse(JSON.stringify(getNodeValue(tree))) as unknown;
  for (const a of actions) {
    const node = findNodeAtLocation(tree, a.segments);
    if (a.kind === "secret") {
      const key = a.segments[a.segments.length - 1]!;
      const server = a.finding.server ?? a.segments[a.segments.length - 3] ?? "";
      const what = `MCP server "${printable(server, 80)}" ${a.where}.${printable(key, 80)}`;
      if (!client) continue;
      if (!node || node.type !== "string" || typeof node.value !== "string") {
        out.skipped.push({ what, reason: "the value is not a plain string in the file." });
        continue;
      }
      const value = node.value;
      const scheme = a.where === "headers" ? headerScheme(value) : "";
      const preferred =
        a.where === "env" && ENV_NAME_RE.test(key) ? key : variableName(server, key);
      const name = claimName(names, value.slice(scheme.length), [
        preferred,
        variableName(server, key),
      ]);
      const replacement = `${scheme}${reference(client, name)}`;
      out.edits.push({
        start: node.offset,
        end: node.offset + node.length,
        text: JSON.stringify(replacement),
      });
      setAt(expected, a.segments, replacement);
      out.secrets.push(
        value,
        value.slice(scheme.length),
        text.slice(node.offset + 1, node.offset + node.length - 1),
      );
      out.rotate = true;
      out.notes.push(
        `${what} now reads ${replacement} (${client.name} expands it: ${client.docs}). Set ${name} in your environment before you start ${client.name}.${name === preferred ? "" : ` (${preferred} already stands for a different key in this run, so this one is ${name}.)`}`,
      );
    } else if (a.kind === "bypass") {
      const prop = node?.parent;
      if (!node || node.value !== "bypassPermissions" || !prop || prop.type !== "property") {
        out.skipped.push({
          what: '"defaultMode": "bypassPermissions"',
          reason: "the setting is not a plain string property in the file.",
        });
        continue;
      }
      out.edits.push(...deleteProperty(text, prop, a.segments));
      setAt(expected, a.segments, undefined);
      out.notes.push(
        `removed "defaultMode": "bypassPermissions": Claude Code asks for permission again (its default mode).`,
      );
    } else {
      // Only the argument the finding names: the same text later in args is an argument of the
      // server itself ("--name foo-mcp"), not the package.
      if (!node || node.type !== "array") continue;
      const item = node.children?.[a.index];
      if (!item || item.type !== "string" || typeof item.value !== "string") continue;
      const pkg = packageOf(item.value);
      if (!pkg || pkg.name !== a.pin.name || pkg.spec === a.pin.version) continue;
      const serverName = printable(a.finding.server ?? a.segments[a.segments.length - 2] ?? "", 80);
      const prev = node.children?.[a.index - 1]?.value;
      // uvx --from takes a requirement (pkg==1.2.3), not the pkg@1.2.3 shorthand.
      if (!AT_VERSION_RUNNERS.has(a.runner) || prev === "--from") {
        out.pinned.add(a.pin);
        out.skipped.push({
          what: `--pin ${a.pin.name}`,
          reason: `MCP server "${serverName}" starts it with ${printable(a.runner || "a launcher", 40)}, which does not read <package>@<version> here (docker takes image:tag or an @sha256 digest; pipx and uvx --from take package==version). Pin it by hand.`,
        });
        continue;
      }
      const pinned = `${a.pin.name}@${a.pin.version}`;
      out.edits.push({
        start: item.offset,
        end: item.offset + item.length,
        text: JSON.stringify(pinned),
      });
      setAt(expected, [...a.segments, String(a.index)], pinned);
      out.pinned.add(a.pin);
      out.notes.push(
        `pinned ${printable(item.value, 120)} to ${printable(pinned, 120)} in MCP server "${serverName}".`,
      );
    }
  }
  return { ...out, expected };
}

/** Lines of a text with their start offsets; each line's text excludes its line break. */
function linesOf(text: string): { start: number; text: string; end: number; next: number }[] {
  const out: { start: number; text: string; end: number; next: number }[] = [];
  let start = 0;
  while (start <= text.length) {
    const nl = text.indexOf("\n", start);
    const next = nl < 0 ? text.length : nl + 1;
    let end = nl < 0 ? text.length : nl;
    if (end > start && text[end - 1] === "\r") end--;
    out.push({ start, text: text.slice(start, end), end, next });
    if (nl < 0) break;
    start = next;
  }
  return out;
}

const TOML_KEY = String.raw`(?:[A-Za-z0-9_-]+|"(?:[^"\\]|\\.)*"|'[^']*')`;
const TOML_STRING = String.raw`(?:"(?:[^"\\]|\\.)*"|'[^']*')`;

/** "a.\"b c\".d" -> ["a", "b c", "d"], or undefined for anything unusual. */
function dottedKey(text: string): string[] | undefined {
  const parts: string[] = [];
  const re = new RegExp(String.raw`\s*(${TOML_KEY})\s*(\.|$)`, "y");
  let pos = 0;
  while (pos < text.length) {
    re.lastIndex = pos;
    const m = re.exec(text);
    if (!m) return undefined;
    const k = m[1]!;
    if (k.startsWith('"')) {
      try {
        parts.push(JSON.parse(k) as string);
      } catch {
        return undefined;
      }
    } else parts.push(k.startsWith("'") ? k.slice(1, -1) : k);
    pos = re.lastIndex;
    if (m[2] === "") break;
  }
  return parts;
}

function bareKey(k: string): string {
  if (k.startsWith('"')) {
    try {
      return JSON.parse(k) as string;
    } catch {
      return k;
    }
  }
  return k.startsWith("'") ? k.slice(1, -1) : k;
}

const sameArray = (a: string[] | undefined, b: string[]) =>
  !!a && a.length === b.length && a.every((x, i) => x === b[i]);

/**
 * Move credentials of Codex MCP servers from `env` to `env_vars` (Codex reads them from its own
 * environment then). Handles the two common layouts: a [mcp_servers.<name>.env] table with one key
 * per line, and a one-line `env = { … }` in [mcp_servers.<name>]. Anything else is refused.
 */
function planCodex(
  text: string,
  data: Record<string, unknown>,
  actions: Extract<Action, { kind: "secret" }>[],
  names: Names,
): {
  edits: TextEdit[];
  expected: unknown;
  notes: string[];
  secrets: string[];
  skipped: { what: string; reason: string }[];
} {
  const lines = linesOf(text);
  const eol = text.includes("\r\n") ? "\r\n" : "\n";
  const edits: TextEdit[] = [];
  const notes: string[] = [];
  const secrets: string[] = [];
  const skipped: { what: string; reason: string }[] = [];
  const expected = JSON.parse(JSON.stringify(data)) as Record<string, unknown>;
  const headerRe = /^\s*\[\s*([^[\]]+?)\s*\]\s*(?:#.*)?$/;
  const headerAt = (i: number) => {
    const m = headerRe.exec(lines[i]!.text);
    return m ? dottedKey(m[1]!) : /^\s*\[/.test(lines[i]!.text) ? [] : undefined;
  };
  const byServer = new Map<string, Extract<Action, { kind: "secret" }>[]>();
  for (const a of actions) {
    const server = a.segments[1]!;
    const key = a.segments[a.segments.length - 1]!;
    const what = `MCP server "${printable(server, 80)}" ${a.segments[2]}.${printable(key, 80)}`;
    if (a.where !== "env" || a.segments.length !== 4 || a.segments[0] !== "mcp_servers") {
      skipped.push({
        what,
        reason:
          "Codex sends http_headers as written. Move the value to an environment variable and name it with env_http_headers or bearer_token_env_var (https://developers.openai.com/codex/mcp), then rotate it.",
      });
      continue;
    }
    // env_vars forwards a variable by the key's own name: it must be one a shell can set, and one
    // that no other moved key already uses with a different value.
    if (!ENV_NAME_RE.test(key)) {
      skipped.push({
        what,
        reason: `${printable(key, 80)} is not a name a shell can set as an environment variable, and env_vars forwards a variable under the key's own name. Rename the key (if the server accepts another name) or move it by hand, then rotate it.`,
      });
      continue;
    }
    const value = valueAt(data, a.segments);
    if (typeof value !== "string" || (names.has(key) && names.get(key) !== value)) {
      skipped.push({
        what,
        reason: `another server's ${printable(key, 80)} in this run has a different value, and Codex forwards one ${printable(key, 80)} from its environment to every server that lists it. Move this key by hand, then rotate it.`,
      });
      continue;
    }
    names.set(key, value);
    byServer.set(server, [...(byServer.get(server) ?? []), a]);
  }
  for (const [server, list] of byServer) {
    const refuse = (reason: string) => {
      for (const a of list)
        skipped.push({
          what: `MCP server "${printable(server, 80)}" env.${printable(a.segments[3]!, 80)}`,
          reason,
        });
    };
    const serverTable = (expected.mcp_servers as Record<string, Record<string, unknown>>)[server]!;
    const env = serverTable.env as Record<string, unknown> | undefined;
    // The [mcp_servers.<name>] header and its section.
    const head = lines.findIndex((_, i) => sameArray(headerAt(i), ["mcp_servers", server]));
    if (head < 0) {
      refuse(
        "the server is not written as a [mcp_servers.<name>] table, a layout nivoryn fix does not edit. Move the key to env_vars by hand and rotate it.",
      );
      continue;
    }
    let sectionEnd = lines.length;
    for (let i = head + 1; i < lines.length; i++)
      if (/^\s*\[/.test(lines[i]!.text)) {
        sectionEnd = i;
        break;
      }
    const keys: string[] = [];
    const serverEdits: TextEdit[] = [];
    const inline = new Map<number, string[]>();
    let ok = true;
    for (const a of list) {
      const key = a.segments[3]!;
      const line = (a.finding.evidence[0]?.line ?? 0) - 1;
      const l = lines[line];
      if (!l || !env || !(key in env)) {
        ok = false;
        break;
      }
      // Which table is the line in?
      let table: string[] | undefined;
      for (let i = line; i >= 0; i--) {
        const h = headerAt(i);
        if (h) {
          table = h;
          break;
        }
      }
      const entry = new RegExp(String.raw`^\s*(${TOML_KEY})\s*=\s*${TOML_STRING}\s*(?:#.*)?$`).exec(
        l.text,
      );
      if (sameArray(table, ["mcp_servers", server, "env"]) && entry && bareKey(entry[1]!) === key) {
        serverEdits.push({ start: l.start, end: l.next, text: "" });
      } else if (
        sameArray(table, ["mcp_servers", server]) &&
        /^\s*env\s*=\s*\{.*\}\s*(?:#.*)?$/.test(l.text)
      ) {
        inline.set(line, [...(inline.get(line) ?? []), key]);
      } else {
        ok = false;
        break;
      }
      keys.push(key);
      secrets.push(String(env[key]));
    }
    // One-line inline tables: drop the entries for the moved keys, keep the others as written.
    for (const [line, drop] of inline) {
      const l = lines[line]!;
      const m = /^(\s*env\s*=\s*\{)(.*)(\}\s*(?:#.*)?)$/.exec(l.text)!;
      const parts: string[] = [];
      const itemRe = new RegExp(
        String.raw`\s*(${TOML_KEY})\s*=\s*(${TOML_STRING}|[^,{}\[\]"']*)\s*(,|$)`,
        "y",
      );
      let pos = 0;
      const inner = m[2]!;
      while (pos < inner.length && ok) {
        itemRe.lastIndex = pos;
        const it = itemRe.exec(inner);
        if (!it || it[0] === "") {
          if (/^\s*$/.test(inner.slice(pos))) break;
          ok = false;
          break;
        }
        if (!drop.includes(bareKey(it[1]!))) parts.push(it[0].replace(/,\s*$/, "").trim());
        pos = itemRe.lastIndex;
      }
      if (!ok) break;
      const body = parts.length
        ? `${m[1]} ${parts.join(", ")} ${m[3]!.trimStart()}`
        : `${m[1]}${m[3]!.trimStart()}`;
      serverEdits.push({ start: l.start, end: l.end, text: body });
    }
    if (!ok) {
      refuse(
        "the env entry is written in a layout nivoryn fix does not edit. Move the key from env to env_vars by hand and rotate it.",
      );
      continue;
    }
    // env_vars in the server's section: extend a one-line array, or add one.
    const varsLine = lines
      .slice(head + 1, sectionEnd)
      .findIndex((l) => /^\s*env_vars\s*=/.test(l.text));
    const existing = Array.isArray(serverTable.env_vars) ? (serverTable.env_vars as unknown[]) : [];
    const add = keys.filter((k) => !existing.includes(k));
    if (varsLine >= 0) {
      const l = lines[head + 1 + varsLine]!;
      const m = /^(\s*env_vars\s*=\s*\[)(.*)(\]\s*(?:#.*)?)$/.exec(l.text);
      if (!m || !Array.isArray(serverTable.env_vars)) {
        refuse("env_vars is written over several lines. Add the key to env_vars by hand.");
        continue;
      }
      if (add.length) {
        const inner = m[2]!.replace(/\s*,?\s*$/, "");
        const items = add.map((k) => JSON.stringify(k)).join(", ");
        serverEdits.push({
          start: l.start,
          end: l.end,
          text: `${m[1]}${inner.trim() ? `${inner}, ${items}` : items}${m[3]}`,
        });
      }
    } else {
      // After the last key line of the section, so the new key stays in this table.
      let after = head;
      for (let i = head + 1; i < sectionEnd; i++) if (/^\s*[^\s#]/.test(lines[i]!.text)) after = i;
      const l = lines[after]!;
      const atEnd = l.next === l.end; // the last line, without a line break
      serverEdits.push({
        start: l.next,
        end: l.next,
        text: `${atEnd ? eol : ""}env_vars = [${add.map((k) => JSON.stringify(k)).join(", ")}]${atEnd ? "" : eol}`,
      });
    }
    for (const k of keys) delete (env as Record<string, unknown>)[k];
    serverTable.env_vars = [...existing, ...add];
    edits.push(...serverEdits);
    for (const k of keys)
      notes.push(
        `MCP server "${printable(server, 80)}" env.${printable(k, 80)} moved to env_vars: Codex now forwards ${printable(k, 80)} from its own environment (${CODEX.docs}). Set ${printable(k, 80)} in your environment before you start Codex.`,
      );
  }
  return { edits, expected, notes, secrets, skipped };
}

/** Plan every fix for a scanned project. Reads files; writes nothing. */
export async function planFixes(root: string, result: ScanResult, pins: Pin[]): Promise<FixPlan> {
  const plan: FixPlan = { changes: [], skipped: [], unusedPins: [] };
  const sources = new Map(result.sources.map((s) => [s.displayPath, s]));
  const actions = new Map<string, Action[]>();
  const usedPins = new Set<Pin>();
  const seenPins = new Set<string>();
  const names: Names = new Map();
  // Every literal credential the scan found, by file: none may show in a diff's context lines.
  const flagged = new Map<string, string[][]>();
  for (const f of [...result.findings, ...(result.accepted ?? [])])
    for (const ev of f.ruleId === "NIV-011" ? f.evidence : [])
      if (ev.pointer)
        flagged.set(ev.file, [...(flagged.get(ev.file) ?? []), pointerSegments(ev.pointer)]);
  // Risks accepted in the ignore file are a person's decision: say so, change nothing.
  for (const f of result.accepted ?? []) {
    const fixable =
      (f.ruleId === "NIV-011" && SEVERITY_RANK[f.severity] >= SEVERITY_RANK.HIGH) ||
      f.ruleId === "NIV-002" ||
      (f.ruleId === "NIV-006" && pins.length > 0);
    if (fixable)
      plan.skipped.push({
        file: f.evidence[0]?.file ?? "",
        what: printable(f.title, 160),
        reason:
          "accepted as a known risk in the ignore file, so nivoryn fix leaves it. Remove the entry to fix it.",
      });
  }
  // A file the scan could not parse has no findings, so say why nothing in it is changed.
  for (const s of result.sources)
    if (s.scope === "project" && s.status !== "parsed")
      plan.skipped.push({
        file: s.displayPath,
        what: "whole file",
        reason: `the scan could not evaluate it (${s.detail ?? s.status}), so nivoryn fix does not edit it.`,
      });
  const push = (file: string, a: Action) => actions.set(file, [...(actions.get(file) ?? []), a]);
  for (const f of result.findings) {
    const ev = f.evidence[0];
    if (!ev?.pointer) continue;
    const source = sources.get(ev.file);
    if (!source || source.scope !== "project" || source.status !== "parsed") continue;
    const segments = pointerSegments(ev.pointer);
    if (f.ruleId === "NIV-011" && SEVERITY_RANK[f.severity] >= SEVERITY_RANK.HIGH) {
      const where = segments[segments.length - 2];
      const mcp = /^Literal credential in MCP server /.test(f.title);
      if (mcp && (where === "env" || where === "headers" || where === "http_headers")) {
        push(ev.file, {
          kind: "secret",
          finding: f,
          segments,
          where: where === "env" ? "env" : "headers",
        });
      } else
        plan.skipped.push({
          file: ev.file,
          what: printable(f.title, 160),
          reason:
            "only a credential in an MCP server's env or headers is moved automatically. Move it out of the file by hand and rotate it.",
        });
    } else if (
      f.ruleId === "NIV-002" &&
      ev.pointer === "/permissions/defaultMode" &&
      source.kind === "claude-code-settings"
    ) {
      push(ev.file, { kind: "bypass", finding: f, segments });
    } else if (f.ruleId === "NIV-006" && pins.length) {
      // The pointer names the package's own argument: /…/args/<index>.
      const argsAt = segments.length - 2;
      if (segments[argsAt] !== "args" || !/^\d+$/.test(segments[argsAt + 1] ?? "")) continue;
      const args = segments.slice(0, argsAt + 1);
      const index = Number(segments[argsAt + 1]);
      for (const pin of pins) {
        const key = `${ev.file}\0${args.join("\0")}\0${index}\0${pin.name}`;
        if (seenPins.has(key)) continue;
        seenPins.add(key);
        push(ev.file, {
          kind: "pin",
          finding: f,
          segments: args,
          index,
          runner: runnerOf(f.title),
          pin,
        });
      }
    }
  }
  for (const [file, list] of actions) {
    const source = sources.get(file)!;
    const absPath = resolve(root, ...file.split("/"));
    if (!(absPath === root || absPath.startsWith(root.endsWith(sep) ? root : root + sep))) continue;
    const skip = (what: string, reason: string) => plan.skipped.push({ file, what, reason });
    const secretActions = list.filter(
      (a): a is Extract<Action, { kind: "secret" }> => a.kind === "secret",
    );
    const target = clientOf(source);
    if (secretActions.length && "reason" in target)
      for (const a of secretActions)
        skip(
          `MCP server "${printable(a.finding.server ?? "", 80)}" ${a.where}.${printable(a.segments[a.segments.length - 1]!, 80)}`,
          target.reason,
        );
    const client = "client" in target ? target.client : undefined;
    const read = await readEditable(absPath);
    if ("reason" in read) {
      for (const a of list)
        if (a.kind !== "secret" || client)
          skip(a.kind === "pin" ? `--pin ${a.pin.name}` : actionLabel(a), read.reason);
      continue;
    }
    const text = read.text;
    let edits: TextEdit[] = [];
    let notes: string[] = [];
    let secrets: string[] = [];
    let rotate = false;
    let verify: (after: string) => boolean;
    if (file.endsWith(".toml")) {
      const parsed = parseToml(text);
      if (!parsed.ok) {
        for (const a of list)
          skip(actionLabel(a), `the file has a parse error at line ${parsed.line}; fix it first.`);
        continue;
      }
      for (const a of list)
        if (a.kind === "pin")
          skip(
            `--pin ${a.pin.name}`,
            "--pin edits JSON files only; pin it in config.toml by hand.",
          );
      if (!client || client.style !== "codex") continue;
      const r = planCodex(text, parsed.data, secretActions, names);
      edits = r.edits;
      notes = r.notes;
      secrets = r.secrets;
      for (const segs of flagged.get(file) ?? []) {
        const v = valueAt(parsed.data, segs);
        if (typeof v === "string") secrets.push(v);
      }
      rotate = r.notes.length > 0;
      for (const s of r.skipped) skip(s.what, s.reason);
      verify = (after) => {
        const again = parseToml(after);
        return again.ok && stable(again.data) === stable(r.expected);
      };
    } else if (file.endsWith(".json") || file.endsWith(".jsonc")) {
      const parsed = jsonTree(text);
      if ("reason" in parsed) {
        for (const a of list) skip(actionLabel(a), parsed.reason);
        continue;
      }
      const own = list.filter((a) => a.kind !== "secret" || client);
      const r = planJson(file, text, parsed.tree, own, client, names);
      edits = r.edits;
      notes = r.notes;
      secrets = r.secrets;
      for (const segs of flagged.get(file) ?? []) {
        const n = nodeAt(parsed.tree, segs);
        if (n?.type === "string" && typeof n.value === "string")
          secrets.push(n.value, text.slice(n.offset + 1, n.offset + n.length - 1));
      }
      rotate = r.rotate;
      for (const s of r.skipped) skip(s.what, s.reason);
      for (const p of r.pinned) usedPins.add(p);
      verify = (after) => {
        const again = jsonTree(after);
        return !("reason" in again) && stable(getNodeValue(again.tree)) === stable(r.expected);
      };
    } else {
      for (const a of list) skip(actionLabel(a), "nivoryn fix edits JSON and TOML files only.");
      continue;
    }
    if (!edits.length) continue;
    let after: string;
    try {
      after = applyEdits(text, edits);
    } catch {
      for (const a of list) skip(actionLabel(a), "the edits overlap; change the file by hand.");
      continue;
    }
    if (!verify(after)) {
      for (const a of list)
        skip(
          actionLabel(a),
          "the edited file did not check out when parsed again, so it was left alone.",
        );
      continue;
    }
    plan.changes.push({
      file,
      absPath,
      before: text,
      after,
      notes,
      secrets: [...new Set(secrets)].filter(Boolean),
      rotate,
    });
  }
  plan.unusedPins = pins.filter((p) => !usedPins.has(p));
  return plan;
}

function actionLabel(a: Action): string {
  if (a.kind === "bypass") return '"defaultMode": "bypassPermissions"';
  if (a.kind === "pin") return `--pin ${a.pin.name}`;
  return `MCP server "${printable(a.finding.server ?? "", 80)}" ${a.where}.${printable(a.segments[a.segments.length - 1]!, 80)}`;
}

/** Myers diff of two line lists: the edit script as [op, oldIndex, newIndex]. */
function diffLines(a: string[], b: string[]): ["=" | "-" | "+", number, number][] {
  const n = a.length;
  const m = b.length;
  const max = n + m;
  const v = new Map<number, number>([[1, 0]]);
  const trace: Map<number, number>[] = [];
  outer: for (let d = 0; d <= max; d++) {
    trace.push(new Map(v));
    for (let k = -d; k <= d; k += 2) {
      let x =
        k === -d || (k !== d && (v.get(k - 1) ?? -1) < (v.get(k + 1) ?? -1))
          ? (v.get(k + 1) ?? 0)
          : (v.get(k - 1) ?? 0) + 1;
      let y = x - k;
      while (x < n && y < m && a[x] === b[y]) {
        x++;
        y++;
      }
      v.set(k, x);
      if (x >= n && y >= m) break outer;
    }
  }
  const script: ["=" | "-" | "+", number, number][] = [];
  let x = n;
  let y = m;
  for (let d = trace.length - 1; d >= 0; d--) {
    const vd = trace[d]!;
    const k = x - y;
    const prevK =
      k === -d || (k !== d && (vd.get(k - 1) ?? -1) < (vd.get(k + 1) ?? -1)) ? k + 1 : k - 1;
    const prevX = vd.get(prevK) ?? 0;
    const prevY = prevX - prevK;
    while (x > prevX && y > prevY) {
      script.push(["=", x - 1, y - 1]);
      x--;
      y--;
    }
    if (d > 0) {
      if (x === prevX) script.push(["+", x, y - 1]);
      else script.push(["-", x - 1, y]);
    }
    x = prevX;
    y = prevY;
  }
  return script.reverse();
}

/**
 * A unified diff of one change, with every removed credential replaced by [REDACTED] (and any
 * other recognised secret in a shown line too). Line breaks are not shown; "\r" is dropped.
 */
export function unifiedDiff(change: FileChange, context = 3): string {
  const split = (t: string) => {
    const l = t.split("\n").map((s) => s.replace(/\r$/, ""));
    if (l.length > 1 && l[l.length - 1] === "") l.pop();
    return l;
  };
  const a = split(change.before);
  const b = split(change.after);
  const script = diffLines(a, b);
  const show = (line: string) => printable(redactText(scrubValues(line, change.secrets)), 4000);
  const out = [`--- a/${printable(change.file, 200)}`, `+++ b/${printable(change.file, 200)}`];
  const changed = script.map((s, i) => (s[0] !== "=" ? i : -1)).filter((i) => i >= 0);
  let i = 0;
  while (i < changed.length) {
    const first = changed[i]!;
    let last = first;
    while (i + 1 < changed.length && changed[i + 1]! - last <= context * 2 + 1)
      last = changed[++i]!;
    i++;
    const from = Math.max(0, first - context);
    const to = Math.min(script.length - 1, last + context);
    const part = script.slice(from, to + 1);
    const oldStart = part.find((s) => s[0] !== "+")?.[1] ?? part[0]![1];
    const newStart = part.find((s) => s[0] !== "-")?.[2] ?? part[0]![2];
    const oldLen = part.filter((s) => s[0] !== "+").length;
    const newLen = part.filter((s) => s[0] !== "-").length;
    out.push(
      `@@ -${oldLen ? oldStart + 1 : oldStart},${oldLen} +${newLen ? newStart + 1 : newStart},${newLen} @@`,
    );
    for (const [op, ai, bi] of part)
      out.push(
        op === "+" ? `+${show(b[bi]!)}` : op === "-" ? `-${show(a[ai]!)}` : ` ${show(a[ai]!)}`,
      );
  }
  return out.join("\n") + "\n";
}

/** True when `p` is `root` or inside it. */
function within(root: string, p: string): boolean {
  return p === root || p.startsWith(root.endsWith(sep) ? root : root + sep);
}

/**
 * Write the planned changes. A file is written only if it is still the regular file that was read
 * (not replaced by a symbolic link or given a second hard link, still inside the project, same
 * text). The new text goes to a temporary file next to it that then replaces it, so a failed write
 * never leaves half a file. A file that could not be written is listed with the reason.
 */
export async function writeChanges(
  plan: FixPlan,
  root?: string,
): Promise<{
  written: string[];
  changedSince: string[];
  failed: { file: string; reason: string }[];
}> {
  const written: string[] = [];
  const changedSince: string[] = [];
  const failed: { file: string; reason: string }[] = [];
  const realRoot = root ? await realpath(root).catch(() => undefined) : undefined;
  for (const c of plan.changes) {
    const st = await lstat(c.absPath).catch(() => null);
    if (!st || !st.isFile() || st.nlink > 1) {
      changedSince.push(c.file);
      continue;
    }
    if (root) {
      const dir = await realpath(dirname(c.absPath)).catch(() => undefined);
      if (!realRoot || !dir || !within(realRoot, dir)) {
        changedSince.push(c.file);
        continue;
      }
    }
    const now = await readFile(c.absPath, "utf8").catch(() => undefined);
    if (now !== c.before) {
      changedSince.push(c.file);
      continue;
    }
    const tmp = join(
      dirname(c.absPath),
      `.${basename(c.absPath)}.nivoryn-${randomBytes(6).toString("hex")}.tmp`,
    );
    try {
      const fh = await open(tmp, "wx", st.mode & 0o7777);
      try {
        await fh.writeFile(c.after, "utf8");
        await fh.sync();
      } finally {
        await fh.close();
      }
      await rename(tmp, c.absPath);
      written.push(c.file);
    } catch (err) {
      await unlink(tmp).catch(() => undefined);
      failed.push({ file: c.file, reason: (err as NodeJS.ErrnoException).code ?? "write error" });
    }
  }
  return { written, changedSince, failed };
}
