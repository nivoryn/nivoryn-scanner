import { parseTree, getNodeValue, printParseErrorCode, type ParseError } from "jsonc-parser";
import { jsonNestingDepth, MAX_JSON_DEPTH, type ConfigSource } from "@nivoryn/shared";
import type { ParsedDocument } from "@nivoryn/rules";
import { lineAt } from "@nivoryn/rules";
import { parseToml } from "./toml";

export type ParseOutcome = { ok: true; doc: ParsedDocument } | { ok: false; detail: string };

/** Parse JSON (with comments / trailing commas tolerated, as VS Code and Cursor allow). */
export function parseJsonDocument(
  source: ConfigSource,
  text: string,
  opts: { allowArray?: boolean } = {},
): ParseOutcome {
  if (jsonNestingDepth(text) > MAX_JSON_DEPTH) {
    return {
      ok: false,
      detail: `JSON is nested more than ${MAX_JSON_DEPTH} levels deep. The file was not evaluated.`,
    };
  }
  const errors: ParseError[] = [];
  const tree = parseTree(text, errors, { allowTrailingComma: true, disallowComments: false });
  if (errors.length > 0 || !tree) {
    const first = errors[0];
    const where = first ? ` at line ${lineAt(text, first.offset)}` : "";
    return {
      ok: false,
      detail: `Invalid JSON${where}${first ? ` (${printParseErrorCode(first.error)})` : ""}. The file was not evaluated.`,
    };
  }
  const data: unknown = getNodeValue(tree);
  if (typeof data !== "object" || data === null || (Array.isArray(data) && !opts.allowArray)) {
    return {
      ok: false,
      detail: "Top-level value is not a JSON object. The file was not evaluated.",
    };
  }
  return { ok: true, doc: { source, data, tree, text } };
}

/** Parse TOML (Codex CLI config.toml). The reader is built in and never evaluates anything. */
export function parseTomlDocument(source: ConfigSource, text: string): ParseOutcome {
  const outcome = parseToml(text);
  if (!outcome.ok) {
    return {
      ok: false,
      detail: `Invalid TOML at line ${outcome.line} (${outcome.message}). The file was not evaluated.`,
    };
  }
  return { ok: true, doc: { source, data: outcome.data, text, lines: outcome.lines } };
}

/** Parse a Markdown subagent definition with YAML-style frontmatter (simple key: value subset). */
export function parseAgentDocument(source: ConfigSource, text: string): ParseOutcome {
  const values: Record<string, string> = Object.create(null);
  const lines: Record<string, number> = Object.create(null);
  const all = text.split(/\r?\n/);
  if (all[0]?.trim() !== "---") {
    return {
      ok: false,
      detail: "No frontmatter block found; the subagent definition could not be interpreted.",
    };
  }
  let end = -1;
  let currentKey: string | undefined;
  for (let i = 1; i < all.length; i++) {
    const line = all[i]!;
    if (line.trim() === "---") {
      end = i;
      break;
    }
    const kv = /^([A-Za-z0-9_-]+)\s*:\s*(.*)$/.exec(line);
    if (kv) {
      currentKey = kv[1]!;
      values[currentKey] = kv[2]!.trim().replace(/^["']|["']$/g, "");
      lines[currentKey] = i + 1;
    } else if (currentKey && /^\s+-\s+/.test(line)) {
      const item = line.replace(/^\s+-\s+/, "").trim();
      values[currentKey] = values[currentKey] ? `${values[currentKey]}, ${item}` : item;
    }
  }
  if (end === -1)
    return {
      ok: false,
      detail: "Unterminated frontmatter block; the subagent definition could not be interpreted.",
    };
  return {
    ok: true,
    doc: { source, data: values, text, frontmatter: { values, lines, bodyStartLine: end + 2 } },
  };
}
