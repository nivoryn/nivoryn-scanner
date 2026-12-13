import { load, CORE_SCHEMA } from "js-yaml";
import type { ConfigSource } from "@nivoryn/shared";
import { toPointer, type ParsedDocument } from "@nivoryn/rules";

/**
 * YAML configuration files (Continue MCP server blocks, Goose config.yaml), read with a real YAML
 * parser on the core schema only: no custom types, nothing is constructed or run. Anchors and
 * aliases are allowed in small numbers, so a document cannot multiply its own size.
 */
const MAX_ANCHORS = 100;

export type YamlOutcome = { ok: true; doc: ParsedDocument } | { ok: false; detail: string };

export function parseYamlDocument(source: ConfigSource, text: string): YamlOutcome {
  const anchors = text.match(/(?:^|[\s[{,:-])[&*][^\s,\]}]/g);
  if (anchors && anchors.length > MAX_ANCHORS)
    return {
      ok: false,
      detail: `YAML uses more than ${MAX_ANCHORS} anchors or aliases. The file was not evaluated.`,
    };
  let data: unknown;
  try {
    // json: a key written twice keeps its last value, as most YAML readers do, instead of failing.
    data = load(text, { schema: CORE_SCHEMA, json: true });
  } catch (e) {
    const line = (e as { mark?: { line?: number } }).mark?.line;
    return {
      ok: false,
      detail: `Invalid YAML${typeof line === "number" ? ` at line ${line + 1}` : ""}. The file was not evaluated.`,
    };
  }
  if (typeof data !== "object" || data === null || Array.isArray(data))
    return {
      ok: false,
      detail: "Top-level value is not a YAML mapping. The file was not evaluated.",
    };
  return { ok: true, doc: { source, data, text, lines: yamlLines(text) } };
}

const KEY_RE = /^("(?:[^"\\]|\\.)*"|'(?:[^']|'')*'|[^\s#'"[\]{},][^#]*?)[ \t]*:(?:[ \t]+|$)(.*)$/;
const BLOCK_SCALAR_RE = /^[|>][-+0-9]*[ \t]*(#.*)?$/;

interface Entry {
  indent: number;
  seg: string | number;
  seq: boolean;
  /** For a key whose value is a nested block: the next list index under it. */
  next: number;
}

/**
 * JSON pointer of each block-style key and list item mapped to its 1-based line, for evidence
 * locations. A best-effort reading of indentation: flow collections and multi-line plain scalars
 * are not entered, block scalars (| and >) are skipped. A pointer that is not found falls back to
 * its nearest enclosing one.
 */
export function yamlLines(text: string): Map<string, number> {
  const out = new Map<string, number>();
  const stack: Entry[] = [{ indent: -1, seg: "", seq: false, next: 0 }];
  const pathOf = () => stack.slice(1).map((e) => e.seg);
  let skipAbove: number | undefined;
  const lines = text.split(/\r?\n/);
  for (let n = 0; n < lines.length; n++) {
    const raw = lines[n]!;
    if (!raw.trim() || raw.trimStart().startsWith("#")) continue;
    if (/^(---|\.\.\.)\s*$/.test(raw)) continue;
    let indent = raw.length - raw.trimStart().length;
    if (skipAbove !== undefined) {
      if (indent > skipAbove) continue;
      skipAbove = undefined;
    }
    let rest = raw.slice(indent);
    // List items: "- " (possibly several on one line, "- - x").
    while (/^-(?:[ \t]+|$)/.test(rest)) {
      while (
        stack.length > 1 &&
        (stack[stack.length - 1]!.indent > indent ||
          (stack[stack.length - 1]!.indent === indent && stack[stack.length - 1]!.seq))
      )
        stack.pop();
      const parent = stack[stack.length - 1]!;
      stack.push({ indent, seg: parent.next++, seq: true, next: 0 });
      out.set(toPointer(pathOf()), n + 1);
      const after = rest.replace(/^-[ \t]*/, "");
      indent += rest.length - after.length;
      rest = after;
      if (!rest) break;
    }
    const m = KEY_RE.exec(rest);
    if (!m) continue;
    let key = m[1]!;
    if (key.startsWith('"')) {
      try {
        key = JSON.parse(key) as string;
      } catch {
        key = key.slice(1, -1);
      }
    } else if (key.startsWith("'")) key = key.slice(1, -1).replace(/''/g, "'");
    while (stack.length > 1 && stack[stack.length - 1]!.indent >= indent) {
      // A list item that holds this key stays: its indent is that of the dash.
      const top = stack[stack.length - 1]!;
      if (top.seq && top.indent < indent) break;
      stack.pop();
    }
    stack.push({ indent, seg: key, seq: false, next: 0 });
    out.set(toPointer(pathOf()), n + 1);
    const value = m[2]!.trim();
    if (BLOCK_SCALAR_RE.test(value)) skipAbove = indent;
  }
  return out;
}
