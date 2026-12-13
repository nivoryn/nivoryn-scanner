import { parseTree, getNodeValue, printParseErrorCode, type ParseError } from "jsonc-parser";
import { jsonNestingDepth, MAX_JSON_DEPTH, type ConfigSource } from "@nivoryn/shared";
import type { ParsedDocument } from "@nivoryn/rules";
import { lineAt } from "@nivoryn/rules";
import { parseToml } from "./toml";
import { keyLine, readYamlFrontmatter, scalarText } from "./frontmatter";

/**
 * Text of a configuration file. Editors on Windows save JSON with a byte-order mark or as UTF-16
 * (PowerShell 5 `Out-File`); clients read those files, so the scanner must read them too.
 */
export function decodeText(buf: Buffer): string {
  if (buf.length >= 2 && buf[0] === 0xff && buf[1] === 0xfe)
    return buf.subarray(2).toString("utf16le");
  if (buf.length >= 2 && buf[0] === 0xfe && buf[1] === 0xff) {
    // UTF-16 big-endian: swap each byte pair and decode as little-endian.
    const even = buf.subarray(2, 2 + ((buf.length - 2) & ~1));
    return Buffer.from(even).swap16().toString("utf16le");
  }
  if (buf.length >= 3 && buf[0] === 0xef && buf[1] === 0xbb && buf[2] === 0xbf)
    return buf.subarray(3).toString("utf8");
  return buf.toString("utf8");
}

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

/**
 * Parse a Markdown subagent definition with YAML frontmatter. Values are kept as text: a list
 * becomes its items joined with ", ", and a key with no value (null) is left out. Frontmatter that
 * is not valid YAML is read line by line (simple key: value subset).
 */
export function parseAgentDocument(source: ConfigSource, text: string): ParseOutcome {
  const fm = readYamlFrontmatter(text);
  if (fm) {
    const values: Record<string, string> = Object.create(null);
    const lines: Record<string, number> = Object.create(null);
    for (const [key, v] of Object.entries(fm.data)) {
      let value: string | undefined;
      if (Array.isArray(v))
        value = v
          .map((i) => scalarText(i)?.trim() ?? "")
          .filter((i) => i !== "")
          .join(", ");
      else value = scalarText(v)?.trim();
      if (value === undefined) continue;
      values[key] = value;
      lines[key] = keyLine(fm, key) ?? fm.firstLine;
    }
    return {
      ok: true,
      doc: {
        source,
        data: values,
        text,
        frontmatter: { values, lines, bodyStartLine: fm.firstLine + fm.lines.length + 1 },
      },
    };
  }
  return parseAgentDocumentLines(source, text);
}

function parseAgentDocumentLines(source: ConfigSource, text: string): ParseOutcome {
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
