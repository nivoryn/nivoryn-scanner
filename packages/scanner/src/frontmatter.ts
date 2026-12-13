import { load, CORE_SCHEMA } from "js-yaml";

/**
 * YAML frontmatter of a Markdown file (a Claude Code command, skill or subagent), read with a real
 * YAML parser: the core schema only (no custom types, nothing is constructed or run), bounded in
 * size and in the number of anchors. Undefined when there is no closed frontmatter block or the YAML
 * cannot be read (callers then fall back to their line reader).
 */
export const MAX_FRONTMATTER_BYTES = 64 * 1024;
const MAX_ANCHORS = 100;

export interface YamlFrontmatter {
  data: Record<string, unknown>;
  /** The frontmatter lines, without the opening and closing "---". */
  lines: string[];
  /** Line number (1-based) in the file of lines[0]. */
  firstLine: number;
}

export function frontmatterBlock(text: string): { lines: string[]; closed: boolean } | undefined {
  const all = text.split(/\r?\n/);
  if (all[0]?.trim() !== "---") return undefined;
  for (let i = 1; i < all.length; i++) {
    const t = all[i]!.trim();
    if (t === "---" || t === "...") return { lines: all.slice(1, i), closed: true };
  }
  return { lines: all.slice(1), closed: false };
}

export function readYamlFrontmatter(text: string): YamlFrontmatter | undefined {
  const block = frontmatterBlock(text);
  if (!block?.closed) return undefined;
  const yaml = block.lines.join("\n");
  if (yaml.length > MAX_FRONTMATTER_BYTES) return undefined;
  // Top-level keys start at the first column; an indented block is left to the line reader.
  const first = block.lines.find((l) => l.trim() !== "" && !l.trimStart().startsWith("#"));
  if (first !== undefined && /^\s/.test(first)) return undefined;
  // Anchors and aliases: allowed in small numbers, so a document cannot multiply its own size.
  const anchors = yaml.match(/(?:^|[\s[{,])[&*][^\s,\]}]/g);
  if (anchors && anchors.length > MAX_ANCHORS) return undefined;
  let data: unknown;
  try {
    data = load(yaml, { schema: CORE_SCHEMA, json: false });
  } catch {
    return undefined;
  }
  if (data === null || data === undefined) return { data: {}, lines: block.lines, firstLine: 2 };
  if (typeof data !== "object" || Array.isArray(data)) return undefined;
  return { data: data as Record<string, unknown>, lines: block.lines, firstLine: 2 };
}

/** File line of a top-level key (quoted or not), or undefined. The last one wins, as in YAML. */
export function keyLine(fm: YamlFrontmatter, key: string): number | undefined {
  let found: number | undefined;
  fm.lines.forEach((line, i) => {
    const m = /^(?:"((?:[^"\\]|\\.)*)"|'((?:[^']|'')*)'|([^\s"'#:][^:]*?))[ \t]*:(?:[ \t]|$)/.exec(
      line,
    );
    if (!m) return;
    const k = m[1] ?? m[2]?.replace(/''/g, "'") ?? m[3];
    if (k === key) found = fm.firstLine + i;
  });
  return found;
}

/** A scalar as text (numbers and booleans too); undefined for null, lists and maps. */
export function scalarText(v: unknown): string | undefined {
  if (typeof v === "string") return v;
  if (typeof v === "number" || typeof v === "boolean") return String(v);
  return undefined;
}
