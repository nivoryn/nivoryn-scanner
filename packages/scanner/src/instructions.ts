import type { ConfigSource } from "@nivoryn/shared";
import type { ImportedBy, ParsedDocument } from "@nivoryn/rules";
import { keyLine, readYamlFrontmatter, scalarText } from "./frontmatter";

/**
 * The command a Claude Code command or skill file defines, from its path: .claude/commands/a/b.md is
 * "/a:b" and .claude/skills/deploy/SKILL.md is "/deploy" (or its frontmatter name). Undefined for
 * any other instruction file. Claude Code docs, "Extend Claude with skills", how a skill gets its
 * command name.
 */
export function grantorOf(
  displayPath: string,
): { kind: "command" | "skill"; name: string } | undefined {
  const p = displayPath.replace(/\\/g, "/");
  const marker = ".claude/commands/";
  const cmd = p.lastIndexOf(marker);
  if (cmd >= 0 && (cmd === 0 || p[cmd - 1] === "/") && p.endsWith(".md")) {
    const rel = p.slice(cmd + marker.length, -3);
    if (rel) return { kind: "command", name: `/${rel.split("/").join(":")}` };
  }
  const skill = /(?:^|\/)\.claude\/skills\/([^/]+)\/SKILL\.md$/.exec(p);
  if (skill) return { kind: "skill", name: `/${skill[1]}` };
  return undefined;
}

/** Remove one pair of matching outer quotes. */
function unquote(v: string): string {
  const t = v.trim();
  if (t.length >= 2 && (t[0] === '"' || t[0] === "'") && t[t.length - 1] === t[0])
    return t.slice(1, -1).trim();
  return t;
}

const isSpace = (ch: string): boolean =>
  ch === " " || ch === "\t" || ch === "\n" || ch === "\r" || ch === "\f" || ch === "\v";

/**
 * Split an allowed-tools string into rules: at commas and white space outside parentheses, so
 * "Bash(git add *) Bash(git commit *)" is two rules (Claude Code accepts a space- or
 * comma-separated string). A "#" after white space outside parentheses starts a YAML comment.
 * One pass over the text, no regular expression.
 */
export function splitToolList(value: string): string[] {
  const out: string[] = [];
  let depth = 0;
  let start = -1;
  const flush = (end: number) => {
    if (start >= 0) {
      const rule = unquote(value.slice(start, end));
      if (rule) out.push(rule);
    }
    start = -1;
  };
  for (let i = 0; i < value.length; i++) {
    const ch = value[i]!;
    if (depth === 0 && ch === "#" && (i === 0 || isSpace(value[i - 1]!))) {
      flush(i);
      return out;
    }
    if (ch === "(") depth++;
    else if (ch === ")" && depth > 0) depth--;
    if (depth === 0 && (ch === "," || isSpace(ch))) {
      flush(i);
      continue;
    }
    if (start < 0) start = i;
  }
  flush(value.length);
  return out;
}

/** Text before a YAML comment ("#" after white space). Fixed-length pattern: linear on any input. */
function beforeComment(v: string): string {
  const hash = v.search(/\s#/);
  return hash >= 0 ? v.slice(0, hash) : v;
}

const FRONTMATTER_KEY = /^([A-Za-z0-9_-]+)[ \t]*:(.*)$/;
const BLOCK_SCALAR = /^[|>][+-]?[0-9]?[ \t]*(#.*)?$/;

export interface GrantFrontmatter {
  name?: string;
  tools: { rule: string; line: number }[];
  keyLine?: number;
}

/**
 * The tools a command's or skill's frontmatter pre-approves (allowed-tools: a space- or
 * comma-separated string, a YAML list, a flow list or a block scalar) and its name. Frontmatter
 * that is missing or not closed grants nothing. Read with a YAML parser (any layout a formatter
 * writes: a flow list over several lines, a quoted key, a continued scalar); frontmatter that is
 * not valid YAML is read line by line, leniently.
 */
export function grantFrontmatter(text: string): GrantFrontmatter {
  const fm = readYamlFrontmatter(text);
  if (!fm) return grantFrontmatterLines(text);
  const value = fm.data["allowed-tools"];
  const rawName = scalarText(fm.data.name);
  const name = rawName === undefined ? undefined : rawName.trim();
  if (value === undefined || value === null) return { name, tools: [] };
  let rules: string[];
  if (Array.isArray(value)) {
    const items = value.map((v) => scalarText(v)?.trim() ?? "").filter((v) => v !== "");
    // A flow list splits at every comma, also inside a rule's parentheses: "[Bash(a, b)]".
    const balanced = items.every((i) => i.split("(").length === i.split(")").length);
    rules = balanced ? items : splitToolList(items.join(", "));
  } else {
    const v = scalarText(value);
    if (v === undefined) return grantFrontmatterLines(text);
    rules = splitToolList(v);
  }
  const key = keyLine(fm, "allowed-tools") ?? fm.firstLine;
  const from = key - fm.firstLine;
  const tools = rules.map((rule) => {
    let line = key;
    for (let i = from; i < fm.lines.length; i++)
      if (fm.lines[i]!.includes(rule)) {
        line = fm.firstLine + i;
        break;
      }
    return { rule, line };
  });
  return { name, tools, keyLine: key };
}

/** The line reader: frontmatter that is not valid YAML. Every line is looked at once. */
function grantFrontmatterLines(text: string): GrantFrontmatter {
  const tools: { rule: string; line: number }[] = [];
  const firstEnd = text.indexOf("\n");
  if ((firstEnd === -1 ? text : text.slice(0, firstEnd)).trim() !== "---") return { tools };
  let name: string | undefined;
  let keyLine: number | undefined;
  let mode: "none" | "list" | "block" = "none";
  let block: string[] = [];
  let found: { rule: string; line: number }[] = [];
  let closed = false;
  const endBlock = () => {
    if (mode === "block" && keyLine !== undefined)
      for (const rule of splitToolList(block.join(" "))) found.push({ rule, line: keyLine });
    mode = "none";
    block = [];
  };
  let lineNo = 1;
  for (let start = firstEnd + 1; firstEnd !== -1 && start <= text.length;) {
    let end = text.indexOf("\n", start);
    if (end === -1) end = text.length;
    const line = text.slice(start, end).replace(/\r$/, "");
    start = end + 1;
    lineNo++;
    const trimmed = line.trim();
    if (trimmed === "---" || trimmed === "...") {
      closed = true;
      break;
    }
    const kv = FRONTMATTER_KEY.exec(line);
    if (kv) {
      endBlock();
      const key = kv[1]!;
      const value = kv[2]!.trim();
      if (key === "name") {
        name = unquote(beforeComment(value));
      } else if (key === "allowed-tools") {
        // A repeated key: YAML keeps the last one.
        found = [];
        keyLine = lineNo;
        if (value === "" || value.startsWith("#")) mode = "list";
        else if (BLOCK_SCALAR.test(value)) mode = "block";
        else {
          const v = unquote(value);
          let inner = v;
          if (v.startsWith("[")) {
            const close = v.lastIndexOf("]");
            inner = close > 0 ? v.slice(1, close) : v.slice(1);
          }
          for (const rule of splitToolList(inner)) found.push({ rule, line: lineNo });
        }
      }
      continue;
    }
    if (mode === "list") {
      const t = line.trimStart();
      if (t.startsWith("- ") || t === "-") {
        const rule = unquote(beforeComment(t.slice(1).trim()));
        if (rule) found.push({ rule, line: lineNo });
      } else if (trimmed !== "" && !trimmed.startsWith("#")) mode = "none";
    } else if (mode === "block") {
      if (trimmed === "" || line[0] === " " || line[0] === "\t") block.push(trimmed);
      else endBlock();
    }
  }
  if (!closed) return { tools };
  endBlock();
  // Returned as is: spreading a list of any length into push() overflows the stack.
  return { name, tools: found, keyLine };
}

/**
 * An instruction file is plain text: there is nothing to parse and nothing that can fail. A
 * Claude Code command or skill also carries the tools its frontmatter pre-approves.
 */
export function parseInstructionDocument(
  source: ConfigSource,
  text: string,
  importedBy?: ImportedBy,
): ParsedDocument {
  const doc: ParsedDocument = { source, data: null, text };
  if (importedBy) {
    doc.importedBy = importedBy;
    return doc;
  }
  const grantor = grantorOf(source.displayPath);
  if (!grantor) return doc;
  const fm = grantFrontmatter(text);
  if (fm.tools.length === 0) return doc;
  const name =
    grantor.kind === "skill" && fm.name && /^[A-Za-z0-9:._-]{1,64}$/.test(fm.name)
      ? `/${fm.name}`
      : grantor.name;
  const lines = new Map<string, number>();
  if (fm.keyLine !== undefined) lines.set("/allowed-tools", fm.keyLine);
  fm.tools.forEach((t, i) => lines.set(`/allowed-tools/${i}`, t.line));
  doc.grant = {
    kind: grantor.kind,
    name: name.length > 80 ? `${name.slice(0, 79)}…` : name,
    tools: fm.tools.map((t) => t.rule),
  };
  doc.lines = lines;
  return doc;
}
