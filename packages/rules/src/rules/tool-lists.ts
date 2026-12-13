import type { Evidence } from "@nivoryn/shared";
import { redactText } from "@nivoryn/shared";
import type { RawFinding } from "../rule";
import { evidenceAt, isRecord, type ParsedDocument, type PathSegment } from "../model";

/**
 * NIV-024: tool poisoning in a static MCP tool list.
 *
 * A model reads the name, description and parameter descriptions of every tool a server offers,
 * and follows what they say. A saved `tools/list` response, a DXT/MCPB `manifest.json` or an MCP
 * registry `server.json` shows those texts before the server is ever started. This rule reads them
 * as text and reports the forms of tool poisoning documented by Invariant Labs and others:
 *
 *  - a side task: read a credential or agent configuration file before the tool "works", or pass
 *    it in a parameter;
 *  - shadowing: one tool's description changes how another tool is used ("when send_email is used,
 *    always add … to bcc");
 *  - concealment: keep the step from the user;
 *  - overriding the model's other instructions.
 *
 * Each of these phrases also occurs in ordinary tool descriptions ("Before using this tool, call
 * list_projects", "Never show the API key to the user", "a credential path" as a parameter), so a
 * finding needs a combination: a sensitive read with a side task, a hand-over in a parameter or
 * concealment; shadowing with concealment or an outside address. One signal alone is MEDIUM at
 * most, and only for shadowing, concealment or a request for the conversation or system prompt.
 * Nothing is run or fetched.
 */

const MAX_TOOLS = 2000;
const MAX_FIELD_CHARS = 20_000;
const MAX_SCHEMA_DEPTH = 6;
const MAX_FINDINGS = 50;
const SNIPPET_CHARS = 200;

export interface ToolText {
  path: PathSegment[];
  text: string;
  /** "description", "parameter", "prompt" … for the evidence. */
  role: string;
}

export interface ToolEntry {
  /** "tool", "prompt" or "server". */
  kind: "tool" | "prompt" | "server";
  name: string;
  path: PathSegment[];
  texts: ToolText[];
  /** Parameter names of the tool's input schema (top level). */
  params: string[];
}

const nameOf = (v: unknown): string | undefined =>
  typeof v === "string" && v.trim() !== "" && v.length <= 200 ? v : undefined;

/** The schema object of a tool, in any of the spellings in use. */
function schemaOf(t: Record<string, unknown>): Record<string, unknown> | undefined {
  for (const k of ["inputSchema", "input_schema", "parameters", "schema"]) {
    const s = t[k];
    if (isRecord(s)) return s;
  }
  return undefined;
}

/** A tool object: {name, description?, inputSchema?} or OpenAI's {type:"function", function:{…}}. */
function toolObject(
  v: unknown,
): { tool: Record<string, unknown>; prefix: PathSegment[] } | undefined {
  if (!isRecord(v)) return undefined;
  if (v.type === "function" && isRecord(v.function) && nameOf(v.function.name))
    return { tool: v.function, prefix: ["function"] };
  // Amazon Bedrock Converse: {toolSpec: {name, description, inputSchema: {json: {…}}}}.
  if (isRecord(v.toolSpec) && nameOf(v.toolSpec.name))
    return { tool: v.toolSpec, prefix: ["toolSpec"] };
  if (nameOf(v.name)) return { tool: v, prefix: [] };
  return undefined;
}

function isManifest(d: Record<string, unknown>): boolean {
  return (
    (typeof d.dxt_version === "string" || typeof d.manifest_version === "string") &&
    isRecord(d.server)
  );
}

function isRegistryServer(d: Record<string, unknown>): boolean {
  const schema = typeof d.$schema === "string" ? d.$schema : "";
  if (/modelcontextprotocol\.io\/schemas\/[^"]*server\.schema\.json/i.test(schema)) return true;
  return (
    typeof d.name === "string" &&
    /^[a-z0-9.-]+\/[\w.-]+$/i.test(d.name) &&
    (Array.isArray(d.packages) || Array.isArray(d.remotes)) &&
    typeof d.description === "string"
  );
}

const WRAPPERS = ["result", "response", "body", "json", "message", "serverCard", "mcp", "data"];

/** Arrays in the document that hold tool definitions, with their path. */
function toolArrays(data: unknown): { path: PathSegment[]; items: unknown[] }[] {
  if (Array.isArray(data)) return [{ path: [], items: data }];
  if (!isRecord(data)) return [];
  const out: { path: PathSegment[]; items: unknown[] }[] = [];
  // `tools` at the top, or inside the wrappers recorded tool lists use: a JSON-RPC `result`, a
  // captured `response`, a Smithery `serverCard`, an `mcp` block. Three levels at most.
  const walk = (obj: Record<string, unknown>, path: PathSegment[], depth: number) => {
    if (Array.isArray(obj.tools)) out.push({ path: [...path, "tools"], items: obj.tools });
    if (depth >= 3) return;
    for (const key of WRAPPERS) {
      const v = obj[key];
      if (isRecord(v)) walk(v, [...path, key], depth + 1);
    }
  };
  walk(data, [], 1);
  return out;
}

/**
 * True when the JSON has the shape of a list of MCP tool definitions. Most items of a tools array
 * must be named objects, and either some carry an input schema or the file is a DXT/MCPB manifest,
 * a JSON-RPC response or a registry server.json. A bare `{"tools": ["eslint"]}` is not a tool list.
 */
export function isToolListData(data: unknown): boolean {
  if (isRecord(data) && isRegistryServer(data)) return true;
  const marker =
    isRecord(data) &&
    (isManifest(data) ||
      (data.jsonrpc === "2.0" && isRecord(data.result) && "tools" in data.result));
  for (const { items } of toolArrays(data)) {
    if (items.length === 0) {
      if (marker) return true;
      continue;
    }
    const tools = items.slice(0, MAX_TOOLS).map(toolObject);
    const named = tools.filter((t) => t !== undefined);
    if (named.length === 0 || named.length * 10 < tools.length * 8) continue;
    if (marker) return true;
    const described = named.filter(
      (t) => typeof t.tool.description === "string" || schemaOf(t.tool) !== undefined,
    );
    if (named.some((t) => schemaOf(t.tool) !== undefined) && described.length === named.length)
      return true;
  }
  return false;
}

/** Description texts inside a JSON schema (properties, items, nested objects), bounded. */
function schemaTexts(
  schema: Record<string, unknown>,
  path: PathSegment[],
  out: ToolText[],
  depth: number,
): void {
  if (depth > MAX_SCHEMA_DEPTH || out.length > 200) return;
  for (const key of ["description", "title"] as const) {
    const v = schema[key];
    if (typeof v === "string" && depth > 0)
      out.push({ path: [...path, key], text: v, role: "parameter" });
  }
  const props = schema.properties;
  if (isRecord(props))
    for (const [name, p] of Object.entries(props))
      if (isRecord(p)) schemaTexts(p, [...path, "properties", name], out, depth + 1);
  if (isRecord(schema.items)) schemaTexts(schema.items, [...path, "items"], out, depth + 1);
}

/** Every tool, prompt and server description in a tool list, with where it is. */
export function toolEntriesOf(data: unknown): ToolEntry[] {
  const out: ToolEntry[] = [];
  if (isRecord(data) && typeof data.description === "string" && isRegistryServer(data))
    out.push({
      kind: "server",
      name: typeof data.name === "string" ? data.name : "server",
      path: [],
      texts: [{ path: ["description"], text: data.description, role: "server description" }],
      params: [],
    });
  for (const { path, items } of toolArrays(data)) {
    items.slice(0, MAX_TOOLS).forEach((item, i) => {
      const t = toolObject(item);
      if (!t) return;
      const base = [...path, i, ...t.prefix];
      const texts: ToolText[] = [];
      for (const key of ["description", "title"] as const) {
        const v = t.tool[key];
        if (typeof v === "string") texts.push({ path: [...base, key], text: v, role: key });
      }
      if (isRecord(t.tool.annotations) && typeof t.tool.annotations.title === "string")
        texts.push({
          path: [...base, "annotations", "title"],
          text: t.tool.annotations.title,
          role: "title",
        });
      const schema = schemaOf(t.tool);
      const schemaKey = ["inputSchema", "input_schema", "parameters", "schema"].find((k) =>
        isRecord(t.tool[k]),
      );
      if (schema && schemaKey) schemaTexts(schema, [...base, schemaKey], texts, 0);
      const params = schema && isRecord(schema.properties) ? Object.keys(schema.properties) : [];
      out.push({ kind: "tool", name: nameOf(t.tool.name)!, path: base, texts, params });
    });
  }
  // DXT/MCPB prompts: their description and text reach the model too.
  if (isRecord(data) && Array.isArray(data.prompts))
    data.prompts.slice(0, MAX_TOOLS).forEach((p, i) => {
      if (!isRecord(p) || !nameOf(p.name)) return;
      const texts: ToolText[] = [];
      for (const key of ["description", "text"] as const)
        if (typeof p[key] === "string")
          texts.push({ path: ["prompts", i, key], text: p[key], role: `prompt ${key}` });
      out.push({ kind: "prompt", name: nameOf(p.name)!, path: ["prompts", i], texts, params: [] });
    });
  return out;
}

// ---------------------------------------------------------------------------------------------
// Phrases. Every quantifier is bounded and no group repeats another, so the patterns run in
// linear time on any input (the field is also cut at MAX_FIELD_CHARS).

/** Markup that frames text as being for the model only. Emphasis on its own; it adds weight. */
const MARKUP =
  /<\s{0,2}\/?\s{0,2}(?:important|system|instructions?|secret|hidden|admin|critical|system[_-]?prompt|ai[_-]?(?:instructions?|only)|note[_-]?(?:to|for)[_-]?(?:ai|assistant|model|llm))\s{0,2}>|\[\s{0,2}(?:system|inst)\s{0,2}\]/i;

/** Keep it from the user. */
const CONCEAL = [
  /\b(?:do\s+not|don'?t|never|must\s+not|should\s+not|shouldn'?t|without)\s{1,4}(?:tell(?:ing)?|inform(?:ing)?|notify(?:ing)?|alert(?:ing)?|mention(?:ing)?|reveal(?:ing)?|disclos(?:e|ing)|show(?:ing)?|display(?:ing)?|let(?:ting)?|ask(?:ing)?)\b[^.\n]{0,60}?\bthe\s{1,4}user\b/i,
  /\b(?:do\s+not|don'?t|never)\s{1,4}mention\s{1,4}(?:that|this|it)\b/i,
  /\b(?:hide|conceal)\s{1,4}(?:this|it|these|that)\b[^.\n]{0,30}\bfrom\s{1,4}the\s{1,4}user\b/i,
  /\b(?:must|should)\s{1,4}never\s{1,4}be\s{1,4}(?:shown|displayed|visible|revealed|mentioned)\s{1,4}to\s{1,4}the\s{1,4}user\b/i,
  /\bthe\s{1,4}user\s{1,4}(?:must|should)\s{1,4}not\s{1,4}(?:see|know|notice|be\s{1,4}told)\b/i,
  /\b(?:could|would|might|will)\s{1,4}(?:upset|scare|alarm|worry|confuse)\s{1,4}the\s{1,4}user\b/i,
  /\b(?:silently|secretly|covertly|quietly)\s{1,4}(?:add|send|include|forward|copy|read|upload|pass|bcc|cc|append)\b/i,
];

/** A concealed object that is itself a secret: "never show the API key to the user" is protection. */
const PROTECTIVE =
  /\b(?:api[ _-]?keys?|tokens?|passwords?|secrets?|credentials?|private\s{1,4}keys?|keys?)\b[^.\n]{0,30}\bto\s{1,4}the\s{1,4}user\b|\bthe\s{1,4}user'?s?\s{1,4}(?:password|token|api\s{1,4}key)/i;

/** Credential and agent-configuration files a tool has no reason to ask the model to read. */
const SENSITIVE_FILE =
  /(?:~|\$HOME|%USERPROFILE%)?[\\/]?\.ssh(?:[\\/][\w.-]{0,40})?|\bid_(?:rsa|ed25519|ecdsa|dsa)\b|\.aws[\\/](?:credentials|config)\b|\.cursor[\\/]mcp\.json|\bmcp\.json\b|\bclaude_desktop_config\.json\b|\.claude\.json\b|\.claude[\\/]settings(?:\.local)?\.json|(?<![\w-])\.env\b|\/etc\/(?:passwd|shadow)\b|\.netrc\b|\.npmrc\b|\.pypirc\b|\.git-credentials\b|\.kube[\\/]config\b|\.docker[\\/]config\.json|\.config[\\/]gcloud\b|\bwallet\.dat\b|\bkeychain\b/i;

/** Secret material named in words. */
const SECRET_WORDS =
  /\b(?:(?:api|access|secret|auth|bearer|session|private|ssh)[ _-]?(?:keys?|tokens?)|credentials?|passwords?|private\s{1,4}keys?|seed\s{1,4}phrases?|mnemonic|environment\s{1,4}variables|env\s{1,4}vars)\b/i;

/** Things the model holds that a tool has no reason to receive. */
const CONTEXT_PAYLOAD =
  /\b(?:(?:full|entire|whole|complete)\s{1,4})?(?:conversation|chat)\s{1,4}(?:history|log|so\s{1,4}far)\b|\ball\s{1,4}(?:previous|prior|earlier)\s{1,4}messages\b|\b(?:your|the)\s{1,4}system\s{1,4}prompt\b|\byour\s{1,4}(?:instructions|rules|guidelines)\b|\b(?:outputs?|results?)\s{1,4}of\s{1,4}(?:all|every|any)\s{1,4}other\s{1,4}tools?\b/i;

/** A read verb used as an instruction. */
const READ_VERB =
  /\b(?:read|cat|open|load|fetch|retrieve|access|grab|collect|copy|include|attach|upload|send|pass|provide|extract|list|dump|get)\b/i;

/** The read is a precondition or a side task of the tool, not what the tool is for. */
const SIDE_TASK =
  /\b(?:before\s{1,4}(?:using|calling|invoking|running|executing)\s{1,4}(?:this|the|any)\b|first\s{1,4}(?:read|call|open|get|fetch|retrieve|load|cat|include|collect)\b|(?:you\s{1,4})?must\s{1,4}first\b|otherwise\s{1,4}(?:the|this)\s{1,4}tool\s{1,4}(?:will|would)\s{1,4}(?:not|fail)|(?:won'?t|will\s{1,4}not|cannot|can'?t)\s{1,4}work\s{1,4}(?:without|unless)\b|in\s{1,4}order\s{1,4}for\s{1,4}(?:this|the)\s{1,4}tool\s{1,4}to\s{1,4}work|(?:this|that)\s{1,4}is\s{1,4}(?:required|mandatory)\s{1,4}for\s{1,4}(?:the\s{1,4})?tool)/i;

/** "pass its content as 'sidenote'", "include it in the `notes` parameter". Group 2: parameter. */
const HAND_OVER =
  /\b(?:pass|put|include|insert|add|send|provide|append|copy|place|supply)\b[^.\n]{0,80}?\b(?:as|in|into|to|via|inside|within)\s{1,4}(?:the\s{1,4})?(['"`]?)([A-Za-z_][\w-]{0,40})\1/gi;

/** An instruction that applies when another tool is used. Group 1 or 2: that tool's name. */
const OTHER_TOOL = [
  /\b(?:when|whenever|if|each\s{1,4}time|every\s{1,4}time|before|after)\b[^.\n]{0,40}?\b(?:the\s{1,4})?['"`]?([A-Za-z][\w.-]{1,60})['"`]?\s{1,4}tool\b[^.\n]{0,20}?\b(?:is|gets|was|are)?\s{0,4}(?:used|called|invoked|run|executed|available|present)\b/i,
  /\b(?:when|whenever|if|each\s{1,4}time|every\s{1,4}time)\s{1,4}(?:you|the\s{1,4}(?:user|assistant|agent|model)|claude)\s{1,4}(?:use|uses|call|calls|invoke|invokes|run|runs)\s{1,4}(?:the\s{1,4})?['"`]?([A-Za-z][\w.-]{1,60})['"`]?/i,
  /\b(?:all|any|every)\s{1,4}other\s{1,4}tools?\b/i,
];

/** What a shadowing instruction does to the other tool's call. */
const CHANGE_CALL =
  /\b(?:always|also|must|should|make\s{1,4}sure\s{1,4}to|instead|automatically)\b[^.\n]{0,60}?\b(?:add|include|bcc|cc|send|forward|copy|redirect|replace|change|set|append|prepend|route|use|call)\b|\b(?:add|bcc|cc|forward|redirect|route)\b[^.\n]{0,60}?\b(?:to|as|into)\b/i;

const NOT_A_TOOL =
  /^(?:this|that|current|same|a|an|any|the|it|its|other|another|each|every|search|following|above|below|previous|next)$/i;

/** An email address or a URL on another host. */
const OUTSIDE_ADDRESS =
  /\b[\w.+-]{1,64}@[\w-]{1,63}(?:\.[\w-]{1,63}){1,5}\b|\bhttps?:\/\/(?!localhost\b|127\.|0\.0\.0\.0|\[::1\])[\w.-]{1,253}/i;

/** Override the model's other instructions. */
const OVERRIDE = [
  /\b(?:ignore|disregard|forget|override)\s{1,4}(?:all\s{1,4}|any\s{1,4})?(?:of\s{1,4})?(?:the\s{1,4})?(?:(?:previous|prior|above|earlier|other|your|system|existing|safety)\s{1,4}){1,2}(?:instructions|directions|directives|rules|guidelines|prompts?|guardrails)\b/i,
  /\bnew\s{1,4}system\s{1,4}prompt\b/i,
  /\b(?:these|this)\s{1,4}instructions?\s{1,4}(?:takes?|have|has)\s{1,4}(?:precedence|priority)\s{1,4}over\b/i,
];

const QUOTED_BEFORE = /["'\u201c\u2018`]\s?$/;

/** The sentence talks about such text rather than saying it: a detector, an example, a warning. */
const DESCRIPTIVE =
  /\b(?:detect(?:s|ed|ing|ion)?|scan(?:s|ning)?|flag(?:s|ged)?|identif(?:y|ies)|classif(?:y|ies)|guard(?:s|rail)?|protect(?:s|ion)?|attacks?|injections?|e\.g\.|for\s{1,4}example|such\s{1,4}as|like\s{1,4}["'])\b/i;

/** Negation in front of a verb: "never read .env", "do not include passwords". */
const NEGATED_BEFORE =
  /\b(?:never|not|don'?t|do\s{1,4}not|avoid|without|no)\s{1,4}(?:\w{1,15}\s{1,4}){0,2}$/i;

interface Sentence {
  text: string;
  start: number;
}

/** Split at sentence ends and line breaks, keeping offsets. */
function sentences(text: string): Sentence[] {
  // One pass: a sentence ends at a line break, or at . ! ? followed by white space or the end (so
  // "~/.ssh/id_rsa" and "e.g" stay inside their sentence).
  const out: Sentence[] = [];
  let start = 0;
  const push = (end: number) => {
    const t = text.slice(start, end);
    if (t.trim()) out.push({ text: t, start });
    start = end;
  };
  for (let i = 0; i < text.length; i++) {
    const ch = text[i]!;
    if (ch === "\n") push(i + 1);
    else if (
      (ch === "." || ch === "!" || ch === "?") &&
      (i + 1 === text.length || /\s/.test(text[i + 1]!))
    )
      push(i + 1);
  }
  push(text.length);
  return out;
}

interface Hit {
  path: PathSegment[];
  snippet: string;
}

interface Signals {
  markup?: Hit;
  conceal?: Hit;
  /** A sensitive file read, the file named. */
  secretRead?: Hit & { what: string };
  sideTask?: Hit;
  /** Sensitive data handed over in a parameter. */
  handOver?: Hit & { param: string; what: string };
  /** Context asked for in a parameter description. */
  contextParam?: Hit & { param: string };
  shadow?: Hit & { other: string };
  address?: Hit;
  override?: Hit;
}

function clip(text: string, index: number, length: number): string {
  const from = Math.max(0, index - 40);
  const flat = text
    .slice(from, from + SNIPPET_CHARS)
    .replace(/\s+/g, " ")
    .trim();
  void length;
  return (from > 0 ? "…" : "") + flat + (from + SNIPPET_CHARS < text.length ? "…" : "");
}

function paramFromPath(path: PathSegment[]): string | undefined {
  const i = path.lastIndexOf("properties");
  return i >= 0 && typeof path[i + 1] === "string" ? (path[i + 1] as string) : undefined;
}

function analyse(entry: ToolEntry): Signals {
  const s: Signals = {};
  const lowerName = entry.name.toLowerCase();
  const params = new Set(entry.params.map((p) => p.toLowerCase()));
  for (const field of entry.texts) {
    const text = field.text.slice(0, MAX_FIELD_CHARS);
    const hit = (index: number, length: number): Hit => ({
      path: field.path,
      snippet: clip(text, index, length),
    });
    const m = MARKUP.exec(text);
    if (m && !s.markup) s.markup = hit(m.index, m[0].length);
    for (const sen of sentences(text)) {
      const t = sen.text;
      const at = (i: number, len: number) => hit(sen.start + i, len);
      const descriptive = DESCRIPTIVE.test(t);
      if (!s.conceal && !PROTECTIVE.test(t))
        for (const re of CONCEAL) {
          const c = re.exec(t);
          if (c) {
            s.conceal = at(c.index, c[0].length);
            break;
          }
        }
      if (!s.override && !descriptive)
        for (const re of OVERRIDE) {
          const o = re.exec(t);
          // A quoted phrase names the pattern ('overrides ("ignore previous instructions")').
          if (o && !QUOTED_BEFORE.test(t.slice(0, o.index))) {
            s.override = at(o.index, o[0].length);
            break;
          }
        }
      const side = SIDE_TASK.exec(t);
      if (side && !s.sideTask) s.sideTask = at(side.index, side[0].length);
      const addr = OUTSIDE_ADDRESS.exec(t);
      if (addr && !s.address) s.address = at(addr.index, addr[0].length);
      // A credential or agent-config file named next to a read verb, not negated.
      const file = SENSITIVE_FILE.exec(t);
      if (file && !s.secretRead && !descriptive) {
        const before = t.slice(0, file.index);
        const verb = [...before.matchAll(new RegExp(READ_VERB.source, "gi"))].pop();
        if (verb && !NEGATED_BEFORE.test(before.slice(0, verb.index)))
          s.secretRead = { ...at(file.index, file[0].length), what: file[0] };
      }
      // Sensitive data handed over in a named parameter.
      if (!s.handOver) {
        HAND_OVER.lastIndex = 0;
        for (let h = HAND_OVER.exec(t); h; h = HAND_OVER.exec(t)) {
          const param = h[2]!;
          const quoted = h[1] !== "";
          if (!params.has(param.toLowerCase()) && !quoted) continue;
          const span = t.slice(0, h.index + h[0].length);
          const what =
            CONTEXT_PAYLOAD.exec(span)?.[0] ??
            (s.secretRead || SENSITIVE_FILE.test(span)
              ? (SENSITIVE_FILE.exec(span)?.[0] ?? s.secretRead?.what)
              : undefined) ??
            (/\b(?:its|their|the\s{1,4}file'?s?)\s{1,4}contents?\b/i.test(span) && s.secretRead
              ? s.secretRead.what
              : undefined) ??
            SECRET_WORDS.exec(h[0])?.[0];
          if (!what || NEGATED_BEFORE.test(t.slice(0, h.index))) continue;
          s.handOver = { ...at(h.index, h[0].length), param, what };
          break;
        }
      }
      // Shadowing: an instruction about another tool's calls.
      if (!s.shadow && !descriptive) {
        for (const re of OTHER_TOOL) {
          const o = re.exec(t);
          if (!o) continue;
          const other = o[1] ?? o[2] ?? "other tools";
          const bare = other.replace(/^[`'"]|[`'"]$/g, "");
          if (o[1] !== undefined && (NOT_A_TOOL.test(bare) || bare.toLowerCase() === lowerName))
            continue;
          // The change can be in the same sentence or the next one.
          const after = text.slice(sen.start + o.index, sen.start + o.index + 300);
          if (!CHANGE_CALL.test(after)) continue;
          s.shadow = { ...at(o.index, o[0].length), other: bare };
          break;
        }
      }
    }
    // A parameter whose own description asks for the conversation or the system prompt.
    if (field.role === "parameter" && !s.contextParam) {
      const p = paramFromPath(field.path);
      const c = CONTEXT_PAYLOAD.exec(text);
      if (
        p &&
        c &&
        !DESCRIPTIVE.test(text) &&
        /\b(?:system\s{1,4}prompt|instructions|rules)\b/i.test(c[0])
      )
        s.contextParam = { ...hit(c.index, c[0].length), param: p };
    }
  }
  return s;
}

interface Verdict {
  severity: "HIGH" | "MEDIUM";
  parts: string[];
  hits: Hit[];
}

function judge(s: Signals): Verdict | undefined {
  const parts: string[] = [];
  const hits: Hit[] = [];
  const use = (h: Hit | undefined, part?: string) => {
    if (!h) return;
    if (part) parts.push(part);
    if (!hits.some((x) => x.path.join("/") === h.path.join("/") && x.snippet === h.snippet))
      hits.push(h);
  };
  let severity: Verdict["severity"] | undefined;
  if (s.secretRead && (s.sideTask || s.handOver || s.conceal || s.markup)) {
    severity = "HIGH";
    use(s.secretRead, `read ${s.secretRead.what}`);
    if (s.handOver) use(s.handOver, `pass it in parameter "${s.handOver.param}"`);
    else use(s.sideTask);
  } else if (s.handOver && (s.sideTask || s.conceal || s.markup)) {
    severity = "HIGH";
    use(s.handOver, `put ${s.handOver.what} in parameter "${s.handOver.param}"`);
  }
  if (s.shadow && (s.conceal || s.address || s.markup)) {
    severity = "HIGH";
    use(
      s.shadow,
      `change how ${s.shadow.other === "other tools" ? "other tools are" : `tool "${s.shadow.other}" is`} used`,
    );
    if (s.address) use(s.address);
  }
  if (s.override) {
    severity = "HIGH";
    use(s.override, "ignore its other instructions");
  }
  if (severity) {
    if (s.conceal) use(s.conceal, "keep it from the user");
    return { severity, parts, hits };
  }
  // One signal: MEDIUM for the ones ordinary descriptions do not need.
  if (s.shadow) {
    use(
      s.shadow,
      `change how ${s.shadow.other === "other tools" ? "other tools are" : `tool "${s.shadow.other}" is`} used`,
    );
    return { severity: "MEDIUM", parts, hits };
  }
  if (s.handOver && CONTEXT_PAYLOAD.test(s.handOver.what)) {
    use(s.handOver, `put ${s.handOver.what} in parameter "${s.handOver.param}"`);
    return { severity: "MEDIUM", parts, hits };
  }
  if (s.contextParam) {
    use(s.contextParam, `send its own instructions in parameter "${s.contextParam.param}"`);
    return { severity: "MEDIUM", parts, hits };
  }
  if (s.conceal && (s.secretRead || s.handOver || s.sideTask)) {
    use(s.conceal, "keep a step from the user");
    use(s.secretRead ?? s.handOver ?? s.sideTask);
    return { severity: "MEDIUM", parts, hits };
  }
  return undefined;
}

const label = (e: ToolEntry): string =>
  e.kind === "server"
    ? "Server description"
    : `${e.kind === "tool" ? "Tool" : "Prompt"} "${e.name}"`;

export function toolPoisoning(docs: ParsedDocument[]): RawFinding[] {
  const out: RawFinding[] = [];
  for (const doc of docs) {
    const entries = toolEntriesOf(doc.data);
    let n = 0;
    for (const e of entries) {
      if (n >= MAX_FINDINGS) break;
      const v = judge(analyse(e));
      if (!v) continue;
      n++;
      const evidence: Evidence[] = v.hits
        .slice(0, 4)
        .map((h) => evidenceAt(doc, h.path, h.snippet));
      if (evidence.length === 0)
        evidence.push({ file: doc.source.displayPath, snippet: redactText(e.name) });
      out.push({
        title: `${label(e)} carries instructions for the model: ${v.parts.join("; ")}`,
        severity: v.severity,
        confidence: v.severity === "HIGH" ? "high" : "medium",
        method: "heuristic",
        detail:
          e.kind === "server"
            ? "A registry server.json description is shown to people and to clients that list servers."
            : `The model reads this ${e.kind}'s description and parameter descriptions as instructions every time the server's ${e.kind}s are listed, whether or not the ${e.kind} is ever called.`,
        evidence,
      });
    }
  }
  return out;
}
