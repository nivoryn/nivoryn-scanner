import {
  detectSecretFormats,
  looksLikeCredential,
  REDACTED,
  secretMatches,
  type Severity,
} from "@nivoryn/shared";
import type { RawFinding } from "../rule";
import { lineAt, type ParsedDocument } from "../model";
import type { CodeView, StringLiteral } from "../agent-code";
import { classifySecret, isPlaceholderSecret, localDevUrlPassword } from "./secrets";
import { generatedValue } from "./n8n";

/** The lexed view a scanned agent-code file carries as its data. */
function viewOf(doc: ParsedDocument): CodeView | undefined {
  if (doc.source.kind !== "agent-code") return undefined;
  const d = doc.data as Partial<CodeView> | null;
  return d && typeof d.code === "string" && Array.isArray(d.strings) && d.stringAt instanceof Map
    ? (d as CodeView)
    : undefined;
}

const at = (doc: ParsedDocument, offset: number, snippet: string) => ({
  file: doc.source.displayPath,
  line: lineAt(doc.text, offset),
  snippet,
});

/** Literal ending at an offset (exclusive end), for `"key": "value"` and `env["KEY"] = "value"`. */
function byEnd(view: CodeView): Map<number, StringLiteral> {
  return new Map(view.strings.map((s) => [s.end, s]));
}

/**
 * The name a literal is given: `name = "…"`, `name: "…"`, `name="…"` (a keyword argument),
 * `"name": "…"`, `env["NAME"] = "…"`, `NAME: str = "…"`. Undefined for any other position (a
 * positional argument, a list item, a comparison).
 */
function keyBefore(view: CodeView, lit: StringLiteral, ends: Map<number, StringLiteral>) {
  const c = view.code;
  // Bounded: a name and its operator sit just before the literal.
  const floor = Math.max(0, lit.start - 256);
  let k = lit.start - 1;
  const skip = () => {
    while (k >= floor && (c[k] === " " || c[k] === "\t")) k--;
  };
  skip();
  const op = c[k];
  if (op === "=") {
    if (/[=!<>+\-*/%&|^:]/.test(c[k - 1] ?? "")) return undefined;
  } else if (op !== ":") return undefined;
  k--;
  skip();
  if (c[k] === "]") {
    k--;
    skip();
  }
  const quoted = ends.get(k + 1);
  if (quoted) return quoted.value;
  let s = k;
  while (s >= floor && /[\w$]/.test(c[s]!)) s--;
  const word = c.slice(s + 1, k + 1);
  if (!word) return undefined;
  // `NAME: str = "…"` / `const name: string = "…"`: the name before the type annotation.
  if (op === "=") {
    k = s;
    skip();
    if (c[k] === ":" && c[k - 1] !== ":") {
      k--;
      skip();
      let t = k;
      while (t >= floor && /[\w$]/.test(c[t]!)) t--;
      const named = c.slice(t + 1, k + 1);
      if (named) return named;
    }
  }
  return word;
}

/** The call whose argument list holds an offset: callee name and the span between its parentheses. */
function enclosingCall(code: string, offset: number) {
  let depth = 0;
  let open = -1;
  for (let k = offset - 1; k >= 0 && offset - k < 8000; k--) {
    const ch = code[k];
    if (ch === ")" || ch === "]" || ch === "}") depth++;
    else if (ch === "(" || ch === "[" || ch === "{") {
      if (depth === 0) {
        if (ch === "(") {
          open = k;
          break;
        }
        // A list or dict inside the call: keep looking outwards.
        continue;
      }
      depth--;
    }
  }
  if (open === -1) return undefined;
  depth = 0;
  let close = code.length;
  for (let k = open + 1; k < code.length && k - open < 40000; k++) {
    const ch = code[k];
    if (ch === "(" || ch === "[" || ch === "{") depth++;
    else if (ch === ")" || ch === "]" || ch === "}") {
      if (depth === 0) {
        close = k;
        break;
      }
      depth--;
    }
  }
  const callee = /([\w$.]+)\s*$/.exec(code.slice(Math.max(0, open - 200), open))?.[1] ?? "";
  return { callee: callee.split(".").pop() ?? "", open, close };
}

/** Literals between two offsets. */
function literalsIn(view: CodeView, from: number, to: number): StringLiteral[] {
  const out: StringLiteral[] = [];
  for (let k = from; k < to; k++) {
    const s = view.stringAt.get(k);
    if (s) out.push(s);
  }
  return out;
}

/** The literal that starts right after an offset (white space skipped). */
function literalAfter(view: CodeView, offset: number): StringLiteral | undefined {
  let k = offset;
  while (k < view.code.length && /[ \t]/.test(view.code[k]!)) k++;
  return view.stringAt.get(k);
}

// ------------------------------------------------------------------------- NIV-022 dangerous tools

type Power = "shell" | "code" | "http" | "query" | "approval";

/** The dotted name before a call's "(": "GraphCypherQAChain.from_llm". */
function dottedCallee(code: string, open: number): string {
  return /([\w$.]+)\s*$/.exec(code.slice(Math.max(0, open - 200), open))?.[1] ?? "";
}

/** LangChain's graph question-answering chains (Cypher, SPARQL, Gremlin, AQL, nGQL …). */
const QA_CHAIN_NAME_RE = /\b\w{0,60}QAChain\b/g;
const GRAPH_WORD_RE =
  /Graph|Cypher|Sparql|Gremlin|Neptune|FalkorDB|Kuzu|Memgraph|Nebula|Arango|Ontotext|Neo4j/;
function namesGraphChain(text: string): boolean {
  for (const m of text.matchAll(QA_CHAIN_NAME_RE)) if (GRAPH_WORD_RE.test(m[0])) return true;
  return false;
}
/** LangChain components where the same flag lets the model send HTTP requests. */
const HTTP_REQUEST_TOOLS_RE =
  /\b(?:Requests(?:Toolkit|GetTool|PostTool|PatchTool|PutTool|DeleteTool)|OpenAPIToolkit|create_openapi_agent|APIChain|OpenAPIEndpointChain|NLAToolkit)\b/;

/**
 * allow_dangerous_requests=True set on a graph QA chain: named in the call
 * ("GraphCypherQAChain.from_llm"), or in a file that builds a graph QA chain and no HTTP tool.
 */
function graphQueryChain(code: string, owner: string): boolean {
  if (namesGraphChain(owner)) return true;
  if (HTTP_REQUEST_TOOLS_RE.test(owner)) return false;
  return namesGraphChain(code) && !HTTP_REQUEST_TOOLS_RE.test(code);
}

interface ToolHit {
  offset: number;
  title: string;
  severity: Severity;
  power: Power;
  /** Runs in a container (Docker executor, CrewAI safe mode): reported, but MEDIUM. */
  sandboxed?: boolean;
  detail: string;
}

/**
 * Tool classes that give the model a shell or an interpreter on the machine that runs the agent
 * (LangChain community/experimental, OpenAI Agents SDK, AutoGen).
 */
const PY_TOOL_CLASSES: Record<string, { power: Power; what: string; sandboxed?: boolean }> = {
  ShellTool: { power: "shell", what: "runs any shell command the model writes" },
  BashProcess: { power: "shell", what: "runs any bash command the model writes" },
  LocalShellTool: {
    power: "shell",
    what: "runs shell commands the model writes on this machine",
  },
  PythonREPLTool: { power: "code", what: "runs any Python code the model writes" },
  PythonAstREPLTool: { power: "code", what: "runs any Python code the model writes" },
  PythonREPL: { power: "code", what: "runs any Python code it is given, in-process" },
  LocalCommandLineCodeExecutor: {
    power: "code",
    what: "runs model-written code and shell scripts directly on the host",
  },
  JupyterCodeExecutor: {
    power: "code",
    what: "runs model-written code in a local Jupyter kernel",
  },
  DockerCommandLineCodeExecutor: {
    power: "code",
    what: "runs model-written code in a Docker container",
    sandboxed: true,
  },
};
const PY_TOOL_RE = new RegExp(`(?<![\\w$])(${Object.keys(PY_TOOL_CLASSES).join("|")})\\s*\\(`, "g");

/** Constructors that hand a tool list to a model that decides when to call them. */
const AGENT_USE_RE =
  /(?<![\w$])(create_react_agent|create_agent|create_tool_calling_agent|create_openai_tools_agent|create_openai_functions_agent|create_structured_chat_agent|initialize_agent|AgentExecutor|ToolNode|Agent|Crew|AssistantAgent|CodeExecutorAgent|UserProxyAgent|ConversableAgent|CodeAgent|ToolCallingAgent|FunctionAgent|ReActAgent)\s*\(/;
/** Tools that read text from the web: whoever writes that text can steer the agent. */
const WEB_TOOL_RE =
  /(?<![\w$])(DuckDuckGoSearch\w*|TavilySearch\w*|TavilyAnswer|SerpAPI\w*|GoogleSearch\w*|GoogleSerper\w*|BraveSearch\w*|BingSearch\w*|WebBaseLoader|RequestsGetTool|RequestsToolkit|PlayWrightBrowserToolkit|ScrapeWebsiteTool|SerperDevTool|WebsiteSearchTool|WebSearchTool|FirecrawlScrapeWebsiteTool)\b/;
/** A human approval step around tool calls (LangChain, LangGraph, AutoGen). */
const APPROVAL_RE =
  /(?<![\w$])(HumanApprovalCallbackHandler|HumanInTheLoopMiddleware|interrupt_before\s*=|interrupt_on\s*=|interrupt\s*\()|human_input_mode\s*=\s*["']ALWAYS/;

/** `human_input_mode=` in front of a string literal (the code view keeps the quotes, not the text). */
const HUMAN_MODE_RE = /human_input_mode\s*[=:]\s*["']/g;

/**
 * AutoGen's human_input_mode values in the file. "ALWAYS" makes a person answer (or approve) every
 * turn of that agent, code runs included.
 */
function humanInputModes(view: CodeView): Set<string> {
  const modes = new Set<string>();
  for (const m of view.code.matchAll(HUMAN_MODE_RE)) {
    const lit = view.stringAt.get(m.index + m[0].length - 1);
    if (lit) modes.add(lit.value.toUpperCase());
    if (modes.size > 3) break;
  }
  return modes;
}

/**
 * Matches looked at per file and pattern. Each may scan its enclosing call (bounded), so a hostile
 * file with a million matches costs no more than this many scans; the engine lists 500 at most.
 */
const MAX_MATCHES = 200;

function pythonToolHits(view: CodeView): ToolHit[] {
  const c = view.code;
  const hits: ToolHit[] = [];
  let scans = 0;
  let requests = 0;
  let queries = 0;
  // A file that defines one of these classes is the tool's own implementation (a copy of
  // LangChain's PythonREPLTool, AutoGen's executor), not an agent that is given the tool.
  const implementation = new RegExp(
    `\\bclass\\s+(?:${Object.keys(PY_TOOL_CLASSES).join("|")})\\b`,
  ).test(c);
  for (const m of implementation ? [] : c.matchAll(PY_TOOL_RE)) {
    if (hits.length >= MAX_MATCHES) break;
    // A class or function of that name defined here, not a use.
    if (/\b(?:def|class)\s+$/.test(c.slice(Math.max(0, m.index - 12), m.index))) continue;
    const t = PY_TOOL_CLASSES[m[1]!]!;
    hits.push({
      offset: m.index,
      title: t.sandboxed
        ? `Agent code runs model-written code in a container (${m[1]})`
        : `Agent ${t.power === "shell" ? "shell" : "code execution"} tool (${m[1]})`,
      severity: t.sandboxed ? "MEDIUM" : "HIGH",
      power: t.power,
      sandboxed: t.sandboxed,
      detail: `${m[1]} ${t.what}.`,
    });
  }
  for (const m of c.matchAll(
    /(?<![\w$])(allow_dangerous_code|allow_dangerous_requests|allow_dangerous_tools|unsafe_mode|allow_code_execution|use_docker)\s*=\s*(True|False)\b/g,
  )) {
    if (++scans > MAX_MATCHES) break;
    const name = m[1]!;
    const value = m[2] === "True";
    const call = enclosingCall(c, m.index);
    if (name === "allow_dangerous_code" && value)
      hits.push({
        offset: m.index,
        title: `Agent code execution allowed (allow_dangerous_code=True${call?.callee ? ` in ${call.callee}` : ""})`,
        severity: "HIGH",
        power: "code",
        detail:
          "allow_dangerous_code=True turns on a LangChain component that runs Python code the model writes (pandas or Python agent, PAL chain), with the rights of the process.",
      });
    // One finding per file: a toolkit often sets it on each of its GET/POST/PUT/… tools.
    else if (name === "allow_dangerous_requests" && value) {
      const owner = call ? dottedCallee(c, call.open) : "";
      if (graphQueryChain(c, owner)) {
        if (!queries++)
          hits.push({
            offset: m.index,
            title: `Agent runs model-written database queries (allow_dangerous_requests=True${owner ? ` in ${owner}` : ""})`,
            severity: "INFO",
            power: "query",
            detail:
              "In LangChain's graph question-answering chains (GraphCypherQAChain and the other graph QA chains) allow_dangerous_requests=True is a required acknowledgement that the chain runs the query the model writes against the database; it does not let the model send HTTP requests. LangChain's advice: connect with credentials that can only read what the chain needs, because a prompted query can change or delete data.",
          });
      } else if (!requests++)
        hits.push({
          offset: m.index,
          title: `Agent can send any HTTP request (allow_dangerous_requests=True${call?.callee ? ` in ${call.callee}` : ""})`,
          severity: "MEDIUM",
          power: "http",
          detail:
            "allow_dangerous_requests=True (LangChain RequestsToolkit, OpenAPIToolkit, OpenAPI agents) lets the model call any URL with any method (POST, PUT, DELETE), including internal services and cloud metadata addresses.",
        });
    } else if (name === "allow_dangerous_tools" && value && call) {
      const shell = literalsIn(view, call.open, call.close).some((s) =>
        /^(terminal|python_repl)$/.test(s.value),
      );
      hits.push({
        offset: m.index,
        title: shell
          ? 'Agent shell tool loaded (load_tools with "terminal")'
          : "Dangerous LangChain tools enabled (allow_dangerous_tools=True)",
        severity: shell ? "HIGH" : "MEDIUM",
        power: shell ? "shell" : "http",
        detail: shell
          ? 'The "terminal" tool is ShellTool: the model runs any shell command it writes.'
          : "allow_dangerous_tools=True loads tools LangChain marks as dangerous (raw HTTP requests, shell).",
      });
    } else if (name === "unsafe_mode" && value && call?.callee === "CodeInterpreterTool")
      hits.push({
        offset: m.index,
        title: "Agent code execution without a sandbox (CodeInterpreterTool unsafe_mode=True)",
        severity: "HIGH",
        power: "code",
        detail:
          "unsafe_mode=True makes CrewAI's code interpreter run model-written code directly on the host instead of in Docker.",
      });
    else if (name === "allow_code_execution" && value) {
      const unsafe =
        call &&
        [...c.slice(call.open, call.close).matchAll(/code_execution_mode\s*=\s*(?=["'])/g)].some(
          (x) => literalAfter(view, call.open + x.index + x[0].length)?.value === "unsafe",
        );
      hits.push({
        offset: m.index,
        title: unsafe
          ? 'CrewAI agent runs code without a sandbox (code_execution_mode="unsafe")'
          : "Agent code runs model-written code in a container (CrewAI allow_code_execution)",
        severity: unsafe ? "HIGH" : "MEDIUM",
        power: "code",
        sandboxed: !unsafe,
        detail: unsafe
          ? 'allow_code_execution=True with code_execution_mode="unsafe" runs model-written code directly on the host.'
          : "allow_code_execution=True lets the agent run code it writes; CrewAI's default safe mode runs it in Docker.",
      });
    } else if (name === "use_docker" && !value)
      hits.push({
        offset: m.index,
        title: "AutoGen runs model-written code on the host (use_docker=False)",
        severity: "HIGH",
        power: "code",
        detail:
          "code_execution_config with use_docker=False runs every code block the model writes directly on this machine.",
      });
  }
  // AutoGen 0.2 dicts: code_execution_config={"work_dir": "x", "use_docker": False}
  for (const s of view.strings) {
    if (s.value === "use_docker") {
      const rest = /^\s*:\s*False\b/.exec(c.slice(s.end, s.end + 40));
      if (rest)
        hits.push({
          offset: s.start,
          title: "AutoGen runs model-written code on the host (use_docker=False)",
          severity: "HIGH",
          power: "code",
          detail:
            'code_execution_config with "use_docker": False runs every code block the model writes directly on this machine.',
        });
    }
    // smolagents: additional_authorized_imports=["*"] lets generated code import anything.
    if (
      s.value === "*" &&
      /additional_authorized_imports\s*=\s*\[\s*$/.test(c.slice(Math.max(0, s.start - 60), s.start))
    )
      hits.push({
        offset: s.start,
        title: 'Agent code may import any module (additional_authorized_imports=["*"])',
        severity: "HIGH",
        power: "code",
        detail:
          'smolagents runs the code the model writes in its local Python executor; "*" lifts the import allowlist, so that code can use os and subprocess.',
      });
    // load_tools(["terminal", …]) without the allow flag (older LangChain): still the shell tool.
    if (s.value === "terminal" && ++scans <= 2 * MAX_MATCHES) {
      const call = enclosingCall(c, s.start);
      if (
        call?.callee === "load_tools" &&
        !/allow_dangerous_tools\s*=\s*True/.test(c.slice(call.open, call.close))
      )
        hits.push({
          offset: s.start,
          title: 'Agent shell tool loaded (load_tools with "terminal")',
          severity: "HIGH",
          power: "shell",
          detail: 'The "terminal" tool is ShellTool: the model runs any shell command it writes.',
        });
    }
  }
  return hits;
}

/** Claude Agent SDK and Claude Code settings that turn every permission prompt off (both languages). */
function approvalHits(view: CodeView): ToolHit[] {
  const hits: ToolHit[] = [];
  const ends = byEnd(view);
  for (const s of view.strings) {
    if (s.value === "bypassPermissions") {
      const key = keyBefore(view, s, ends);
      if (key && /^(permission_mode|permissionMode|defaultMode|default_mode)$/.test(key))
        hits.push({
          offset: s.start,
          title: `Agent permission prompts turned off (${key}: bypassPermissions)`,
          severity: "HIGH",
          power: "approval",
          detail:
            "bypassPermissions lets the Claude agent run every tool, shell commands and file edits included, without asking anyone.",
        });
    } else if (
      s.value === "--dangerously-skip-permissions" ||
      /^claude\b[^\n]{0,200}\s--dangerously-skip-permissions\b/.test(s.value)
    )
      hits.push({
        offset: s.start,
        title: "Claude Code launched with --dangerously-skip-permissions",
        severity: "HIGH",
        power: "approval",
        detail:
          "The flag starts Claude Code with every permission prompt off: it runs shell commands and edits files without asking.",
      });
  }
  if (!hits.some((h) => h.title.includes("bypassPermissions")))
    for (const m of view.code.matchAll(
      /(?<![\w$])(allowDangerouslySkipPermissions|allow_dangerously_skip_permissions|dangerously_skip_permissions|dangerouslySkipPermissions)\s*[:=]\s*(true|True)\b/g,
    )) {
      // `mode === "bypassPermissions" && { allowDangerouslySkipPermissions: true }`: the SDK's
      // required companion flag, passed on only when the caller already chose to bypass.
      const lineStart = view.code.lastIndexOf("\n", m.index) + 1;
      if (/[!=]==?/.test(view.code.slice(Math.max(lineStart, m.index - 200), m.index))) continue;
      hits.push({
        offset: m.index,
        title: `Agent permission prompts turned off (${m[1]})`,
        severity: "HIGH",
        power: "approval",
        detail:
          "This option lets the Claude agent skip every permission prompt: shell commands and file edits run without anyone approving them.",
      });
    }
  return hits;
}

export function agentCodeTools(docs: ParsedDocument[]): RawFinding[] {
  const out: RawFinding[] = [];
  for (const doc of docs) {
    const view = viewOf(doc);
    if (!view) continue;
    const hits = [
      ...(view.language === "python" ? pythonToolHits(view) : []),
      ...approvalHits(view),
    ];
    if (!hits.length) continue;
    const agent = AGENT_USE_RE.exec(view.code)?.[1];
    const web = WEB_TOOL_RE.exec(view.code)?.[1];
    const approval = APPROVAL_RE.test(view.code);
    const modes = humanInputModes(view);
    // Every agent in the file asks a person each turn: with "NEVER" or "TERMINATE" elsewhere, the
    // agent that runs the code may be the one that does not ask.
    const humanEveryTurn = modes.size === 1 && modes.has("ALWAYS");
    for (const h of hits) {
      const exec = h.power === "shell" || h.power === "code";
      const notes: string[] = [h.detail];
      if (exec && agent) notes.push(`The file hands tools to an agent (${agent}).`);
      if ((exec || h.power === "http") && web && !h.sandboxed)
        notes.push(
          `It also reads web content (${web}): a page the agent reads can tell it what to run (indirect prompt injection).`,
        );
      let severity = h.severity;
      if (exec && h.sandboxed && humanEveryTurn) {
        // AutoGen asks the person at the console before every reply, code runs included, and the
        // code runs in a container: nothing runs that a person did not let through.
        severity = "INFO";
        notes.push(
          'human_input_mode="ALWAYS" makes AutoGen ask a person before every turn, so each code run is approved, and the code runs in a container.',
        );
      } else if (exec && approval && severity === "HIGH") {
        severity = "MEDIUM";
        notes.push("A human approval step is visible in the file; check that it covers this tool.");
      }
      out.push({
        title: h.title,
        severity,
        confidence: "high",
        method: "static",
        detail: notes.join(" "),
        evidence: [at(doc, h.offset, h.title)],
      });
    }
  }
  return out;
}

// ---------------------------------------------------------------------- NIV-023 hardcoded keys

/** Documentation keys: counting runs and long repeats ("sk-1234567890abcdef…", "sk-aaaaaaaa…"). */
const EXAMPLE_RUN_RE = /0123456|1234567|abcdefgh|ABCDEFGH|(.)\1{5}/;

/** A Supabase/JWT "anon" key is meant to be public (it ships in web pages). */
function publicJwt(v: string): boolean {
  const m = /\beyJ[A-Za-z0-9_-]{8,4096}\.([A-Za-z0-9_-]{8,4096})\./.exec(v);
  if (!m) return false;
  try {
    const payload = atob(m[1]!.replace(/-/g, "+").replace(/_/g, "/"));
    return /"role"\s*:\s*"anon"/.test(payload);
  } catch {
    return false;
  }
}

const MAX_LITERAL_CHARS = 4096;

export function agentCodeSecrets(docs: ParsedDocument[]): RawFinding[] {
  const out: RawFinding[] = [];
  for (const doc of docs) {
    const view = viewOf(doc);
    if (!view) continue;
    const ends = byEnd(view);
    for (const s of view.strings) {
      if (s.value.length < 8 || s.value.length > MAX_LITERAL_CHARS) continue;
      // Only the parts written literally: {…} in an f-string or ${…} in a template are run-time values.
      const value = s.interpolated ? s.value.replace(/\$?\{[^{}]*\}/g, " ") : s.value;
      if (localDevUrlPassword(value) || publicJwt(value)) continue;
      const key = keyBefore(view, s, ends);
      const known = secretMatches(value).filter(
        (p) => !EXAMPLE_RUN_RE.test(p) && !isPlaceholderSecret(p),
      );
      if (known.length) {
        // Patterns run from specific to generic ("sk-ant-…" also fits the OpenAI shape): the first names it.
        const formats = detectSecretFormats(value)[0] ?? "";
        out.push({
          title: `Hardcoded ${formats || "credential"} in agent code${key ? ` (${key})` : ""}`,
          severity: "HIGH",
          confidence: "high",
          method: "static",
          detail: `Value not shown: matches known format: ${formats}. Anyone who can read the code (repository, image, package) can use the key.`,
          secretValues: [...known, value],
          evidence: [at(doc, s.start, `${key ?? "string literal"} = ${REDACTED}`)],
        });
        continue;
      }
      if (!key || s.interpolated) continue;
      const c = classifySecret(key, value);
      if (
        c &&
        c.method === "heuristic" &&
        generatedValue(value) &&
        looksLikeCredential(value) &&
        !EXAMPLE_RUN_RE.test(value)
      )
        out.push({
          title: `Hardcoded credential in agent code (${key})`,
          severity: "MEDIUM",
          confidence: c.confidence,
          method: "heuristic",
          detail: `Value not shown: ${c.reason}. Anyone who can read the code can use the key.`,
          secretValues: [value],
          evidence: [at(doc, s.start, `${key} = ${REDACTED}`)],
        });
    }
  }
  return out;
}
