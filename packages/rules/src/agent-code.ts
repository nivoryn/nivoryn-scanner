/**
 * Agent source code (Python, JavaScript, TypeScript): a small lexer that separates code from
 * comments and string literals, and the test that says whether a file uses an agent framework or a
 * model provider SDK. NIVORYN reads source code only for such files and only for a short list of
 * framework settings (rules NIV-022 and NIV-023); it is not a general code analyser.
 *
 * The lexer is one linear pass. It never evaluates anything and never fails: text it cannot place
 * (an unterminated string, a regular expression it mistakes for division) only shifts what counts
 * as code until the end of that line.
 */

export type CodeLanguage = "python" | "javascript";

export interface StringLiteral {
  /** Offset of the opening quote (after any Python prefix such as r or f). */
  start: number;
  /** Offset just after the closing quote. */
  end: number;
  /** The characters between the quotes, escapes left as written. */
  value: string;
  /** A Python f-string or a JavaScript template with ${…}: parts are computed at run time. */
  interpolated: boolean;
}

export interface CodeView {
  language: CodeLanguage;
  /**
   * The text with every comment, docstring and string content replaced by spaces (newlines kept),
   * so offsets and lines are those of the file. Quotes stay, so `name="` still reads as an argument.
   */
  code: string;
  /** String literals, in file order. Docstrings and comments are not literals. */
  strings: StringLiteral[];
  /** Literal by the offset of its opening quote. */
  stringAt: Map<number, StringLiteral>;
}

const PY_PREFIX = /^(?:[rRbBuUfF]|[rR][bBfF]|[bBfF][rR])$/;
/** [A-Za-z0-9_$], by character code: called for every character of a file. */
function isIdent(ch: string | undefined): boolean {
  if (!ch) return false;
  const c = ch.charCodeAt(0);
  return (
    (c >= 97 && c <= 122) || (c >= 65 && c <= 90) || (c >= 48 && c <= 57) || c === 95 || c === 36
  );
}

/** Spaces for every character of a span, newlines kept. */
function blank(text: string, from: number, to: number): string {
  return text.slice(from, to).replace(/[^\n]/g, " ");
}

export function languageOf(path: string): CodeLanguage | undefined {
  if (/\.py$/i.test(path)) return "python";
  if (/\.(?:[cm]?js|[cm]?ts)$/i.test(path) && !/\.d\.[cm]?ts$/i.test(path)) return "javascript";
  return undefined;
}

export function lexCode(text: string, language: CodeLanguage): CodeView {
  return language === "python" ? lexPython(text) : lexJavaScript(text);
}

function lexPython(text: string): CodeView {
  const out: string[] = [];
  const strings: StringLiteral[] = [];
  const n = text.length;
  let i = 0;
  let last = 0; // text[last, i) not yet copied to out
  // Last significant code character, to tell a docstring from a string inside an expression.
  let prevSig = "";
  // Nothing but white space since the start of the line.
  let lineBlank = true;
  while (i < n) {
    const ch = text[i]!;
    if (ch === "#") {
      const end = text.indexOf("\n", i);
      const stop = end === -1 ? n : end;
      out.push(text.slice(last, i), blank(text, i, stop));
      i = last = stop;
      continue;
    }
    let quoteAt = -1;
    let prefix = "";
    if (ch === '"' || ch === "'") quoteAt = i;
    else if (isIdent(ch) && !isIdent(text[i - 1])) {
      let j = i;
      while (j < n && isIdent(text[j])) j++;
      const word = text.slice(i, j);
      if ((text[j] === '"' || text[j] === "'") && PY_PREFIX.test(word)) {
        quoteAt = j;
        prefix = word;
      } else {
        prevSig = text[j - 1]!;
        lineBlank = false;
        i = j;
        continue;
      }
    }
    if (quoteAt === -1) {
      if (ch === "\n") lineBlank = true;
      else if (!/\s/.test(ch)) {
        prevSig = ch;
        lineBlank = false;
      }
      i++;
      continue;
    }
    const q = text[quoteAt]!;
    const triple = text.startsWith(q + q + q, quoteAt);
    const open = triple ? 3 : 1;
    let j = quoteAt + open;
    let closed = false;
    while (j < n) {
      const c = text[j]!;
      if (c === "\\") {
        j += 2;
        continue;
      }
      if (!triple && c === "\n") break;
      if (triple ? text.startsWith(q + q + q, j) : c === q) {
        closed = true;
        break;
      }
      j++;
    }
    const contentEnd = Math.min(j, n);
    const end = closed ? contentEnd + open : contentEnd;
    // A docstring: a triple-quoted string that starts a line and is not part of an expression.
    const docstring = triple && lineBlank && !/[([{,=+\\]/.test(prevSig);
    out.push(
      text.slice(last, quoteAt),
      text.slice(quoteAt, quoteAt + open),
      blank(text, quoteAt + open, contentEnd),
      text.slice(contentEnd, end),
    );
    if (!docstring)
      strings.push({
        start: quoteAt,
        end,
        value: text.slice(quoteAt + open, contentEnd),
        interpolated: /f/i.test(prefix),
      });
    prevSig = q;
    lineBlank = false;
    i = last = end;
  }
  out.push(text.slice(last));
  return view("python", out.join(""), strings);
}

const REGEX_AFTER = new Set("(,=:[!&|?{};+-*%<>~^".split(""));
const REGEX_KEYWORDS =
  /(?:^|[^A-Za-z0-9_$])(?:return|typeof|case|do|else|in|of|new|delete|void|throw|yield|await)$/;

function lexJavaScript(text: string): CodeView {
  const n = text.length;
  const chars = text.split("");
  const strings: StringLiteral[] = [];
  const mask = (from: number, to: number) => {
    for (let k = from; k < to && k < n; k++) if (chars[k] !== "\n") chars[k] = " ";
  };
  let i = 0;
  let prevSig = "";
  let prevSigAt = -1;
  // Templates whose ${…} expression is being read, innermost last, with the brace depth it opened at.
  const frames: { start: number; value: string; depth: number }[] = [];
  let depth = 0;
  /** Read template text from `from` (just after a backtick or the "}" that closes ${…}). */
  const continueTemplate = (from: number, start: number, value: string) => {
    let j = from;
    while (j < n) {
      const c = text[j]!;
      if (c === "\\") {
        j += 2;
        continue;
      }
      if (c === "`" || (c === "$" && text[j + 1] === "{")) break;
      j++;
    }
    const stop = Math.min(j, n);
    mask(from, stop);
    const v = value + text.slice(from, stop);
    if (stop >= n) {
      strings.push({ start, end: n, value: v, interpolated: v.includes("${}") });
      i = n;
      return;
    }
    if (text[stop] === "`") {
      strings.push({ start, end: stop + 1, value: v, interpolated: v.includes("${}") });
      prevSig = "`";
      prevSigAt = stop;
      i = stop + 1;
      return;
    }
    frames.push({ start, value: v + "${}", depth });
    prevSig = "{";
    prevSigAt = stop + 1;
    i = stop + 2;
  };
  while (i < n) {
    const ch = text[i]!;
    const next = text[i + 1];
    if (ch === "/" && next === "/") {
      const end = text.indexOf("\n", i);
      const stop = end === -1 ? n : end;
      mask(i, stop);
      i = stop;
      continue;
    }
    if (ch === "/" && next === "*") {
      const end = text.indexOf("*/", i + 2);
      const stop = end === -1 ? n : end + 2;
      mask(i, stop);
      i = stop;
      continue;
    }
    if (ch === '"' || ch === "'") {
      let j = i + 1;
      let closed = false;
      while (j < n) {
        const c = text[j]!;
        if (c === "\\") {
          j += 2;
          continue;
        }
        if (c === "\n") break;
        if (c === ch) {
          closed = true;
          break;
        }
        j++;
      }
      const contentEnd = Math.min(j, n);
      strings.push({
        start: i,
        end: closed ? contentEnd + 1 : contentEnd,
        value: text.slice(i + 1, contentEnd),
        interpolated: false,
      });
      mask(i + 1, contentEnd);
      prevSig = ch;
      prevSigAt = i;
      i = closed ? contentEnd + 1 : contentEnd;
      continue;
    }
    if (ch === "`") {
      continueTemplate(i + 1, i, "");
      continue;
    }
    if (ch === "/") {
      const before = text.slice(Math.max(0, prevSigAt - 11), prevSigAt + 1);
      if (prevSig === "" || REGEX_AFTER.has(prevSig) || REGEX_KEYWORDS.test(before)) {
        let j = i + 1;
        let inClass = false;
        while (j < n && text[j] !== "\n") {
          const c = text[j]!;
          if (c === "\\") {
            j += 2;
            continue;
          }
          if (c === "[") inClass = true;
          else if (c === "]") inClass = false;
          else if (c === "/" && !inClass) break;
          j++;
        }
        mask(i + 1, Math.min(j, n));
        prevSig = "/";
        prevSigAt = i;
        i = Math.min(j + 1, n);
        continue;
      }
    }
    if (ch === "{") depth++;
    if (ch === "}") {
      const frame = frames[frames.length - 1];
      if (frame && frame.depth === depth) {
        frames.pop();
        continueTemplate(i + 1, frame.start, frame.value);
        continue;
      }
      depth--;
    }
    if (!/\s/.test(ch)) {
      prevSig = ch;
      prevSigAt = i;
    }
    i++;
  }
  strings.sort((a, b) => a.start - b.start);
  return view("javascript", chars.join(""), strings);
}

function view(language: CodeLanguage, code: string, strings: StringLiteral[]): CodeView {
  return { language, code, strings, stringAt: new Map(strings.map((s) => [s.start, s])) };
}

/**
 * Python modules (first part of the dotted name) of agent frameworks and model provider SDKs.
 * `agents` (OpenAI Agents SDK) is a common local package name too, so it counts only with the
 * names that SDK exports (below).
 */
const PY_MODULE =
  /^(?:langchain(?:_[a-z0-9_]+)?|langgraph(?:_[a-z0-9_]+)?|langsmith|crewai(?:_tools)?|autogen(?:_agentchat|_ext|_core)?|claude_agent_sdk|claude_code_sdk|llama_index|llamaindex|smolagents|pydantic_ai|semantic_kernel|haystack|openai|anthropic|groq|mistralai|cohere|litellm|dspy|agno|letta|browser_use|google\.generativeai|google\.genai|google\.adk|vertexai|phi\.(?:agent|assistant|tools))$/;
const PY_AGENTS_SDK_NAMES =
  /\b(?:Agent|Runner|function_tool|LocalShellTool|ShellTool|ComputerTool|HostedMCPTool)\b/;

/** JavaScript packages of agent frameworks and model provider SDKs (import, require, import()). */
const JS_PACKAGE =
  /^(?:langchain|@langchain\/[a-z0-9-]+|@anthropic-ai\/(?:claude-agent-sdk|claude-code|sdk)|@openai\/agents(?:-[a-z0-9-]+)?|openai|llamaindex|@llamaindex\/[a-z0-9-]+|@mastra\/[a-z0-9-]+|ai|@ai-sdk\/[a-z0-9-]+|@google\/(?:generative-ai|genai|adk)|groq-sdk|@mistralai\/mistralai|cohere-ai|@modelcontextprotocol\/sdk\/client(?:\/[a-z0-9./-]*)?)(?:\/[a-z0-9./-]*)?$/;

/**
 * A cheap test on raw text: false means the file cannot import any of the packages above, so it
 * need not be lexed. True only says it might.
 */
export const AGENT_IMPORT_HINT =
  /langchain|langgraph|langsmith|crewai|autogen|claude[_-](?:agent|code)|llama_?index|smolagents|pydantic_ai|semantic_kernel|haystack|openai|anthropic|groq|mistral|cohere|litellm|dspy|agno|letta|browser_use|generativeai|genai|google\.adk|google\/adk|vertexai|phi\.|@mastra|@ai-sdk|["']ai["']|from\s+agents\s+import|modelcontextprotocol/;

/**
 * The agent framework or provider SDK a file imports ("langchain_community", "@openai/agents"), or
 * undefined. Imports inside comments and strings do not count.
 */
export function agentImportOf(view: CodeView): string | undefined {
  const { code } = view;
  if (view.language === "python") {
    for (const m of code.matchAll(
      /^[ \t]*(?:from[ \t]+([A-Za-z_][\w.]*)[ \t]+import\b([^\n]*)|import[ \t]+([A-Za-z_][\w.]*(?:[ \t]*,[ \t]*[A-Za-z_][\w.]*)*))/gm,
    )) {
      const names = m[1] ? [m[1]] : m[3]!.split(",").map((s) => s.trim());
      for (const full of names) {
        const parts = full.split(".");
        const two = parts.slice(0, 2).join(".");
        if (PY_MODULE.test(parts[0]!)) return parts[0]!;
        if (PY_MODULE.test(two)) return two;
        if (m[1] && parts[0] === "agents" && PY_AGENTS_SDK_NAMES.test(m[2] ?? "")) return "agents";
      }
    }
    return undefined;
  }
  for (const m of code.matchAll(
    /(?:\bfrom|\bimport|\brequire[ \t]*\(|\bimport[ \t]*\()[ \t]*(?=["'`])/g,
  )) {
    const lit = view.stringAt.get(m.index + m[0].length);
    if (lit && !lit.interpolated && JS_PACKAGE.test(lit.value)) return lit.value;
  }
  return undefined;
}

/** A test file or folder (fixtures and fake keys are normal there): not read as agent code. */
export function isTestPath(path: string): boolean {
  const p = path.replace(/\\/g, "/");
  const name = p.split("/").pop() ?? "";
  return (
    /(^|\/)(tests?|__tests__|spec|specs|e2e|fixtures?|__mocks__|mocks?|testdata|test_data)\//i.test(
      p,
    ) || /^(test_.*\.py|.*_test\.py|conftest\.py|.*\.(test|spec)\.[cm]?[jt]s)$/i.test(name)
  );
}
