import type { RawFinding } from "../rule";
import {
  evidenceAt,
  isLocalHost,
  isReservedDocHost,
  isPlaceholderAddress,
  isSingleLabelHost,
  isPlaceholderHost,
  isRecord,
  PLACEHOLDER_RE,
  plainHttpHostClass,
  textOf,
} from "../model";
import type { ParsedDocument } from "../model";
import {
  activeNodes,
  agentTools,
  cycleMates,
  downstreamOf,
  INTERNAL_TRIGGER_RE,
  isApprovalNode,
  isToolOfAny,
  mainSources,
  memoWalk,
  nodeOrder,
  onlyInternalStarts,
  outsideStartReaches,
  reachLabels,
  toolHosts,
  N8N_TYPES,
  n8nWorkflowsOf,
  reachableMain,
  reachingMain,
  savedDataOf,
  successTargets,
  triggerNodes,
  walkStrings,
  type N8nNode,
  type N8nWorkflow,
} from "../n8n";
import { operationImpact } from "../n8n-impact";
import { N8N_OPS } from "../n8n-ops.generated";
import {
  chainText,
  isSubWorkflowCaller,
  subWorkflowResolver,
  workflowPlace,
  type SubHit,
  type SubWorkflowResolver,
} from "../n8n-subworkflow";
import { MCP_VERB_EFFECT, mcpToolEffect, type Effect } from "../tool-effect";
import {
  classifySecret,
  isCredentialHeaderName,
  isPlaceholderSecret,
  secretParts,
} from "./secrets";
import {
  detectSecretFormats,
  isSecretLikeKey,
  keyWords,
  looksLikeCredential,
  REDACTED,
  secretMatches,
} from "@nivoryn/shared";

const all = (docs: ParsedDocument[]) => docs.flatMap(n8nWorkflowsOf);
const nodeEvidence = (n: N8nNode, snippet: string, extra: (string | number)[] = []) =>
  evidenceAt(n.workflow.doc, [...n.path, ...extra], `${n.workflow.name} › ${n.name}: ${snippet}`);

const isAgentTool = (wf: N8nWorkflow, node: N8nNode) => isToolOfAny(wf, node);

/**
 * Evidence at a node that may be written inline in another node's workflowJson: such a node points
 * at that parameter, and nothing can be added to the path.
 */
const subNodeEvidence = (n: N8nNode, snippet: string, extra: (string | number)[] = []) =>
  nodeEvidence(n, snippet, n.workflow.embeddedIn ? [] : extra);

const N8N_BOOKKEEPING_RE = /^n8n-nodes-base\.(executionData|removeDuplicates)$/;
/**
 * What a node of a called sub-workflow does, for carrying it to the caller. A Code node there is
 * the body of the call: judged as a Code tool is (it reaches outside n8n: modules, fetch, HTTP
 * helpers, environment), or by NIV-015's list (child_process, eval, Python os/subprocess). Nodes
 * that only keep n8n's own bookkeeping (execution metadata, de-duplication history) do nothing.
 */
function calleeEffect(n: N8nNode, asTool: boolean): Effect | null {
  if (N8N_BOOKKEEPING_RE.test(n.type)) return null;
  if (N8N_TYPES.code.test(n.type)) {
    const { code, python } = codeOf(n);
    const clean = code ? stripComments(code, python) : "";
    return CODE_REACH_RE.test(clean) || (python ? RISKY_PY_RE : RISKY_CODE_RE).test(clean)
      ? "runs code"
      : null;
  }
  return sideEffect(n, asTool);
}
const isCommandNode = (n: N8nNode) =>
  N8N_TYPES.executeCommand.test(n.type) || N8N_TYPES.ssh.test(n.type);

/** One resolver per rule call: the scan's workflows are the sub-workflows a call can start. */
function subWorkflows(workflows: N8nWorkflow[]): () => SubWorkflowResolver {
  let r: SubWorkflowResolver | undefined;
  return () =>
    (r ??= subWorkflowResolver(workflows, { effect: calleeEffect, isCommand: isCommandNode }));
}

/**
 * Evidence for a call and what it runs: the caller, each caller inside the sub-workflows on the way,
 * then the node itself (in its own file).
 */
function chainEvidence(caller: N8nNode, hit: SubHit, what: string) {
  const at = (c: N8nNode) =>
    c.parameters.source === "parameter"
      ? ["parameters", "workflowJson"]
      : ["parameters", "workflowId"];
  const first = (hit.via[0] ?? hit.node).workflow;
  return [
    subNodeEvidence(
      caller,
      `runs sub-workflow "${first.name}" (${workflowPlace(first, caller)})`,
      at(caller),
    ),
    ...hit.via.map((c, i) => {
      const next = (hit.via[i + 1] ?? hit.node).workflow;
      return subNodeEvidence(
        c,
        `runs sub-workflow "${next.name}" (${workflowPlace(next, c)})`,
        at(c),
      );
    }),
    subNodeEvidence(hit.node, what, ["type"]),
  ];
}

/** Credential types a node uses, for details ("" when none). */
const loginText = (n: N8nNode) =>
  n.credentialTypes.length
    ? ` "${n.name}" uses the stored login${n.credentialTypes.length > 1 ? "s" : ""} ${n.credentialTypes
        .slice(0, 3)
        .join(", ")}.`
    : "";

const BASE_RISKY_CODE = String.raw`(?:require\(\s*|import\s*\(\s*|\bfrom\s+)['"${"`"}](?:node:)?(child_process|fs|fs\/promises|net|http|https|os|vm)['"${"`"}]|\bprocess\.(env|binding|mainModule)|\$env\b|\beval\s*\(|new\s+Function\s*\(|\bexecSync\b|\bspawn\s*\(`;
/**
 * Also: a module name built from pieces (require('child_' + 'process')) and Function(...) called
 * without "new" (it builds a function from text all the same; written "Function(" with nothing
 * before it that would make it a name in a text, "Function (Normalize)" or a method).
 */
const BUILT_CODE = String.raw`\brequire\(\s*['"${"`"}][\w./:-]*['"${"`"}]\s*\+|(?<![\w$.'"${"`"}])Function\(`;
/** "new Function(" stays before "Function(" so its findings keep their title. */
const RISKY_CODE_RE = new RegExp(`${BASE_RISKY_CODE}|${BUILT_CODE}`);
/**
 * NIV-016 has always tested the base spellings on the node's parameters as JSON (comments
 * included); the built spellings count only in the code without its comments, as in NIV-015.
 */
const BASE_RISKY_CODE_RE = new RegExp(BASE_RISKY_CODE);
const BUILT_CODE_RE = new RegExp(BUILT_CODE);
/** Python Code nodes (n8n runs them with Pyodide or a native runner). */
const RISKY_PY_RE =
  /\bimport\s+(subprocess|os|socket|ctypes)\b|\bfrom\s+(subprocess|os|socket|ctypes)\s+import\b|\b(subprocess)\.|\bos\.(system|popen|environ|exec\w*|spawn\w*)\b|\b(eval|exec)\s*\(|__import__\s*\(/;

/** Code without comments, so "never use eval()" in a comment is not reported. Exported for tests. */
export function stripComments(code: string, python: boolean): string {
  return python
    ? code.replace(/(^|\s)#.*$/gm, "$1")
    : withoutBlockComments(code).replace(/(^|[\s;{}])\/\/.*$/gm, "$1");
}

/**
 * Each block comment replaced by one space, as code.replace(/\/\*[\s\S]*?\*\//g, " ") did. That
 * regex scanned to the end of the text again for every unclosed "/*": 100 KB of them took seconds.
 */
function withoutBlockComments(code: string): string {
  let out = "";
  let from = 0;
  for (;;) {
    const open = code.indexOf("/*", from);
    if (open < 0) break;
    const close = code.indexOf("*/", open + 2);
    if (close < 0) break; // no later "/*" can close either
    out += `${code.slice(from, open)} `;
    from = close + 2;
  }
  return out + code.slice(from);
}

/**
 * The text inside each {{ … }} of an n8n expression, in order, as matchAll(/\{\{([\s\S]*?)\}\}/g)
 * gave it, in one pass: the regex rescanned the rest of the text for every unclosed "{{".
 * Exported for tests.
 */
export function expressionParts(text: string): string[] {
  const parts: string[] = [];
  let from = 0;
  for (;;) {
    const open = text.indexOf("{{", from);
    if (open < 0) break;
    const close = text.indexOf("}}", open + 2);
    if (close < 0) break;
    parts.push(text.slice(open + 2, close));
    from = close + 2;
  }
  return parts;
}

/** The code a Code-type node runs, and whether it is Python. */
function codeOf(n: N8nNode): { code: string | undefined; python: boolean } {
  const python = n.parameters.language === "python" || n.parameters.language === "pythonNative";
  const code = (python ? ["pythonCode", "code"] : ["jsCode", "functionCode", "code"])
    .map((k) => n.parameters[k])
    .find((v) => typeof v === "string") as string | undefined;
  return { code, python };
}

/** "n8n export:credentials … --decrypted" in one command of a line (flags in any order). */
const CREDENTIAL_EXPORT_RE = /\bn8n\s+export:credentials\b(?=[^\n;&|]{0,300}--decrypted\b)/;
function credentialExport(n: N8nNode): boolean {
  let found = false;
  walkStrings(n.parameters, [], (v) => {
    if (!found && CREDENTIAL_EXPORT_RE.test(v)) found = true;
  });
  return found;
}

const ENV_READ_RE = /\bprocess\.env\b|\$env\b/g;
// Round 6: also optional chaining ("$env?.JIRA_BASE_URL", "$env?.['X']").
const ENV_NAME_RE =
  /(?:\bprocess\.env|\$env)\s*(?:\??\.\s*([A-Za-z_$][\w$]*)|(?:\?\.)?\[\s*['"`]([^'"`\n]{1,128})['"`]\s*\])/g;
/** "typeof $env !== 'undefined'": a check that n8n allows env access, not a read. */
const ENV_TYPEOF_RE = /\btypeof\s+(?:\$env|process\.env|process)\b/g;

/**
 * JavaScript code whose only risky part is reading environment variables by fixed names
 * (API_BASE, IG_USER_ID, RESEND_API_KEY): how n8n hands a workflow its settings and keys, which
 * keeps them out of the file. Nothing outside chooses what is read or what runs (blind labels,
 * 10 Dec 2026, rounds 1 and 2: a settings read and an alert builder's API key were not real).
 * A computed name ($env[name]), a read of the whole environment, or any other risky call is not this.
 */
function settingsReadsOnly(code: string): boolean {
  code = code.replace(ENV_TYPEOF_RE, " ");
  const reads = code.match(ENV_READ_RE)?.length ?? 0;
  const names = [...code.matchAll(ENV_NAME_RE)].map((m) => (m[1] ?? m[2])!);
  return reads > 0 && names.length === reads && !RISKY_CODE_RE.test(code.replace(ENV_READ_RE, " "));
}

/** fs calls that write, create a folder or test for a file, and nothing else. */
const FS_WRITE_CALL_RE =
  /\b(?:fs|fsp|fsPromises|promises)\s*\.\s*(?:promises\s*\.\s*)?(writeFileSync|appendFileSync|writeFile|appendFile|mkdirSync|mkdir|existsSync|createWriteStream)\s*\(/g;
const FS_ANY_CALL_RE =
  /\b(?:fs|fsp|fsPromises|promises)\s*\.\s*(?:promises\s*\.\s*)?([A-Za-z]+)\s*(?:\(|$)/g;
const FS_REQUIRE_RE =
  /(?:const|let|var)\s+(?:fs|fsp|fsPromises|\{\s*promises(?:\s*:\s*\w+)?\s*\})\s*=\s*require\(\s*['"`](?:node:)?(?:fs|fs\/promises)['"`]\s*\)(?:\s*\.\s*promises)?\s*;?/g;
/** Run data and the item: what an outside caller or an earlier node could choose. */
const RUN_DATA_RE =
  /\$json|\$input|\$\(|\$node|\$items|\bitems?\b|\$binary|\bbody\b|\bquery\b|\$fromAI|\$execution\.customData/;

/**
 * JavaScript whose only risky part is fs used to write a report or log to a fixed or configured
 * place ("fs.appendFileSync('/data/logs/run.log', line)", a path from $env or a constant): no
 * value of the run chooses where the file goes, so outside input can at most choose what a report
 * says (precision round 6). Reads, deletes, renames and a path built from the item do not count.
 */
function fsReportWritesOnly(code: string): boolean {
  const withoutRequire = code.replace(FS_REQUIRE_RE, " ");
  if (withoutRequire === code) return false;
  const rest = withoutRequire
    .replace(/(?:const|let|var)\s+\w+\s*=\s*require\(\s*['"`](?:node:)?path['"`]\s*\)\s*;?/g, " ")
    .replace(FS_WRITE_CALL_RE, " (");
  // Any other fs call (readFileSync, unlinkSync, rm, rename, readdir) or other risky code.
  for (const m of withoutRequire.matchAll(FS_ANY_CALL_RE))
    if (
      !/^(writeFileSync|appendFileSync|writeFile|appendFile|mkdirSync|mkdir|existsSync|createWriteStream|promises|constants)$/.test(
        m[1]!,
      )
    )
      return false;
  if (RISKY_CODE_RE.test(rest) && !settingsReadsOnly(rest)) return false;
  // The first argument of each write: fixed text, a $env setting, path.join of those, or a name
  // whose value is one of those.
  const consts = new Map<string, string>();
  for (const m of code.matchAll(/(?:const|let|var)\s+([A-Za-z_$][\w$]*)\s*=\s*([^;\n]{1,300})/g))
    consts.set(m[1]!, m[2]!);
  const fixedExpr = (e: string, depth: number): boolean => {
    if (RUN_DATA_RE.test(e)) return false;
    const names =
      e
        .replace(/(['"`])(?:\\.|(?!\1)[^\\])*\1/g, " ")
        .replace(/\??\.\s*[A-Za-z_$][\w$]*/g, " ")
        .match(/[A-Za-z_$][\w$]*/g) ?? [];
    return names.every((nm) => {
      if (
        /^(path|join|resolve|dirname|basename|process|env|\$env|\$vars|new|Date|toISOString|slice|replace|split|now|String|JSON|stringify|getTime|getFullYear|getMonth|getDate|padStart|toString|true|false|null|undefined|__dirname|os|tmpdir|homedir|concat|\$now|format|toFormat)$/.test(
          nm,
        )
      )
        return true;
      const v = consts.get(nm);
      return v !== undefined && depth < 4 && fixedExpr(v, depth + 1);
    });
  };
  let writes = 0;
  for (const m of withoutRequire.matchAll(FS_WRITE_CALL_RE)) {
    writes++;
    const after = withoutRequire.slice(m.index! + m[0].length, m.index! + m[0].length + 300);
    // The first argument: up to the first "," or ")" outside brackets and quotes.
    let depth = 0;
    let quote = "";
    let i = 0;
    for (; i < after.length; i++) {
      const c = after[i]!;
      if (quote) {
        if (c === "\\") i++;
        else if (c === quote) quote = "";
      } else if (c === "'" || c === '"' || c === "`") quote = c;
      else if (c === "(" || c === "[" || c === "{") depth++;
      else if ((c === ")" || c === "]" || c === "}") && depth > 0) depth--;
      else if ((c === "," || c === ")") && depth === 0) break;
    }
    const first = after.slice(0, i);
    if (
      first.trim() === "" ||
      (/\$\{/.test(first) && RUN_DATA_RE.test(first)) ||
      !fixedExpr(first, 0)
    )
      return false;
  }
  return writes > 0;
}

/** Code that fetches from outside the host by itself (HTTP helpers, fetch, network modules). */
const CODE_OWN_FETCH_RE =
  /helpers\.(httpRequest|request|httpRequestWithAuthentication)|\bfetch\s*\(|(?:require\(\s*|import\s*\(\s*|\bfrom\s+)['"`](?:node:)?(?:https?|net|dgram|tls|axios|node-fetch|got|undici)['"`]/;
/** JavaScript that runs commands or code: child_process, exec / spawn, vm, eval, Function. */
const EXEC_CODE_RE =
  /child_process|\bexecSync\b|(?<![\w$.])exec(File)?\s*\(|\bspawn(Sync)?\s*\(|['"`](?:node:)?vm['"`]|\beval\s*\(|(?<![\w$.'"`])Function\s*\(|\brequire\(\s*['"`][\w./:-]*['"`]\s*\+/;
/** Python that runs commands or code. */
const PY_EXEC_RE =
  /\bsubprocess\b|\bos\.(system|popen|exec\w*|spawn\w*)\b|\b(eval|exec)\s*\(|__import__\s*\(|\bctypes\b/;
/** eval / new Function / Function called on one fixed string ("return this"), nothing added. */
const LITERAL_DYNAMIC_RE =
  /(?:\beval|\bnew\s+Function|(?<![\w$.'"`])Function)\s*\(\s*(?:'[^'\\\n]*'|"[^"\\\n]*"|`[^`\\$]*`)\s*\)/g;
/** The code's only risky calls build code from fixed text: nothing from the run can be run. */
function literalDynamicCodeOnly(code: string): boolean {
  const rest = code.replace(LITERAL_DYNAMIC_RE, " ");
  return rest !== code && !RISKY_CODE_RE.test(rest);
}

/**
 * True for the body of a regex character class that lets only arithmetic through: digits, blanks
 * and + - * / % ^ ( ) . , (as "0-9", "\\d", "\\s", escaped or plain). No letter, quote, bracket,
 * "!", "$", "_", "=" or backtick, so no name, string or property access can be written with it.
 */
function arithmeticClass(body: string): boolean {
  let i = 0;
  while (i < body.length) {
    const c = body[i]!;
    if (c === "\\") {
      const e = body[i + 1];
      if (e === undefined || !/[ds+\-*/%^().,\\ ]/.test(e)) return false;
      i += 2;
      continue;
    }
    if (/[0-9]/.test(c) && body[i + 1] === "-" && /[0-9]/.test(body[i + 2] ?? "")) {
      i += 3;
      continue;
    }
    // A "-" between two characters makes a range ("%-9" also holds quotes and "&"); only a digit
    // range, or a "-" first or last, is a plain minus.
    if (c === "-" && i > 0 && i < body.length - 1) return false;
    if (!/[0-9+\-*/%^().,\s]/.test(c)) return false;
    i++;
  }
  return body.length > 0;
}

/** ".replace(/[^…]/g, '')": removes every character but the class's. */
const STRIP_TO_CLASS_RE =
  /\.replace(?:All)?\s*\(\s*\/\[\^((?:\\.|[^\]\\\n]){1,80})\]\+?\/g[imsuy]*\s*,\s*(?:''|""|``)\s*\)/;
/** "/^[…]+$/.test(x)": only the class's characters, from start to end. */
const ONLY_CLASS_TEST_RE =
  /\/\^\[((?:\\.|[^\]\\\n^]){1,80})\][+*]\$\/[imsuy]*\.test\s*\(\s*([A-Za-z_$][\w$]*)\s*\)/g;

/**
 * True when every eval( in a Code node's code runs a value that a strict whitelist cut down to
 * arithmetic first (precision round 7): eval(expr.replace(/[^0-9+\-*\/().\s]/g, '')), a variable
 * last assigned such a replace, or one a "/^[0-9+\-*\/(). ]+$/.test(x)" guard rejects otherwise
 * (throw or return when it fails, or "? eval(x) :"). Digits and operators cannot name anything, so
 * no outside text can become code. Any other eval, or any other risky call, does not count.
 */
export function sanitisedEvalOnly(code: string): boolean {
  const evals = [...code.matchAll(/\beval\s*\(/g)];
  if (evals.length === 0 || evals.length > 16) return false;
  let rest = code;
  for (const m of evals) {
    const at = m.index! + m[0].length;
    // The argument up to its closing parenthesis (nesting counted, at most 400 characters).
    let depth = 1;
    let j = at;
    for (; j < code.length && j < at + 400 && depth > 0; j++) {
      if (code[j] === "(") depth++;
      else if (code[j] === ")") depth--;
    }
    if (depth !== 0) return false;
    const arg = code.slice(at, j - 1).trim();
    const strip = STRIP_TO_CLASS_RE.exec(arg);
    let ok = strip !== null && arithmeticClass(strip[1]!) && arg.endsWith(strip[0]);
    if (!ok && /^[A-Za-z_$][\w$]*$/.test(arg)) {
      const before = code.slice(0, m.index);
      const name = arg.replace(/\$/g, "\\$");
      // The last assignment to the variable before the eval.
      const assigns = [
        ...before.matchAll(new RegExp(`(?:^|[^\\w$.])${name}\\s*(?:[-+*/]?=)(?!=)([^;\\n]*)`, "g")),
      ];
      const last = assigns[assigns.length - 1];
      if (last) {
        const value = last[1]!;
        const sm = STRIP_TO_CLASS_RE.exec(value);
        ok =
          !last[0].includes("+=") &&
          sm !== null &&
          arithmeticClass(sm[1]!) &&
          value.trim().replace(/;$/, "").endsWith(sm[0]);
      }
      if (!ok) {
        // A guard on the same variable, after its last assignment: "if (!RE.test(x)) throw …" or
        // "RE.test(x) ? eval(x) : …".
        const from = last ? last.index! + last[0].length : 0;
        const window = code.slice(from, j);
        for (const g of window.matchAll(ONLY_CLASS_TEST_RE)) {
          if (g[2] !== arg || !arithmeticClass(g[1]!)) continue;
          const after = window.slice(g.index! + g[0].length);
          const pre = window.slice(Math.max(0, g.index! - 12), g.index);
          if (
            (/!\s*$/.test(pre) && /^\s*\)\s*\{?\s*(?:throw\b|return\b)/.test(after)) ||
            new RegExp(`^\\s*\\?\\s*eval\\s*\\(\\s*${name}\\s*\\)`).test(after)
          ) {
            ok = true;
            break;
          }
        }
      }
    }
    if (!ok) return false;
    rest = rest.replace(m[0], " (");
  }
  return !RISKY_CODE_RE.test(rest);
}

/** Does any part of a command node (command, working directory, …) come from run data? */
function commandReadsRunData(n: N8nNode, byName: ReadonlyMap<string, N8nNode>): boolean {
  let reads = false;
  walkStrings(n.parameters, [], (v) => {
    if (!reads && readsRunData(v, byName)) reads = true;
  });
  return reads;
}

/**
 * Nodes that bring no data in from outside the n8n host: internal triggers, reshaping and flow
 * control, local files, other commands that download nothing. A Code node counts unless it
 * fetches (HTTP helpers, fetch, modules); reading a setting from $env is configuration.
 */
const LOCAL_NODE_RE =
  /^n8n-nodes-base\.(manualTrigger|scheduleTrigger|cron|interval|start|set|if|switch|filter|merge|noOp|wait|splitInBatches|splitOut|aggregate|limit|sort|dateTime|itemLists|renameKeys|removeDuplicates|executionData|stopAndError|crypto|markdown|html|xml|compareDatasets|summarize|executeCommand|readWriteFile|readBinaryFile|readBinaryFiles|writeBinaryFile|moveBinaryData|convertToFile|extractFromFile|compression|editImage|stickyNote)$/;

/** A command that downloads or pulls from elsewhere: its output is outside data. */
const DOWNLOAD_RE = /\b(curl|wget|scp|rsync|ssh|git\s+(clone|pull|fetch)|https?:\/\/)/;
/** A command that exports n8n's credentials or reads key material on the host. */
const SECRET_COMMAND_RE =
  /\bn8n\s+export:credentials|--decrypted|N8N_ENCRYPTION_KEY|\.n8n\/config|\/etc\/shadow|id_rsa|id_ed25519|\.ssh\//;
/** Code that fetches from outside the host. */
const CODE_FETCH_RE =
  /helpers\.(httpRequest|request|httpRequestWithAuthentication)|\bfetch\s*\(|\brequire\s*\(/;

/**
 * A Wait node resumed by a webhook call or a form: the request that resumes it becomes the item
 * passed on ($json.body, $json.query), so it brings outside input in like a Webhook trigger.
 */
function resumedFromOutside(n: N8nNode): boolean {
  return (
    n.type === "n8n-nodes-base.wait" &&
    (n.parameters.resume === "webhook" || n.parameters.resume === "form")
  );
}

/** LLM chain nodes that answer one prompt (no tools, no retrieval). */
const LLM_CHAIN_RE = /^@n8n\/n8n-nodes-langchain\.chainLlm$/;
/** Model nodes that run on the n8n host or the deployer's own machine. */
const LOCAL_MODEL_RE = /^@n8n\/n8n-nodes-langchain\.(lmChatOllama|lmOllama)$/;

/**
 * A basic LLM chain whose prompt is fixed text (no expression) and whose every language model is a
 * local one (Ollama): its output is the deployer's model answering the deployer's prompt.
 */
function localFixedPromptChain(wf: N8nWorkflow, s: N8nNode): boolean {
  if (!LLM_CHAIN_RE.test(s.type)) return false;
  const prompt = s.parameters.text;
  if (typeof prompt !== "string" || prompt.startsWith("=") || prompt.includes("{{")) return false;
  // Extra chat messages in the chain's options could carry an expression too.
  if (/\{\{|"=/.test(JSON.stringify(s.parameters.messages ?? ""))) return false;
  const models = Object.entries(wf.connections)
    .filter(([, byType]) => (byType.ai_languageModel ?? []).includes(s.name))
    .map(([m]) => wf.nodes.find((n) => n.name === m));
  return models.length > 0 && models.every((m) => m !== undefined && LOCAL_MODEL_RE.test(m.type));
}

/**
 * Every node the command can get data from (its main upstream, and nodes its expressions name) is
 * local: nothing on the way reads from outside the host.
 */
function localInputsOnly(wf: N8nWorkflow, n: N8nNode): boolean {
  return nonLocalInput(wf, n) === undefined;
}

/**
 * The first node found that brings data in from outside the host (an HTTP Request, a mailbox, a
 * fetching Code node), or the node itself for a command that dumps credentials or reads keys;
 * undefined when every input is local.
 */
function nonLocalInput(wf: N8nWorkflow, n: N8nNode): string | undefined {
  // A command that dumps n8n's credentials or reads keys stays reported however it starts.
  if (SECRET_COMMAND_RE.test(textOf(n.parameters.command))) return n.name;
  const byName = new Map(wf.nodes.map((x) => [x.name, x]));
  const seen = new Set<string>([n.name]);
  const named = (x: N8nNode) => {
    const names: string[] = [];
    walkStrings(x.parameters, [], (v) => names.push(...namedSources(v)));
    return names;
  };
  // Main upstream and the nodes read by name ($('Init').first().json), followed from each node.
  const stack = [...mainSources(wf, n.name), ...named(n)];
  while (stack.length) {
    const x = stack.pop()!;
    if (seen.has(x)) continue;
    seen.add(x);
    if (seen.size > 500) return x;
    const s = byName.get(x);
    if (!s) return x;
    if (!s.disabled) {
      if (N8N_TYPES.code.test(s.type)) {
        const { code, python } = codeOf(s);
        if (python || CODE_FETCH_RE.test(code ? stripComments(code, false) : "")) return x;
      } else if (localFixedPromptChain(wf, s)) {
        // Round 5: a model on this host answering a prompt fixed in the workflow brings in no
        // text anyone outside wrote; its own upstream is still followed below.
      } else if (!LOCAL_NODE_RE.test(s.type) || resumedFromOutside(s)) return x;
      else if (
        N8N_TYPES.executeCommand.test(s.type) &&
        DOWNLOAD_RE.test(textOf(s.parameters.command))
      )
        return x;
      stack.push(...named(s));
    }
    stack.push(...mainSources(wf, x));
  }
  return undefined;
}

/** An SSH file node whose remote path and file name are fixed text (no expression). */
function sshFixedTarget(n: N8nNode): boolean {
  const p = n.parameters;
  const fixed = (v: unknown) =>
    typeof v === "string" && v.trim() !== "" && !v.startsWith("=") && !v.includes("{{");
  if (!fixed(p.path)) return false;
  const options = isRecord(p.options) ? p.options : {};
  return options.fileName === undefined || fixed(options.fileName);
}

/** Nodes that build a file from items: the file's name is the one they give it. */
const FILE_MAKER_RE =
  /^n8n-nodes-base\.(code|function|functionItem|convertToFile|moveBinaryData|spreadsheetFile|compression|set|readWriteFile|readBinaryFile|editImage)$/;
/** Every main input of the node is a node of the workflow that makes the file itself. */
function ownFileSource(wf: N8nWorkflow, n: N8nNode): boolean {
  const byName = new Map(wf.nodes.map((x) => [x.name, x]));
  const sources = mainSources(wf, n.name);
  return (
    sources.length > 0 &&
    sources.every((x) => {
      const s = byName.get(x);
      return s !== undefined && FILE_MAKER_RE.test(s.type);
    })
  );
}

// NIV-015 ---------------------------------------------------------------------
export function n8nCommandExecution(docs: ParsedDocument[]): RawFinding[] {
  const out: RawFinding[] = [];
  const workflows = all(docs);
  const sub = subWorkflows(workflows);
  for (const wf of workflows) {
    out.push(...subWorkflowCommands(wf, sub));
    const byName = new Map(activeNodes(wf).map((n) => [n.name, n]));
    for (const n of activeNodes(wf)) {
      const viaAgent = isAgentTool(wf, n);
      const sshFiles = N8N_TYPES.ssh.test(n.type) && n.parameters.resource === "file";
      if (sshFiles) {
        // Round 5: started only by a person or a clock, with every input local (dates, files the
        // workflow itself read or wrote): the path and content are the deployer's own, as for
        // the commands below. A note, since the node still writes with a stored login.
        const own = !viaAgent && onlyInternalStarts(wf, n) && localInputsOnly(wf, n);
        // Round 6: a fixed remote folder or file ("/tmp/jobs") and a file made by the workflow's
        // own nodes just before (a Code or Convert to File node): no run value chooses where it
        // goes, so outside input can at most change what the file says.
        if (!viaAgent && !own && sshFixedTarget(n) && ownFileSource(wf, n)) {
          out.push({
            title: `n8n SSH node "${n.name}" writes a file to a fixed path on a remote host`,
            severity: "INFO",
            confidence: "high",
            method: "manual_review",
            detail:
              "The node uses an SSH login to put a file in a folder fixed in the workflow, and the file is made by the workflow's own node before it, so nothing from the run chooses the path or the file name. Its content can come from run data; keep the folder one where a file's content does nothing by itself (not a cron, web or startup folder).",
            evidence: [nodeEvidence(n, `${n.type} resource: file`, ["parameters", "resource"])],
          });
          continue;
        }
        out.push({
          title: viaAgent
            ? `AI agent can move files to or from a remote host through n8n SSH node "${n.name}"`
            : `n8n SSH node "${n.name}" uploads or downloads files on a remote host`,
          severity: viaAgent ? "HIGH" : own ? "INFO" : "MEDIUM",
          confidence: "high",
          ...(own ? { method: "manual_review" as const } : {}),
          detail: own
            ? "The node uses an SSH login to read or write files on another machine. Only a manual run or a schedule starts it and every value it uses comes from the workflow itself (dates, files it read or wrote), so no outside input chooses the path or content today. Keep it out of workflows that outside input can start."
            : "The node uses an SSH login to read or write files on another machine. If the path or content comes from workflow input, it can overwrite or leak files there.",
          evidence: [nodeEvidence(n, `${n.type} resource: file`, ["parameters", "resource"])],
        });
      } else if (N8N_TYPES.executeCommand.test(n.type) || N8N_TYPES.ssh.test(n.type)) {
        const kind = N8N_TYPES.ssh.test(n.type) ? "SSH" : "Execute Command";
        if (!viaAgent && credentialExport(n)) {
          // "n8n export:credentials --decrypted": every stored login in plain text, whoever starts
          // it (blind labels, 10 Dec 2026: reported only as injection, the real risk unnamed).
          out.push({
            title: `n8n ${kind} node "${n.name}" exports every n8n credential decrypted, in plain text`,
            severity: "HIGH",
            confidence: "high",
            detail: `The command runs "n8n export:credentials --decrypted": n8n writes all stored credentials (API keys, OAuth tokens, passwords) unencrypted${kind === "SSH" ? " on the remote host" : " on the n8n host"}. Anyone who can read that file, its backups or the place it is copied to has every login. Export without --decrypted (the backup then needs the instance's encryption key to restore), or encrypt the file before it leaves the host.`,
            evidence: [
              nodeEvidence(n, "command runs n8n export:credentials --decrypted", ["parameters"]),
            ],
          });
          continue;
        }
        // Only a command that takes run data (fetched rows, form fields, an earlier command's
        // output; settings typed into a Set node are not run data) can be steered. A fixed one
        // ("which sshpass", "df -h") is the workflow's own job whatever starts it: outside callers
        // can only make it run, which NIV-016 reports at the trigger (blind labels, 10 Dec 2026:
        // round 1, 0 of 6 such findings after a manual or schedule trigger were real; round 2, 0 of
        // 2 after other triggers). Started only by a person, a clock or an instance event, a
        // command that takes run data is MEDIUM: no outside input reaches it today.
        const internal = !viaAgent && onlyInternalStarts(wf, n);
        if (!viaAgent && !commandReadsRunData(n, byName)) continue;
        // Started only by a person or a clock, with nothing before it that brings data in (the
        // workflow's own settings in Code / Set nodes, file listings, earlier commands): the
        // command takes only the deployer's own values (blind labels, 10 Dec 2026, round 3: a temp
        // folder cleanup after a manual restore). Data fetched on the way (HTTP, a mailbox, a
        // sheet, a sub-workflow) still counts.
        const fedBy = internal ? nonLocalInput(wf, n) : undefined;
        if (internal && fedBy === undefined) continue;
        // Started by a person or a clock, but data comes in on the way (a poll of a chat API, a
        // download): say where, as that data's author can steer the command (blind labels, 10 Dec
        // 2026, round 4: a polled channel post inside a command read as "no outside input").
        const fetched = fedBy !== undefined && fedBy !== n.name ? byName.get(fedBy) : undefined;
        out.push({
          title: viaAgent
            ? `AI agent can run shell commands through n8n ${kind} node "${n.name}"`
            : `n8n ${kind} node "${n.name}" runs shell commands on ${kind === "SSH" ? "a remote host" : "the n8n host"}`,
          severity: viaAgent ? "CRITICAL" : internal ? "MEDIUM" : "HIGH",
          confidence: "high",
          detail: viaAgent
            ? "The node is connected to an AI agent as a tool, so the model chooses when and with what input it runs."
            : internal
              ? fetched
                ? `Only manual, scheduled or instance triggers start this workflow, but the command takes run data that comes after "${fetched.name}" (${fetched.type.split(".").pop()}), which brings data in from outside the host: whoever can write that data (a message, a page, a file) can inject commands. Quote or validate the values before they reach the command.`
                : "Only manual, scheduled or instance triggers start this workflow, so no outside input reaches the command today. It still runs with the host's privileges: keep it out of workflows that outside input can start."
              : "If any part of the command comes from workflow input (webhook body, email, AI output), an attacker can inject commands.",
          evidence: [nodeEvidence(n, n.type, ["type"])],
        });
      } else if (N8N_TYPES.code.test(n.type)) {
        const { code, python } = codeOf(n);
        const clean = code ? stripComments(code, python) : "";
        const match = code ? (python ? RISKY_PY_RE : RISKY_CODE_RE).exec(clean) : null;
        // Reading a setting from the environment ($env.API_BASE, process.env.IG_USER_ID) in the
        // workflow's own code is how n8n passes configuration and keys; nothing outside chooses
        // what is read or what runs (blind labels, 10 Dec 2026). Still reported: a read by computed
        // name or of the whole environment, any other risky call, and the code of an AI tool.
        if (match && !(!python && !viaAgent && settingsReadsOnly(clean))) {
          // Nothing from outside can steer the code: the only risky call builds code from fixed
          // text (new Function("return this")), or only a person or a clock starts it, nothing on
          // the way nor the code itself fetches data, and it runs no commands or run-time code
          // (fs, os, settings). The code is the deployer's own job: LOW (blind labels, 10 Dec 2026,
          // round 4: fs in a schedule-only Code node). child_process, os.system or eval on data
          // stay HIGH: the seeded recall cases expect it.
          const fixedCode = !python && literalDynamicCodeOnly(clean);
          const runsCommands = python
            ? PY_EXEC_RE.test(clean)
            : EXEC_CODE_RE.test(clean.replace(LITERAL_DYNAMIC_RE, " "));
          const ownOnly =
            !viaAgent &&
            (fixedCode ||
              (!runsCommands &&
                (python || !CODE_OWN_FETCH_RE.test(clean)) &&
                onlyInternalStarts(wf, n) &&
                localInputsOnly(wf, n)));
          // Round 7: eval of arithmetic only: its argument was cut to digits and operators by a
          // strict whitelist first (a calculator), so no outside text can become code.
          if (!python && sanitisedEvalOnly(clean)) {
            out.push({
              title: `n8n Code node "${n.name}" evaluates arithmetic with eval()`,
              severity: "INFO",
              confidence: "medium",
              method: "manual_review",
              detail:
                "The code passes eval() only a value that a whitelist reduced to digits and arithmetic operators first, so whatever the input says, only a calculation runs. Keep the whitelist that strict; a math parser (such as mathjs's evaluate) avoids eval altogether.",
              evidence: [
                nodeEvidence(n, `code contains "${match[0].slice(0, 60)}"`, ["parameters"]),
              ],
            });
            continue;
          }
          // Round 6: fs only writes a report or log to a fixed or configured path.
          if (!python && !viaAgent && fsReportWritesOnly(clean)) {
            out.push({
              title: `n8n Code node "${n.name}" writes files with the fs module`,
              severity: "INFO",
              confidence: "medium",
              method: "manual_review",
              detail:
                "The code uses fs only to write or append to files (a report, a log) at a fixed or configured path; nothing from the run chooses where the file goes, and it reads, deletes or runs nothing. Run data can at most change what the file says. Keep the path out of reach of workflow input.",
              evidence: [
                nodeEvidence(n, `code contains "${match[0].slice(0, 60)}"`, ["parameters"]),
              ],
            });
            continue;
          }
          out.push({
            title: `n8n Code node "${n.name}" uses ${match[1] ? `the ${match[1]} module` : match[0].trim()}`,
            severity: viaAgent ? "CRITICAL" : ownOnly ? "LOW" : "HIGH",
            confidence: "medium",
            method: "heuristic",
            detail: `Code nodes run with the n8n process's privileges. Access to ${match[1] ?? "environment variables / dynamic code"} can expose instance secrets or execute commands${viaAgent ? ", and this node is an AI agent tool" : ""}.${ownOnly ? (fixedCode ? " The code it builds is fixed text, so nothing from the run is executed." : " No outside input reaches this code today: only a manual run or a schedule starts it and nothing on the way fetches data. Keep it out of workflows that outside input can start.") : ""}`,
            evidence: [nodeEvidence(n, `code contains "${match[0].slice(0, 60)}"`, ["parameters"])],
          });
        }
      }
    }
  }
  return out;
}

/**
 * NIV-015 through a sub-workflow: an Execute Workflow node that outside input reaches, or a
 * workflow tool of an AI agent, starts a workflow of the scan that runs Execute Command or SSH.
 * An approval on the way (in the caller or the sub-workflow) reviews the call; calls from a
 * workflow that is itself only called (Execute Workflow Trigger) are reported at its own callers.
 */
function subWorkflowCommands(wf: N8nWorkflow, sub: () => SubWorkflowResolver): RawFinding[] {
  const callers = activeNodes(wf).filter(isSubWorkflowCaller);
  if (!callers.length) return [];
  const out: RawFinding[] = [];
  const byName = new Map(activeNodes(wf).map((n) => [n.name, n]));
  let reach: { labels: Map<string, number[]> } | undefined;
  const starts = triggerNodes(wf).filter(
    (t) => !INTERNAL_TRIGGER_RE.test(t.type) && !/\.executeWorkflowTrigger$/.test(t.type),
  );
  const reachOf = () =>
    (reach ??= reachLabels(
      wf,
      starts.map((t) => [t.name]),
      new Set(
        activeNodes(wf)
          .filter((n) => isApprovalNode(n) && !isAgentTool(wf, n))
          .map((n) => n.name),
      ),
      1,
    ));
  for (const c of callers) {
    const hit = sub().effects(c)?.command;
    if (!hit) continue;
    const files = N8N_TYPES.ssh.test(hit.node.type) && hit.node.parameters.resource === "file";
    const kind = N8N_TYPES.ssh.test(hit.node.type) ? "SSH" : "Execute Command";
    const chain = chainText(c, hit);
    const what = `${hit.node.type}${hit.asTool ? " (AI tool in the sub-workflow)" : ""}`;
    if (isAgentTool(wf, c)) {
      // Wrapped in a human-in-the-loop tool only: every call waits for a person.
      const hosts = (wf.connections[c.name]?.ai_tool ?? []).map((h) => byName.get(h));
      if (!hosts.some((h) => h !== undefined && !isApprovalNode(h))) continue;
      out.push({
        title: files
          ? `AI agent can move files to or from a remote host through sub-workflow tool "${c.name}" (SSH node "${hit.node.name}")`
          : `AI agent can run shell commands through sub-workflow tool "${c.name}" (${kind} node "${hit.node.name}")`,
        severity: files ? "HIGH" : "CRITICAL",
        confidence: "high",
        detail: `"${c.name}" is connected to an AI agent as a tool and runs ${chain}, so the model chooses when it runs and with what input.${loginText(hit.node)}`,
        evidence: chainEvidence(c, hit, what),
      });
      continue;
    }
    const label = reachOf().labels.get(c.name)?.[0];
    if (label === undefined) continue;
    const t = starts[label]!;
    out.push({
      title: files
        ? `Trigger "${t.name}" reaches SSH node "${hit.node.name}" (file transfer) through sub-workflow call "${c.name}"`
        : `Trigger "${t.name}" reaches ${kind} node "${hit.node.name}" through sub-workflow call "${c.name}"`,
      severity: files ? "MEDIUM" : "HIGH",
      confidence: "high",
      detail: `Outside input from "${t.name}" reaches ${chain}, with no approval step on the way. If any part of the ${files ? "path or content" : "command"} comes from that input, an attacker can ${files ? "overwrite or leak files on the remote host" : "inject commands"}.${loginText(hit.node)}`,
      evidence: chainEvidence(c, hit, what),
    });
  }
  return out;
}

// NIV-016 ---------------------------------------------------------------------
/** Words that name a shared secret in a link or request: ?token=…, &key=…, X-Signature, HMAC. */
const REQUEST_SECRET_RE = /token|signature|\bsig\b|hmac|secret|nonce|\bkey\b|_key\b|apikey/i;
/** Nodes that test something and route on it, or Code that can throw or return a verdict. */
const CHECK_TYPE_RE = /\.(if|filter|switch|code|function|functionItem|crypto)$/i;
/** At most this many nodes are looked at after a webhook for its own check of a secret. */
const MAX_CHECK_STEPS = 8;

/**
 * Does the webhook check a secret in the request itself before anything acts? A link sent by email
 * cannot carry a header, so such workflows put a per-recipient token in the query and compare it in
 * the first steps (a Code node, an IF, a Crypto HMAC). The check must read the request's query or
 * headers, name a secret and compare, and only nodes that change nothing may come before it (blind
 * labels, 10 Dec 2026, round 2: emailed status and decision links that validate a token).
 */
function checksRequestSecret(
  wf: N8nWorkflow,
  hook: N8nNode,
  byName: Map<string, N8nNode>,
): boolean {
  const seen = new Set<string>();
  const queue = successTargets(wf, hook, hook.name);
  while (queue.length && seen.size < MAX_CHECK_STEPS) {
    const x = queue.shift()!;
    const n = byName.get(x);
    if (!n || seen.has(x)) continue;
    seen.add(x);
    if (CHECK_TYPE_RE.test(n.type)) {
      const text = JSON.stringify(n.parameters);
      if (
        /\.(query|headers)\b/.test(text) &&
        REQUEST_SECRET_RE.test(text) &&
        /[!=]==?|"(equals|notEquals)"|timingSafeEqual/.test(text)
      )
        return true;
    }
    if (sideEffect(n, false) !== null) return false;
    queue.push(...successTargets(wf, n, x));
  }
  return false;
}

/**
 * Does a public form lead to something that matters if a stranger fills it in? A sign-up or
 * application form is public by design; storing the answers and notifying the owner is what it is
 * for (blind labels, 10 Dec 2026, round 2: 2 of 2 such forms not real). It matters when the route
 * reaches a model with tools, a command or code that can reach the host, a sub-workflow, a message
 * or post whose recipient comes from the run (the form's own email field), a request to a host
 * from the run, a SQL query built from the input, a delete or a payment, or when it runs a model
 * or a logged-in API and shows the result to whoever filled it in.
 */
function formReachesConsequence(
  wf: N8nWorkflow,
  form: N8nNode,
  byName: Map<string, N8nNode>,
  powerful: (n: N8nNode) => boolean,
): boolean {
  // A form that works as a service: it runs the deployer's paid model or logged-in API and shows
  // the result to whoever filled it in (a public resume ranker: both reviewers true).
  let spends = false;
  let shows = false;
  const fields = formFields(form);
  // Only dropdowns, dates, numbers and an email: the filler picks from what the form offers and
  // cannot write the model's input (blind labels, 10 Dec 2026, round 3: a deals form).
  const freeText = fields === undefined || fields.some((f) => FREE_TEXT_FIELD_RE.test(f.type));
  // A message to the address the filler gave about themselves is the form's confirmation to that
  // person (round 3: a warranty registration SMS, a deals email). A form that asks for someone
  // else's address ("Friend's email", "Recipient") relays to strangers and still counts.
  // Only a field the filler types counts: a dropdown named "Email Style" holds no address. The
  // message must also go to that field, not to addresses the flow found (scraped leads).
  const contact = (fields ?? []).filter(
    (f) =>
      f.type === "email" || (FREE_TEXT_FIELD_RE.test(f.type) && CONTACT_LABEL_RE.test(f.label)),
  );
  const ownContact =
    contact.length > 0 && !(fields ?? []).some((f) => OTHER_PERSON_LABEL_RE.test(f.label));
  const labels = contact.map((f) => f.label);
  // A Code or Set node that copies the contact field under a new key (phone: form['Phone']).
  const copiesContact = (x: string) => {
    const c = byName.get(x);
    if (!c || !(N8N_TYPES.code.test(c.type) || c.type === "n8n-nodes-base.set")) return false;
    const text = JSON.stringify(c.parameters);
    // It reads the form: by name, or as the node right after it.
    if (!text.includes(form.name) && !mainSources(wf, x).includes(form.name)) return false;
    return labels.some((l) => l.length > 1 && text.includes(l));
  };
  const toFiller = (n: N8nNode) =>
    addressReads(n, [form.name, ...labels], (x) => x === form.name || copiesContact(x)) ||
    addressReads(n, [], copiesContact, mainSources(wf, n.name));
  const reach = reachableMain(wf, [form.name]);
  // A message a model wrote from the filler's free text is theirs to steer: to an address they
  // typed, it relays their words through the deployer's account (a volunteer form's AI-written
  // confirmation), so it counts again.
  let aiWritten: Set<string> | undefined;
  // A message that carries the filler's own free text (their "Message", a link) relays it.
  const carried = (fields ?? []).filter(
    (f) =>
      FREE_TEXT_FIELD_RE.test(f.type) && f.label.length > 1 && !IDENTITY_LABEL_RE.test(f.label),
  );
  const steered = (n: N8nNode) =>
    carriesFields(n, carried) ||
    (freeText &&
      (aiWritten ??= downstreamOf(
        wf,
        [...reach].filter((x) => {
          const t = byName.get(x)?.type ?? "";
          return LLM_TEXT_RE.test(t) || N8N_TYPES.agent.test(t);
        }),
      )).has(n.name));
  for (const x of reach) {
    const n = byName.get(x);
    if (!n || n === form) continue;
    if (
      LLM_TEXT_RE.test(n.type) ||
      N8N_TYPES.agent.test(n.type) ||
      (N8N_TYPES.httpRequest.test(n.type) && n.credentialTypes.length > 0)
    )
      spends = true;
    if (SHOWS_RESULT_RE.test(n.type)) shows = true;
    if (spends && shows && freeText) return true;
    // An agent counts through its tools: one without tools only writes text (NIV-019 follows that
    // text to where it is sent).
    if (agentTools(wf, n).length > 0 || isSubWorkflowCaller(n)) return true;
    if (powerful(n) && !N8N_TYPES.agent.test(n.type)) return true;
    const e = sideEffect(n, false);
    if (e === "destructive" || e === "money" || e === "runs code" || e === "unknown") return true;
    // A community node has no impact table: its fixed operation name says when it deletes or
    // pays (a public "Delete Document" form wired to Qdrant "deletePoints").
    if (
      !/^(n8n-nodes-base|@n8n\/n8n-nodes-langchain)\./.test(n.type) &&
      typeof n.parameters.operation === "string" &&
      /^(destructive|money)$/.test(String(mcpToolEffect(n.parameters.operation)))
    )
      return true;
    if (
      e === "sends" &&
      (PUBLISH_TYPE_RE.test(n.type) ||
        ((!ownContact || !toFiller(n) || steered(n)) && addressFromRun(n, byName)))
    )
      return true;
    if (N8N_TYPES.httpRequest.test(n.type) && dynamicHost(n.parameters.url)) return true;
    if (
      SQL_NODE_RE.test(n.type) &&
      typeof n.parameters.query === "string" &&
      n.parameters.query.startsWith("=")
    )
      return true;
  }
  return false;
}

/**
 * Round 5: a node that matters if a stranger can start the route it is on: a model or agent, a
 * command or code that reaches out, a sub-workflow, a node that signs in with a stored credential
 * (it could return or change private data), a write, send, delete or payment, a request to a host
 * from the run or with a credential, a query, a file on the host, or a community node. A route
 * without one (a converter, a feed responder) only computes on what it is sent and public data.
 * Triggers themselves are not judged.
 */
function mattersOnOpenRoute(
  wf: N8nWorkflow,
  n: N8nNode,
  powerful: (n: N8nNode) => boolean,
): boolean {
  if (OPEN_TRIGGER_TYPE_RE.test(n.type)) return false;
  if (LLM_TEXT_RE.test(n.type) || N8N_TYPES.agent.test(n.type) || /langchain/.test(n.type))
    return true;
  if (agentTools(wf, n).length > 0 || isSubWorkflowCaller(n) || powerful(n)) return true;
  if (n.credentialTypes.length > 0) return true;
  if (!/^(n8n-nodes-base|@n8n\/n8n-nodes-langchain)\./.test(n.type)) return true;
  if (sideEffect(n, false) !== null) return true;
  if (N8N_TYPES.code.test(n.type)) {
    // Python is not read here: any of it counts. A comment that names a module does not.
    const { code, python } = codeOf(n);
    if (python || code === undefined || CODE_REACH_RE.test(stripComments(code, false))) return true;
  }
  if (
    N8N_TYPES.httpRequest.test(n.type) &&
    (dynamicHost(n.parameters.url) ||
      n8nSendsCredential(n, fixedUrl(n)) ||
      namesKeyParameter(n) ||
      MODEL_API_HOST_RE.test((fixedUrl(n) ?? expressionUrl(n))?.hostname ?? ""))
  )
    return true;
  // The n8n node drives this instance's own API (workflows, executions, credentials list).
  if (n.type === "n8n-nodes-base.n8n") return true;
  // Any other built-in node that talks to a service or a store (Airtable, Sheets, Calendar,
  // Redis, Data Tables) reads or writes an account even when the shared export dropped its
  // login: only the nodes that work on the items themselves leave the route harmless (corpus
  // self-check, round 5).
  if (n.type.startsWith("n8n-nodes-base.") && !ITEM_ONLY_NODE_RE.test(n.type)) return true;
  // Files on the n8n host: a stranger could read or overwrite them through the route.
  return SQL_NODE_RE.test(n.type) || LOCAL_FILE_TYPE_RE.test(n.type);
}
/** Paid model APIs: a call there spends an account and carries the stranger's text into a prompt,
 *  even when the exported template has had its key header taken out. */
const MODEL_API_HOST_RE =
  /^(api\.openai\.com|api\.anthropic\.com|generativelanguage\.googleapis\.com|openrouter\.ai|api\.groq\.com|api\.mistral\.ai|api\.perplexity\.ai|api\.deepseek\.com|api\.x\.ai|api\.cohere\.(ai|com)|api\.together\.xyz|api\.fireworks\.ai|[a-z0-9-]+\.openai\.azure\.com)$/i;
/**
 * An HTTP node with a key parameter (header, query) even when the template left a stand-in value
 * ("apiId: YOUR_API_KEY"): once filled in, every stranger's request spends that account.
 */
function namesKeyParameter(n: N8nNode): boolean {
  const auth = n.parameters.authentication;
  if (typeof auth === "string" && auth !== "" && auth !== "none") return true;
  if (/your[-_ ]?(api[-_ ]?)?(key|token|secret)/i.test(textOf(n.parameters.url ?? ""))) return true;
  for (const key of [
    "headerParameters",
    "queryParameters",
    "headerParametersUi",
    "queryParametersUi",
  ]) {
    const block = n.parameters[key];
    const list = isRecord(block) ? (block.parameters ?? block.parameter) : undefined;
    if (!Array.isArray(list)) continue;
    for (const p of list)
      if (
        isRecord(p) &&
        typeof p.name === "string" &&
        typeof p.value === "string" &&
        p.value.trim() !== "" &&
        (N8N_CREDENTIAL_PARAM_RE.test(p.name) ||
          /your[-_ ]?(api[-_ ]?)?(key|token|secret)/i.test(p.value))
      )
        return true;
  }
  return false;
}

/** Built-in nodes that only reshape, route, compute on or answer with the items they receive. */
const ITEM_ONLY_NODE_RE =
  /^n8n-nodes-base\.(set|code|if|switch|merge|noOp|aggregate|splitOut|filter|limit|sort|splitInBatches|respondToWebhook|html|xml|crypto|wait|stopAndError|dateTime|markdown|renameKeys|itemLists|removeDuplicates|summarize|extractFromFile|convertToFile|compareDatasets|httpRequest|jwt|compression|moveBinaryData|n8nTrainingCustomerDatastore|stickyNote|form)$/;
const OPEN_TRIGGER_TYPE_RE =
  /^(n8n-nodes-base\.(webhook|formTrigger)|@n8n\/n8n-nodes-langchain\.chatTrigger)$/;
const LOCAL_FILE_TYPE_RE =
  /^n8n-nodes-base\.(readWriteFile|readBinaryFile|readBinaryFiles|writeBinaryFile|localFileTrigger|ftp|ssh)$/;

/** Does the text of a message (body, subject) read one of these form fields by its label? */
function carriesFields(n: N8nNode, fields: { label: string }[]): boolean {
  if (!fields.length) return false;
  let found = false;
  walkStrings(n.parameters, [], (v, path) => {
    if (found || !v.startsWith("=")) return;
    if (!path.some((k) => typeof k === "string" && MESSAGE_KEY_RE.test(k))) return;
    const parts = expressionParts(v);
    found = fields.some((f) => parts.some((e) => e.includes(f.label)));
  });
  return found;
}

/** Form field types the filler types or uploads freely (a hidden field is set from the link). */
const FREE_TEXT_FIELD_RE = /^(text|textarea|file|password|hiddenField|)$/;
const CONTACT_LABEL_RE = /e-?mail|phone|mobile|whats\s?app|telegram/i;
const OTHER_PERSON_LABEL_RE =
  /friend|recipient|referr|colleague|someone|invite|guest|their|send\s*to|forward|manager|boss|client|customer|candidate|employee|hire/i;
/** Free-text fields that only say who the filler is (a name, an id, a place). */
const IDENTITY_LABEL_RE = /name|e-?mail|phone|mobile|company|city|country|\bid\b|number|date/i;

/**
 * The fields of a Form Trigger: type ("" for the default text field) and label. undefined when
 * the form is defined some other way (JSON, an expression): what it asks is unknown.
 */
function formFields(form: N8nNode): { type: string; label: string }[] | undefined {
  const p = form.parameters;
  if (p.defineForm !== undefined && p.defineForm !== "fields") return undefined;
  const values = isRecord(p.formFields) ? p.formFields.values : undefined;
  if (!Array.isArray(values)) return undefined;
  return values.map((v) => ({
    type: isRecord(v) && typeof v.fieldType === "string" ? v.fieldType : "",
    label: isRecord(v) ? textOf(v.fieldLabel ?? v.fieldName ?? "") : "",
  }));
}

/** Nodes that show the run's result to the person who filled in the form or called the hook. */
const SHOWS_RESULT_RE = /^n8n-nodes-base\.(form|respondToWebhook)$/;

/**
 * Some address of a message is an expression naming one of `names` (a node or a field), reading a
 * node `node` accepts, or reading $json from such a node among `inputs`.
 */
function addressReads(
  n: N8nNode,
  names: string[],
  node: (name: string) => boolean,
  inputs: readonly string[] = [],
): boolean {
  let found = false;
  walkStrings(n.parameters, [], (v, path, key) => {
    if (found || !v.startsWith("=") || /^(mode|cachedResult\w*|__regex)$/.test(key)) return;
    if (!path.some((y) => typeof y === "string" && ADDRESS_KEY_RE.test(y))) return;
    const parts = expressionParts(v);
    found =
      names.some((x) => x.length > 1 && parts.some((e) => e.includes(x))) ||
      parts.some((e) => namedSources(e).some(node)) ||
      // $json is the item the node before this one passed on.
      (parts.some((e) => /\$json\b/.test(e)) && inputs.some(node));
  });
  return found;
}

/** Some address of a message (recipient, chat, channel, number) is read from the run's data. */
function addressFromRun(n: N8nNode, byName: ReadonlyMap<string, N8nNode>): boolean {
  let found = false;
  walkStrings(n.parameters, [], (v, path, key) => {
    if (found || /^(mode|cachedResult\w*|__regex)$/.test(key)) return;
    const k = path
      .filter((y): y is string => typeof y === "string")
      .find((y) => ADDRESS_KEY_RE.test(y));
    if (k !== undefined && readsRunData(v, byName)) found = true;
  });
  return found;
}

export function n8nUnauthenticatedTriggers(docs: ParsedDocument[]): RawFinding[] {
  const out: RawFinding[] = [];
  const workflows = all(docs);
  const sub = subWorkflows(workflows);
  for (const wf of workflows) {
    const nodes = activeNodes(wf);
    const byName = new Map(nodes.map((n) => [n.name, n]));
    // What this trigger can start: nodes on its routes and the tools of agents on them. A
    // command node or an agent elsewhere in the file (another trigger's flow) does not count.
    const isPowerful = (n: N8nNode) =>
      N8N_TYPES.agent.test(n.type) ||
      N8N_TYPES.executeCommand.test(n.type) ||
      N8N_TYPES.ssh.test(n.type) ||
      // A sub-workflow of the scan that runs a command.
      (isSubWorkflowCaller(n) && sub().effects(n)?.command !== undefined) ||
      (N8N_TYPES.code.test(n.type) &&
        (BASE_RISKY_CODE_RE.test(JSON.stringify(n.parameters)) || builtCode(n)));
    const builtCode = (n: N8nNode) => {
      const { code, python } = codeOf(n);
      return !python && code !== undefined && BUILT_CODE_RE.test(stripComments(code, false));
    };
    // Names whose main route meets such a node: one walk back from all of them (it was a walk
    // forward from every trigger, asking each node on the way for its tools).
    let reachesPowerful: Set<string> | undefined;
    const powerfulFrom = (t: N8nNode) => {
      if (!reachesPowerful) {
        // reachableMain leaves out every name a disabled node has, so those do not count.
        const disabled = new Set(wf.nodes.filter((x) => x.disabled).map((x) => x.name));
        const powerful = [...byName]
          .filter(
            ([name, x]) =>
              !disabled.has(name) &&
              // An agent or any model node with tools attached decides on its own what to call.
              (isPowerful(x) || agentTools(wf, x).length > 0),
          )
          .map(([name]) => name);
        reachesPowerful = reachingMain(wf, powerful);
      }
      return reachesPowerful.has(t.name);
    };
    // Round 5: names whose main route meets a node that matters to a stranger (one walk back).
    let reachesMatter: Set<string> | undefined;
    const harmlessFrom = (t: N8nNode) => {
      if (!reachesMatter) {
        const disabled = new Set(wf.nodes.filter((x) => x.disabled).map((x) => x.name));
        reachesMatter = reachingMain(
          wf,
          [...byName]
            .filter(([name, x]) => !disabled.has(name) && mattersOnOpenRoute(wf, x, isPowerful))
            .map(([name]) => name),
        );
      }
      return !reachesMatter.has(t.name);
    };
    for (const n of nodes) {
      const powerful =
        N8N_TYPES.webhook.test(n.type) ||
        N8N_TYPES.chatTrigger.test(n.type) ||
        N8N_TYPES.formTrigger.test(n.type)
          ? powerfulFrom(n)
          : false;
      const auth = n.parameters.authentication;
      const noAuth = auth === undefined || auth === "none" || auth === "";
      if (N8N_TYPES.webhook.test(n.type) && noAuth && !checksRequestSecret(wf, n, byName)) {
        const harmless = !powerful && harmlessFrom(n);
        out.push({
          title: `n8n webhook "${n.name}" accepts unauthenticated requests`,
          severity: powerful ? "HIGH" : harmless ? "INFO" : "MEDIUM",
          confidence: "high",
          ...(harmless ? { method: "manual_review" as const } : {}),
          detail: powerful
            ? "Anyone who learns the webhook URL can trigger a workflow that contains an AI agent or code/command execution."
            : harmless
              ? "Anyone who learns the webhook URL can trigger the workflow, but its route uses no model, no stored credential and no file, and writes or sends nothing: it only works on what the caller sends and public data, and answers. Add authentication if that changes."
              : "Anyone who learns the webhook URL can trigger the workflow.",
          evidence: [
            nodeEvidence(
              n,
              `authentication: ${auth === undefined ? "(not set)" : JSON.stringify(auth)}`,
              ["parameters"],
            ),
          ],
        });
      }
      if (
        (N8N_TYPES.chatTrigger.test(n.type) && n.parameters.public === true) ||
        (N8N_TYPES.formTrigger.test(n.type) && noAuth)
      ) {
        if (N8N_TYPES.chatTrigger.test(n.type) && !noAuth) continue;
        if (
          N8N_TYPES.formTrigger.test(n.type) &&
          !formReachesConsequence(wf, n, byName, isPowerful)
        )
          continue;
        const harmless = !powerful && harmlessFrom(n);
        out.push({
          title: `n8n ${N8N_TYPES.chatTrigger.test(n.type) ? "chat" : "form"} trigger "${n.name}" is public without authentication`,
          severity: powerful ? "HIGH" : harmless ? "INFO" : "MEDIUM",
          confidence: "high",
          ...(harmless ? { method: "manual_review" as const } : {}),
          detail: harmless
            ? "Anyone can submit this public trigger, but its route uses no model, no stored credential and no file, and writes or sends nothing: it only works on what is submitted and public data, and answers."
            : "Public chat and form triggers expose the workflow (and any AI agent behind it) to arbitrary internet input — a direct prompt-injection entry point.",
          evidence: [nodeEvidence(n, "public: true, authentication: none", ["parameters"])],
        });
      }
      // MCP Server Trigger: any MCP client that reaches the URL can list and call its tools.
      if (N8N_TYPES.mcpTrigger.test(n.type) && noAuth) {
        const tools = agentTools(wf, n);
        const acts = tools.some((t) => {
          const e = sideEffect(t, true);
          return e !== null && e !== "unknown";
        });
        // Read-only tools that use no stored login expose nothing an outsider could not fetch
        // themselves (blind labels, 7 Dec 2026: a demo-API MCP server was not a real issue).
        const spendsAccount = tools.some(
          (t) => t.credentialTypes.length > 0 || sideEffect(t, true) === "unknown",
        );
        // Round 5: read-only lookups against public APIs with no stored login (HTTP GET tools)
        // give a caller nothing they could not fetch themselves: a note. A service tool (Oura,
        // Gong, a sheet) reads an account even when the shared export dropped its login, and a
        // sub-workflow tool may do anything: those stay LOW (corpus self-check).
        // A sign-in setting or key parameter whose stored login the export dropped
        // ("authentication: genericCredentialType", "api_key", "YOUR_API_KEY") is an account too.
        const publicOnly = tools.every(
          (t) => PUBLIC_LOOKUP_TOOL_RE.test(t.type) && !namesKeyParameter(t),
        );
        out.push({
          title: `n8n MCP Server Trigger "${n.name}" accepts connections without authentication`,
          severity: acts ? "HIGH" : spendsAccount ? "MEDIUM" : publicOnly ? "INFO" : "LOW",
          ...(acts || spendsAccount || !publicOnly ? {} : { method: "manual_review" as const }),
          confidence: "high",
          detail: `Anyone who learns the MCP URL can connect and call its ${tools.length} tool(s)${acts ? ", including tools that change things" : ""}. Set Authentication to Bearer or Header auth on the trigger.`,
          evidence: [
            nodeEvidence(
              n,
              `authentication: ${auth === undefined ? "(not set)" : JSON.stringify(auth)}`,
              ["parameters"],
            ),
          ],
        });
      }
    }
  }
  return out;
}

/** Tools that look up public data with no account: HTTP calls and a few keyless public sources. */
const PUBLIC_LOOKUP_TOOL_RE =
  /^(n8n-nodes-base\.(httpRequestTool|hackerNewsTool|coinGeckoTool)|@n8n\/n8n-nodes-langchain\.(toolHttpRequest|toolWikipedia|toolCalculator|toolThink))$/;

// NIV-017 ---------------------------------------------------------------------
/** Code that can reach outside the n8n sandbox: HTTP helpers, fetch, modules, environment. */
const CODE_REACH_RE =
  /helpers\.(httpRequest|request|httpRequestWithAuthentication)|\bfetch\s*\(|\brequire\s*\(|\$env\b|process\.env|child_process/;

/**
 * What a node does outside the workflow. Operations of built-in nodes come from n8n's own node
 * descriptions (operationImpact); the rest are classified by type. null = only reads.
 * "unknown" = a tool we cannot classify (community node, expression-chosen operation).
 */
/** A send-and-wait node whose recipient the model fills in ($fromAI): a message tool, not an approval. */
function aiAddressed(n: N8nNode): boolean {
  const p = JSON.stringify(n.parameters);
  return (
    /"(sendTo|to|toEmail|email|chatId|channelId|user|recipient)[^"]*":\s*"[^"]*\$fromAI/i.test(p) ||
    /"(sendTo|to|toEmail|chatId|recipient)":\s*"=\{\{\s*\$fromAI/i.test(p)
  );
}

function sideEffect(n: N8nNode, asTool: boolean): Effect | null {
  if (isApprovalNode(n)) return asTool && aiAddressed(n) ? "sends" : null;
  const known = operationImpact(n);
  // A post saved as a draft (WordPress status "draft", Ghost "draft", Medium "draft") waits for
  // someone to publish it: a write, not a publication (blind labels, 10 Dec 2026, round 2).
  if (known === "sends" && savesDraft(n)) return "writes";
  // An email draft waits in the mailbox until a person sends it (blind labels, 10 Dec 2026,
  // round 3: a Gmail "create draft" tool). Deleting drafts still counts.
  if (known === "writes" && mailDraft(n)) return null;
  // A lookup that n8n's description lists among writes: autocomplete and enrichment only return
  // data about a name, domain or email (round 3: Clearbit "autocomplete").
  if (known === "writes" && (LOOKUP_OP_RE.test(operationOf(n)) || PURE_TYPE_RE.test(n.type)))
    return null;
  // Round 6: Jina deep research runs a search and writes a report back to the caller; it changes
  // nothing anywhere (n8n's description files it under writes because it is a POST).
  if (known === "writes" && /^n8n-nodes-base\.jinaAi(Tool)?$/.test(n.type)) return null;
  if (known !== undefined) return known;
  const t = n.type;
  const p = n.parameters;
  // Round 6: retrieval from a knowledge base: a Pinecone Assistant tool (chat or context over the
  // assistant's files) or a vector store used as a tool in retrieve mode.
  if (
    asTool &&
    RETRIEVAL_TOOL_TYPE_RE.test(t) &&
    !/upload|delete|insert|update|upsert/i.test(textOf(p.operation))
  )
    return null;
  if (asTool && /vectorStore/i.test(t) && /^(retrieve-as-tool|retrieve|load)$/.test(textOf(p.mode)))
    return null;
  if (N8N_TYPES.executeCommand.test(t) || N8N_TYPES.ssh.test(t)) return "runs code";
  if (N8N_TYPES.httpRequest.test(t)) {
    const m = textOf(p.method ?? p.requestMethod ?? "GET").toUpperCase();
    if (m.startsWith("=")) return asTool ? "unknown" : null;
    // A GET to an RPC-style method that acts (Telegram ".../sendMessage?text=…") does what its name
    // says. Only as a tool, where the model fills the query.
    if (!["POST", "PUT", "PATCH", "DELETE"].includes(m)) return asTool ? urlPathActs(p.url) : null;
    // A POST to a fixed search/query endpoint ("google.serper.dev/search") only reads
    // (blind labels, 7 Dec 2026).
    if (m === "POST" && urlPathReads(p.url)) return null;
    if (asTool && m === "POST" && describedAsRead(p.toolDescription)) return null;
    // A POST to a fixed search / answer API whose only model-filled field is the query ("task":
    // $fromAI('…', 'the search query')): it asks a question (blind labels, 10 Dec 2026, round 4).
    if (asTool && m === "POST" && queryOnlyBody(p)) return null;
    // Round 6: a knowledge-base search over POST ("/retrieve", "/recall", "/1/indexes/*/queries")
    // whose body is no database statement.
    if (m === "POST" && retrievalPost(p)) return null;
    return "writes";
  }
  if (N8N_TYPES.code.test(t))
    return asTool && CODE_REACH_RE.test(JSON.stringify(p)) ? "runs code" : null;
  if (N8N_TYPES.mcpClient.test(t)) return asTool ? mcpToolsEffect(p) : null;
  // GraphQL tool: a query the model writes ($fromAI) can be a mutation; a fixed one says itself.
  if (/^n8n-nodes-base\.graphqlTool$/.test(t) && asTool) {
    const q = textOf(p.query).trim();
    if (q.startsWith("=") || q.includes("{{")) return /\$fromAI\s*\(/.test(q) ? "writes" : null;
    return /^mutation\b/.test(q) ? "writes" : null;
  }
  if (/toolWorkflow|workflowTool|executeWorkflow/i.test(t))
    return asTool ? subWorkflowEffect(n) : null;
  if (typeof p.operation === "string" && p.operation.startsWith("="))
    return asTool ? "unknown" : null;
  // Community / unlisted nodes: as a tool, the model can use whatever they do, unless a fixed
  // operation name says it only reads ("google_search").
  if (asTool && !/^(n8n-nodes-base|@n8n\/n8n-nodes-langchain)\./.test(t)) {
    if (SEARCH_TOOL_TYPE_RE.test(t)) return null;
    if (typeof p.operation === "string") {
      const e = mcpToolEffect(p.operation);
      return e === undefined ? "unknown" : e;
    }
    // No operation saved (the package's default, which the file does not say): the tool's name,
    // which is what the model is told it does, or its description, names only a read
    // ("Get_pipeline_fields"; blind labels, 10 Dec 2026, round 2).
    return mcpToolEffect(n.name) === null || describedAsRead(p.toolDescription ?? p.description)
      ? null
      : "unknown";
  }
  return null;
}

/** Operations that look something up although n8n's node description files them under writes. */
const LOOKUP_OP_RE = /^(autocomplete|enrich|suggest)$/i;
/** Nodes that only compute on the item (dates, hashes, markup): none of their operations acts. */
const PURE_TYPE_RE = /^n8n-nodes-base\.(dateTime|crypto|markdown|xml|html|jwt)(Tool)?$/;
/**
 * The operation a built-in node runs: the saved one, or the default of its resource and version
 * (exports leave out parameters equal to their default). "" when unknown.
 */
function operationOf(n: N8nNode): string {
  const op = n.parameters.operation;
  if (typeof op === "string") return op;
  const own = (t: string) => (Object.hasOwn(N8N_OPS, t) ? N8N_OPS[t] : undefined);
  const entries = own(n.type) ?? own(n.type.replace(/Tool$/, ""));
  if (!entries?.length) return "";
  const e =
    (n.typeVersion !== undefined && entries.find((x) => x.v.includes(n.typeVersion!))) ||
    entries[entries.length - 1]!;
  const r = typeof n.parameters.resource === "string" ? n.parameters.resource : (e.r ?? "");
  const d = Object.hasOwn(e.d, r) ? e.d[r] : Object.hasOwn(e.d, "") ? e.d[""] : undefined;
  return d ?? "";
}
const MAIL_DRAFT_TYPE_RE = /^n8n-nodes-base\.(gmail|microsoftOutlook)(Tool)?$/;
/** A Gmail or Outlook node that creates (not deletes or sends) a draft. */
function mailDraft(n: N8nNode): boolean {
  if (!MAIL_DRAFT_TYPE_RE.test(n.type) || n.parameters.resource !== "draft") return false;
  const op = n.parameters.operation;
  return op === undefined || op === "create";
}

/** Status parameters of publishing nodes, and the values that keep the post unpublished. */
const POST_STATUS_KEY_RE = /^(status|publishStatus|postStatus)$/;
const DRAFT_STATUS_RE = /^(draft|pending|private)$/i;
/**
 * A publishing node (WordPress, Ghost, Medium, …) whose status is fixed to draft, pending review or
 * private: nobody outside sees the post until a person publishes it. Every status parameter must
 * say so; an expression (the status chosen at run time) does not count.
 */
function savesDraft(n: N8nNode): boolean {
  if (!PUBLISH_TYPE_RE.test(n.type.replace(/Tool$/, ""))) return false;
  let draft = false;
  let other = false;
  walkStrings(n.parameters, [], (v, _p, k) => {
    if (!POST_STATUS_KEY_RE.test(k)) return;
    if (DRAFT_STATUS_RE.test(v.trim())) draft = true;
    else other = true;
  });
  return draft && !other;
}

/**
 * The last path segment of a literal URL is a compound name that starts with an acting verb
 * ("sendMessage", "delete_item", "createInvoice"): that verb's effect. One word ("/posts", "/send")
 * is too ambiguous to count, and so is a verb that is also a noun ("bookTicker").
 */
function urlPathActs(url: unknown): Effect | null {
  if (typeof url !== "string" || url.startsWith("=") || url.includes("{{")) return null;
  let path: string;
  try {
    path = new URL(url).pathname;
  } catch {
    return null;
  }
  const last = path.split("/").filter(Boolean).pop() ?? "";
  const words = last
    .replace(/([a-z0-9])([A-Z])/g, "$1 $2")
    .toLowerCase()
    .split(/[^a-z0-9]+/)
    .filter(Boolean);
  if (words.length < 2 || !RPC_VERB.test(words[0]!)) return null;
  // "runStatus", "postCount", "cancelReasons", "send_limits": the verb names what is counted or
  // described, and the method reads it.
  if (NOUN_LIKE_VERB.test(words[0]!) && READ_NOUN.test(words[words.length - 1]!)) return null;
  for (const [re, effect] of MCP_VERB_EFFECT) if (re.test(words[0]!)) return effect;
  return null;
}
/** Verbs that open an RPC method name and are not also nouns ("bookTicker", "postsList"). */
const RPC_VERB =
  /^(send|delete|remove|create|update|publish|pay|transfer|refund|cancel|ban|kick|forward|post|set|edit|upload|insert|execute|run)$/;
/** Verbs that also modify a noun ("run status", "post count"); not update / set / delete. */
const NOUN_LIKE_VERB =
  /^(send|publish|pay|transfer|refund|cancel|ban|kick|forward|post|upload|execute|run)$/;
/** Last words of a method name that only reads something about the verb's object. */
const READ_NOUN =
  /^(status|statuses|state|count|counts|reason|reasons|limit|limits|quota|info|list|log|logs|stats|statistics|summary|details|result|results|preview|options|types|settings|schema|metadata)$/;

/** Community and built-in tools that only retrieve from a knowledge base. */
const RETRIEVAL_TOOL_TYPE_RE = /\.(pineconeAssistantTool|pineconeAssistant)$/;
/** Path words of a retrieval endpoint; "query"/"queries" only when the body is no statement. */
const RETRIEVAL_PATH_RE = /^(retrieve|retrieval|recall|similarity|semantic|knn|nearest)$/;
const STATEMENT_BODY_RE =
  /\b(?:mutation|insert|update|delete|create|merge|drop|alter|upsert|truncate|grant|statement|cypher|sql)\b/i;
function retrievalPost(p: Record<string, unknown>): boolean {
  const url = p.url;
  if (typeof url !== "string" || url.startsWith("=") || url.includes("{{")) return false;
  let path: string;
  try {
    path = new URL(url).pathname;
  } catch {
    return false;
  }
  const words = path
    .toLowerCase()
    .split(/[^a-z]+/)
    .filter(Boolean)
    .slice(-3);
  if (words.some((w) => MCP_VERB_EFFECT.some(([re]) => re.test(w)))) return false;
  // A database, a stored function or an RPC endpoint runs what it is sent ("/functions/v1/query-DB").
  if (/graphql|cypher|sql|\bdb\b|database|\/tx\b|neo4j|\/functions?\/|\brpc\b/i.test(path))
    return false;
  const body = JSON.stringify([p.jsonBody, p.body, p.bodyParameters, p.bodyParametersJson]);
  if (words.some((w) => RETRIEVAL_PATH_RE.test(w))) return !STATEMENT_BODY_RE.test(body);
  return words.some((w) => /^(query|queries)$/.test(w)) && !STATEMENT_BODY_RE.test(body);
}

/** Last path segments of a literal URL say it only reads ("/search", "/v1/query"). */
function urlPathReads(url: unknown): boolean {
  if (typeof url !== "string" || url.startsWith("=") || url.includes("{{")) return false;
  let path: string;
  try {
    path = new URL(url).pathname;
  } catch {
    return false;
  }
  // Not "query": a POSTed SQL / Cypher / GraphQL query can write (labelled neo4j_query case).
  const words = path
    .toLowerCase()
    .split(/[^a-z]+/)
    .filter(Boolean)
    .slice(-3);
  return (
    words.some((w) => POST_READ_PATH.test(w)) &&
    !words.some((w) => MCP_VERB_EFFECT.some(([re]) => re.test(w)))
  );
}
// Model inference endpoints ("/chat/completions", "/embeddings", ":generateContent") return text and
// change nothing (blind labels, 10 Dec 2026: a Perplexity search through chat/completions).
const POST_READ_PATH =
  /^(search|scrape|crawl|extract|lookup|find|serp|map|completions|embeddings|generatecontent|moderations|rerank)$/;

/**
 * The tool description the author gave an HTTP Request tool starts with a read verb and names no
 * acting verb anywhere ("Get weather information for any location"): the POST is a query.
 */
function describedAsRead(text: unknown): boolean {
  if (typeof text !== "string" || text.startsWith("=") || text.length > 600) return false;
  // "Call this tool to get event details …": the verb after the opening is the one that counts.
  const rest = text.replace(TOOL_OPENING_RE, "");
  const first = /^\s*([A-Za-z]+)/.exec(rest)?.[1];
  return first !== undefined && mcpToolEffect(first) === null && mcpToolEffect(rest) === null;
}
/** "Call this tool to", "Use this tool when you need to": how tool descriptions often begin. */
const TOOL_OPENING_RE =
  /^\s*(?:call|use|invoke)\s+(?:this|the)\s+tool\s+(?:to|for|when\s+(?:you\s+)?(?:need|want)\s+to)\s+/i;

/** Body fields that carry the question asked of a search or answer API. */
const QUERY_FIELD_RE =
  /^(q|question|prompt|search|search[-_]?query|search[-_]?term|keywords?|topic)$/i;
/** How a $fromAI() key or description names a search query. */
const QUERY_WORDS_RE =
  /\b(search|question|keywords?|look\s?up)\b|search_?query|\bquery\b(?!\s*(?:string|language|syntax))/i;
/** A query in a query language, or a database: it can write (labelled neo4j_query case). */
const DB_QUERY_RE =
  /\b(sql|db|database|cypher|graphql|gql|mutation|rpc|postgres|postgrest|mysql|supabase|insert|upsert|sparql)\b|query[-_]?db/i;

/**
 * An HTTP Request tool POSTs to a fixed URL whose path and description name no acting verb, and
 * the model fills in only the query: every $fromAI() field is named or described as a search query
 * or question, every other field is fixed text. The request asks something; nothing the model
 * writes is stored or sent on.
 */
function queryOnlyBody(p: Record<string, unknown>): boolean {
  const url = p.url;
  if (typeof url !== "string" || url.startsWith("=") || url.includes("{{")) return false;
  let path: string;
  try {
    path = new URL(url).pathname;
  } catch {
    return false;
  }
  const acts = (text: string) =>
    nameWords(text).some((w) => {
      const e = mcpToolEffect(w);
      return e !== null && e !== undefined;
    });
  if (acts(path) || DB_QUERY_RE.test(url)) return false;
  const description = p.toolDescription ?? p.description;
  if (
    typeof description === "string" &&
    (description.startsWith("=") || acts(description) || DB_QUERY_RE.test(description))
  )
    return false;
  if (p.sendQuery === true || p.sendHeaders === true) {
    // Model-filled headers or query parameters are not covered here.
    if (FROM_AI_RE.test(JSON.stringify([p.queryParameters, p.headerParameters]))) return false;
  }
  const fields: { name: string; value: string }[] = [];
  const block = p.bodyParameters;
  const list = isRecord(block) ? block.parameters : undefined;
  if (Array.isArray(list)) {
    for (const x of list) {
      if (!isRecord(x) || typeof x.name !== "string") return false;
      fields.push({ name: x.name, value: typeof x.value === "string" ? x.value : "" });
    }
  } else if (typeof p.jsonBody === "string") {
    // {"query": "{{ $fromAI('q') }}", "max_results": 5}: one field per key.
    const body = p.jsonBody.replace(/^=/, "");
    for (const m of body.matchAll(/"([^"\n]{1,64})"\s*:\s*("(?:[^"\\\n]|\\.)*"|[^,}\n]*)/g))
      fields.push({ name: m[1]!, value: m[2]! });
    // Every $fromAI in the body sits in some field found above.
    const inFields = fields.reduce((k, f) => k + (f.value.match(/\$fromAI\s*\(/g)?.length ?? 0), 0);
    if ((body.match(/\$fromAI\s*\(/g)?.length ?? 0) !== inFields) return false;
  } else return false;
  let asked = false;
  for (const f of fields) {
    if (FROM_AI_RE.test(f.value)) {
      if (DB_QUERY_RE.test(f.value) || DB_QUERY_RE.test(f.name)) return false;
      if (!QUERY_FIELD_RE.test(f.name) && !QUERY_WORDS_RE.test(f.value)) return false;
      asked = true;
    } else if (READS_ITEM_RE.test(f.value)) return false;
    // A fixed field that names an action ("operation": "delete") makes the request act.
    else if (f.value.length <= 40 && acts(f.value)) return false;
  }
  return asked;
}

/**
 * Community tool nodes of search services, which only run searches and read pages (Tavily, Brave,
 * DuckDuckGo, SerpApi, SearXNG, Exa, Perplexity). Matched on the node name, any package.
 */
const SEARCH_TOOL_TYPE_RE =
  /\.(tavily|braveSearch|duckDuckGo|duckduckgo|serpApi|searXng|searxng|exa|exaSearch|perplexity|geminiSearchTool)Tool$/;

/**
 * A sub-workflow tool runs whatever that workflow does, which the file usually does not show.
 * Its tool name, node name and fixed "operation"/"action" input are the only description:
 * when they name only reads ("getLatestIssues", "Gmail Search"), it reads; a write verb gives
 * that effect; otherwise it stays "calls tools".
 */
function subWorkflowEffect(n: N8nNode): Effect | null {
  const p = n.parameters;
  const inputs =
    isRecord(p.workflowInputs) && isRecord(p.workflowInputs.value) ? p.workflowInputs.value : {};
  const names = [n.name, p.name, inputs.operation, inputs.action].filter(
    (x): x is string => typeof x === "string" && x !== "" && !x.startsWith("="),
  );
  let read = false;
  let worst: Effect | null = null;
  for (const name of names) {
    const e = mcpToolEffect(name);
    // A sub-agent named for its role as an analyst or researcher ("Market_Data_Analyst") returns
    // its findings: no acting verb, only a read role (blind labels, 10 Dec 2026, round 3).
    if (e === undefined && nameWords(name).some((w) => ANALYST_ROLE_RE.test(w))) read = true;
    if (e === null) read = true;
    else if (
      e !== undefined &&
      (worst === null || EFFECT_RANK.indexOf(e) < EFFECT_RANK.indexOf(worst))
    )
      worst = e;
  }
  if (worst) return worst;
  // The description the model reads names only a lookup ("Call this tool to get event details by
  // Instagram URL"): it reads (blind labels, 10 Dec 2026, round 2).
  return read || describedAsRead(p.description ?? p.toolDescription) ? null : "calls tools";
}

/** Words of a tool name or description that act beyond producing a result. */
const BEYOND_WRITE_EFFECTS = new Set<Effect>(["destructive", "money", "sends", "runs code"]);
/** What a report tool produces. */
const REPORT_NOUN_RE =
  /^(report|reports|summary|summaries|digest|overview|analysis|briefing|scorecard|insights?|recommendations?)$/;
/**
 * A sub-workflow tool whose name builds a report or summary ("Generate Client Report",
 * "create_summary") and whose name and description name no send, delete, payment or command.
 */
function reportTool(n: N8nNode): boolean {
  if (!/toolWorkflow|workflowTool/i.test(n.type)) return false;
  const p = n.parameters;
  const names = [n.name, p.name].filter((x): x is string => typeof x === "string");
  if (!names.some((x) => nameWords(x).some((w) => REPORT_NOUN_RE.test(w)))) return false;
  const texts = [...names, p.description, p.toolDescription].filter(
    (x): x is string => typeof x === "string",
  );
  return !texts.some((x) =>
    // "emails it to the client", "sends", "posts": a verb in any person.
    nameWords(x).some((w) =>
      [w, w.replace(/s$/, ""), w.replace(/es$/, "")].some((v) => {
        const e = mcpToolEffect(v);
        return e !== null && e !== undefined && BEYOND_WRITE_EFFECTS.has(e);
      }),
    ),
  );
}

/** Role words of a sub-agent that analyses or researches, as a whole word of the name. */
const ANALYST_ROLE_RE = /^(analyst|analysis|analyzer|analyser|researcher|research)$/;
/** Lower-case words of a snake_case, kebab-case or camelCase name. */
const nameWords = (name: string) =>
  name
    .replace(/([a-z0-9])([A-Z])/g, "$1 $2")
    .toLowerCase()
    .split(/[^a-z0-9]+/)
    .filter(Boolean);

const EFFECT_RANK: Effect[] = [
  "destructive",
  "money",
  "sends",
  "runs code",
  "writes",
  "calls tools",
];

/**
 * An MCP Client tool exposes whatever the server offers, unless it is pinned to named tools
 * ("Tools to include: selected" or a single executeTool name). Then the names tell what it can do:
 * all read verbs -> reads only (blind labels, 7 Dec 2026: a pinned "scrape_as_markdown" tool was
 * reported as unclassifiable).
 */
function mcpToolsEffect(p: Record<string, unknown>): Effect | null {
  const names: string[] = [];
  if (typeof p.toolName === "string" && !p.toolName.startsWith("=")) names.push(p.toolName);
  else if (p.include === "selected" && Array.isArray(p.includeTools))
    names.push(...p.includeTools.filter((x): x is string => typeof x === "string"));
  if (!names.length) return "calls tools";
  let worst: Effect | null = null;
  for (const name of names) {
    // A name of plural nouns only ("conversations_replies", "users") lists that collection.
    const e = pluralNouns(name) ? null : mcpToolEffect(name);
    if (e === undefined) return "calls tools";
    if (e !== null && (worst === null || EFFECT_RANK.indexOf(e) < EFFECT_RANK.indexOf(worst)))
      worst = e;
  }
  return worst;
}

/** Parameters that say where a message goes: chat, channel, address, number, thread, webhook. */
const ADDRESS_KEY_RE =
  /^(chatId|channelId|channel|user|userId|sendTo|to|toEmail|toRecipients|cc|bcc|ccList|bccList|ccRecipients|bccRecipients|email|recipient|recipients|recipientPhoneNumber|phone|phoneNumber|toNumber|guildId|groupId|conversationId|roomId|spaceId|messageId|threadId|replyTo|webhookUri|webhookUrl)$/i;
/**
 * Address keys that name a chat or channel: in run data, the chat the message came from. Not an
 * email message or thread: a reply there goes to whoever sent the email (NIV-019 counts that).
 */
const CHAT_KEY_RE = /^(chatId|channelId|channel|conversationId|roomId|spaceId)$/i;
/** Triggers that start a run on a chat message: the platform sets the chat it came from. */
const MESSAGE_TRIGGER_RE =
  /^n8n-nodes-base\.(telegramTrigger|slackTrigger|discordTrigger|whatsAppTrigger|mattermostTrigger|matrixTrigger|lineTrigger)$/;

/**
 * A send tool that can only answer in the chat the run's message came from: a messaging trigger
 * starts the workflow (no anonymous webhook or form, whose caller could write any chat id), every
 * address part is a chat id read from the run, and the model fills in none of it ($fromAI).
 * Answering the person in the chat they wrote from is what a chatbot is for, as in NIV-019 (blind
 * labels, 10 Dec 2026: a Telegram "Reply To User" tool). A fixed channel, address or number is a
 * message to others and stays reported.
 */
function repliesInOriginChat(wf: N8nWorkflow, n: N8nNode): boolean {
  if (MAIL_TYPE_RE.test(n.type)) return false;
  const starts = triggerNodes(wf);
  if (!starts.some((t) => MESSAGE_TRIGGER_RE.test(t.type))) return false;
  if (outsideTriggers(wf).some(anonymous)) return false;
  const byName = new Map(activeNodes(wf).map((x) => [x.name, x]));
  let reply = false;
  let other = false;
  walkStrings(n.parameters, [], (v, path, key) => {
    const k = path
      .filter((x): x is string => typeof x === "string")
      .find((x) => ADDRESS_KEY_RE.test(x));
    if (k === undefined || other) return;
    // A resource locator's mode and cached display name are not the address.
    if (/^(mode|cachedResult\w*|__regex)$/.test(key)) return;
    if (v.trim() === "" || v === "=") return;
    if (CHAT_KEY_RE.test(k) && !FROM_AI_RE.test(v) && readsRunData(v, byName)) reply = true;
    else other = true;
  });
  return reply && !other;
}

/** Every word of a tool name is a plural noun ("conversations_replies"), with no verb in it. */
function pluralNouns(name: string): boolean {
  const words = name
    .replace(/([a-z0-9])([A-Z])/g, "$1 $2")
    .toLowerCase()
    .split(/[^a-z0-9]+/)
    .filter(Boolean);
  return (
    words.length > 0 &&
    words.every((w) => /^[a-z]{3,}s$/.test(w) && !/(ss|us|is)$/.test(w)) &&
    words.every((w) => mcpToolEffect(w) === undefined) &&
    // Not a verb that deletes, pays or runs ("deletes", "charges", "executes").
    words.every((w) => {
      const e = mcpToolEffect(w.replace(/ies$/, "y").replace(/(es|s)$/, ""));
      const e2 = mcpToolEffect(w.replace(/s$/, ""));
      return ![e, e2].some((x) => x === "destructive" || x === "money" || x === "runs code");
    })
  );
}

const EFFECT_SEVERITY: Record<Effect, "HIGH" | "MEDIUM" | "LOW"> = {
  destructive: "HIGH",
  money: "HIGH",
  sends: "HIGH",
  "runs code": "HIGH",
  writes: "MEDIUM",
  "calls tools": "MEDIUM",
  unknown: "LOW",
};
const EFFECT_WORDS: Record<Effect, string> = {
  destructive: "deletes or removes data",
  money: "moves money",
  sends: "sends or publishes outside the workflow",
  "runs code": "runs code that can reach outside n8n",
  writes: "writes data",
  "calls tools": "calls other tools or workflows",
  unknown: "does something NIVORYN cannot classify (community node or runtime-chosen operation)",
};

export function n8nAgentSideEffects(docs: ParsedDocument[]): RawFinding[] {
  const out: RawFinding[] = [];
  const workflows = all(docs);
  const sub = subWorkflows(workflows);
  for (const wf of workflows) {
    const mainFlowApproval = activeNodes(wf).some((n) => isApprovalNode(n) && !isAgentTool(wf, n));
    // A human-in-the-loop node receives the tools it wraps: it is the safe pattern, not a host.
    for (const host of toolHosts(wf).filter((h) => !isApprovalNode(h))) {
      const viaMcp = /mcpTrigger$/i.test(host.type);
      const mcpAuth =
        viaMcp && !["none", "", undefined].includes(host.parameters.authentication as string);
      for (const tool of agentTools(wf, host)) {
        // A sub-workflow of the scan: what it runs, not what its name suggests.
        const called = isSubWorkflowCaller(tool) ? sub().effects(tool) : undefined;
        const hit = called?.worst;
        const effect = called ? (hit?.effect ?? null) : sideEffect(tool, true);
        if (effect === null) continue;
        // A chatbot's answer in the chat the message came from: the model writes the text but
        // cannot send it anywhere else.
        if (effect === "sends" && !viaMcp && !called && repliesInOriginChat(wf, tool)) continue;
        const resource =
          typeof tool.parameters.resource === "string" ? `${tool.parameters.resource}.` : "";
        // HTTP Request nodes have no "operation" parameter (n8n ignores one): show the method.
        const op = textOf(
          N8N_TYPES.httpRequest.test(tool.type)
            ? (tool.parameters.method ?? tool.parameters.operation)
            : (tool.parameters.operation ?? tool.parameters.method),
        );
        const what = hit
          ? `sub-workflow "${(hit.via[0] ?? hit.node).workflow.name}"`
          : `${tool.type.split(".").pop()}${op ? `: ${resource}${op}` : ""}`;
        const through = hit ? ` in "${hit.node.name}"` : "";
        // Behind the MCP trigger's own sign-in (bearer, header, OAuth), a sub-workflow tool that,
        // by its name, builds a report or summary is a read for the signed-in client (blind labels,
        // 10 Dec 2026, round 4: a monitoring server's "Generate Client Report").
        if (viaMcp && mcpAuth && !called && effect === "writes" && reportTool(tool)) continue;
        let severity = EFFECT_SEVERITY[effect];
        if (viaMcp && !mcpAuth && severity === "MEDIUM") severity = "HIGH";
        // Only clients holding the trigger's credential can call the tool: one level below the
        // open trigger's HIGH (round 4: an OAuth-protected server's payment tool, split LOW / INFO).
        if (viaMcp && mcpAuth && severity === "HIGH") severity = "MEDIUM";
        // Started only by a schedule or by hand: injected text can only come from data the
        // workflow itself reads, so a write is LOW (blind labels, 7 Dec 2026).
        const internal = !viaMcp && onlyInternalStarts(wf, host);
        // A write or another workflow's call there (a row, a task, a generated image) is the job
        // the schedule runs, and nothing outside starts it (blind labels, 10 Dec 2026, round 2:
        // a scheduled content agent's image tool). Only a row or task in a table or a sub-workflow
        // tool: an HTTP call, an MCP server's tools, other writes, sends, deletes and code stay.
        const ownJob =
          (effect === "writes" && !called && recordWrite(tool)) ||
          (effect === "calls tools" && !called && /toolWorkflow|workflowTool/i.test(tool.type));
        if (internal && ownJob) continue;
        // Round 5: a row or table in n8n's own Data Tables, written by an agent whose input nobody
        // outside writes (a prompt fixed in the workflow, or no outside trigger reaching it): the
        // store is internal to the instance and the text steering the agent is the deployer's.
        const ownTable =
          !viaMcp &&
          !called &&
          effect === "writes" &&
          DATA_TABLE_TYPE_RE.test(tool.type) &&
          (fixedAgentPrompt(host) || !outsideStartReaches(wf, host));
        if (ownTable) {
          out.push({
            title: `AI agent "${host.name}" can call "${tool.name}" (${what}), which ${EFFECT_WORDS[effect]}${through}, without a human approval step`,
            severity: "INFO",
            confidence: "medium",
            method: "manual_review",
            detail:
              "The tool only writes n8n's own Data Tables, and the agent's input is fixed in the workflow or no outside trigger starts it, so no one outside writes the text that steers it. Text the agent reads through other tools could still steer what it writes.",
            evidence: [nodeEvidence(tool, `connected to "${host.name}" as ai_tool`, ["type"])],
          });
          continue;
        }
        if (internal && severity === "MEDIUM") severity = "LOW";
        // An email or text the model writes but can only send to addresses fixed in the workflow
        // (the owner's inbox): injected text can at most mislead or flood that inbox (blind
        // labels, 10 Dec 2026, round 3).
        const fixedTo =
          effect === "sends" && !called && MAIL_TYPE_RE.test(tool.type) && !isMailReply(tool)
            ? literalAddresses(tool)
            : undefined;
        if (fixedTo && fixedTo.fixed.length > 0 && !fixedTo.other) severity = "LOW";
        out.push({
          title: viaMcp
            ? `MCP Server Trigger "${host.name}" exposes "${tool.name}" (${what}), which ${EFFECT_WORDS[effect]}${through}, with no human approval`
            : `AI agent "${host.name}" can call "${tool.name}" (${what}), which ${EFFECT_WORDS[effect]}${through}, without a human approval step`,
          severity,
          confidence: effect === "unknown" ? "low" : "medium",
          method: "heuristic",
          detail: `${hit ? `The tool runs ${chainText(tool, hit)}.${loginText(hit.node)} ` : ""}${
            viaMcp
              ? mcpAuth
                ? "Any MCP client with the trigger's credential can call the tool directly; there is no model or human in between. Expose only read tools, or put the tool behind a human-in-the-loop step."
                : "Any MCP client that can reach this trigger can call the tool directly; there is no model or human in between. Require authentication on the trigger and expose only read tools, or put the tool behind a human-in-the-loop step."
              : mainFlowApproval
                ? "The workflow has an approval step, but it does not gate this tool: the model calls agent tools directly, outside the workflow's routing. Wrap the tool in a human-in-the-loop tool node so every call waits for approval."
                : internal
                  ? "Only a schedule or a manual run starts this agent, so injected instructions can only arrive through data the workflow reads (emails, pages, rows). Without a human-in-the-loop step, such text can still trigger the tool."
                  : "The model decides when to call this tool. Without a human-in-the-loop step, injected instructions in the agent's input can trigger it."
          }`,
          evidence: [
            nodeEvidence(tool, `connected to "${host.name}" as ai_tool`, ["type"]),
            ...(hit ? chainEvidence(tool, hit, hit.node.type).slice(1) : []),
          ],
        });
      }
    }
  }
  return out;
}

/** n8n's built-in Data Tables (a store inside the instance). */
const DATA_TABLE_TYPE_RE = /^n8n-nodes-base\.dataTable(Tool)?$/;

/** An agent whose prompt is text fixed in the workflow ("define" with no expression in it). */
function fixedAgentPrompt(host: N8nNode): boolean {
  const text = host.parameters.text;
  return (
    host.parameters.promptType === "define" &&
    typeof text === "string" &&
    text.trim() !== "" &&
    !text.startsWith("=") &&
    !text.includes("{{")
  );
}

// NIV-018 ---------------------------------------------------------------------
// The approval step exists on paper but does not stop the action: the answer is never checked,
// another route reaches the action without it, it can never run, or the model may skip it.
const DECISION_TYPE_RE = /\.(if|switch|filter|textClassifier|code|function|stopAndError)$/i;
/** Nodes that hand every item on unchanged in number: they cannot route an item around an action. */
const PASS_THROUGH_TYPE_RE = /^n8n-nodes-base\.(set|noOp|dateTime|crypto|markdown|renameKeys)$/;

/**
 * Is `n` an action an approval has to gate? One that sends or publishes, deletes, moves money or
 * runs code, or a write NIVORYN cannot see the target of (an HTTP POST, a node whose operation it
 * does not know). Not: a built-in node's write of a row or record (the run's own log, a draft, a
 * status), a reply in n8n's own chat to the person running it, or a message to the same chat,
 * channel or address an approval of the workflow asks in (a notice to the reviewers). Blind
 * labels, 10 Dec 2026, round 2: 4 of 4 findings on such steps were not real.
 */
function gateActs(wf: N8nWorkflow, n: N8nNode): boolean {
  let r = gateActsCache.get(n);
  if (r === undefined) gateActsCache.set(n, (r = gateActsOf(wf, n)));
  return r;
}
/** Per node (a node belongs to one workflow): the walks ask about the same nodes many times. */
const gateActsCache = new WeakMap<N8nNode, boolean>();
function gateActsOf(wf: N8nWorkflow, n: N8nNode): boolean {
  const e = sideEffect(n, false);
  if (e === null || e === "unknown") return false;
  if (e === "writes" && recordWrite(n)) return false;
  if (N8N_CHAT_RE.test(n.type) && textOf(n.parameters.operation) !== "sendAndWait") return false;
  if (e === "sends" && toReviewers(wf, n)) return false;
  if (e === "sends" && reportsOutcome(wf, n)) return false;
  return true;
}

/** Team chat services: a fixed channel there is the deployer's own. */
const TEAM_CHAT_TYPE_RE =
  /^n8n-nodes-base\.(slack|microsoftTeams|mattermost|googleChat|rocketchat|zulip|matrix|discord)$/;
/** Chat services a person writes to the workflow from: a chat id from the run is theirs. */
const CHAT_TYPE_RE = /^n8n-nodes-base\.(telegram|slack|discord|whatsApp|mattermost|matrix|line)$/;
/** A {{ }} part of the message reads the decision or the status of the request. */
const OUTCOME_FIELD_RE = /status|decision|outcome|approv|reject|declin|verdict|result/i;
const MESSAGE_KEY_RE =
  /^(text|message|body|content|subject|blocksUi|title|caption|html|emailBody|htmlBody)$/;

/**
 * A message that tells the requester or the team how the request was decided: its text reads the
 * decision or status, and it goes to a fixed channel of a team chat (Slack "#case-tracking"), or
 * to the chat a messaging trigger's run came from (the person who asked). That is the outcome
 * notice, sent after Approve and Decline alike, not the action the approval gates (blind labels,
 * 10 Dec 2026, round 3: 2 of 2 such findings not real). An email, a public post, a message whose
 * address the model fills in, or one to an address of other run data stays an action.
 */
function reportsOutcome(wf: N8nWorkflow, n: N8nNode): boolean {
  let outcome = false;
  walkStrings(n.parameters, [], (v, path) => {
    if (outcome || !v.startsWith("=")) return;
    if (!path.some((k) => typeof k === "string" && MESSAGE_KEY_RE.test(k))) return;
    if (expressionParts(v).some((e) => OUTCOME_FIELD_RE.test(e))) outcome = true;
  });
  if (!outcome) return false;
  const { fixed, other } = literalAddresses(n);
  if (!other) return fixed.length > 0 && TEAM_CHAT_TYPE_RE.test(n.type);
  if (fixed.length || !CHAT_TYPE_RE.test(n.type)) return false;
  if (!triggerNodes(wf).some((t) => MESSAGE_TRIGGER_RE.test(t.type))) return false;
  // Every address part is a chat id read from the run, none chosen by a model.
  let chatOnly = true;
  walkStrings(n.parameters, [], (v, path, key) => {
    if (/^(mode|cachedResult\w*|__regex)$/.test(key) || !v.startsWith("=")) return;
    const k = path
      .filter((y): y is string => typeof y === "string")
      .find((y) => ADDRESS_KEY_RE.test(y));
    if (k !== undefined && (!CHAT_KEY_RE.test(k) || FROM_AI_RE.test(v))) chatOnly = false;
  });
  return chatOnly;
}

/**
 * Spreadsheets, tables, databases and task lists: a built-in node that adds or changes a row,
 * page or task there keeps a record (deletes are "destructive", not this). A write to a shop, a
 * repository, a calendar or a CMS changes what others see and is not a record.
 */
const RECORD_STORE_TYPE_RE =
  /^n8n-nodes-base\.(googleSheets|microsoftExcel|airtable|notion|baserow|nocoDb|seaTable|grist|dataTable|supabase|postgres|mySql|microsoftSql|mongoDb|redis|todoist|clickUp|asana|trello)(Tool)?$/;
function recordWrite(n: N8nNode): boolean {
  return RECORD_STORE_TYPE_RE.test(n.type) && operationImpact(n) === "writes";
}

/** Team chat nodes whose message to a fixed channel is an internal notice. */
const INTERNAL_CHAT_TYPE_RE =
  /^n8n-nodes-base\.(slack|microsoftTeams|mattermost|googleChat|rocketchat|zulip|matrix|discord|telegram)$/;
/**
 * A message posted to a chat channel fixed in the workflow (Slack, Teams, Discord, Telegram…):
 * a notification or summary to the deployer's own team, with no address from run data or a model,
 * and nothing written or deleted (precision round 6).
 */
function internalChatNotice(n: N8nNode): boolean {
  if (!INTERNAL_CHAT_TYPE_RE.test(n.type) || sideEffect(n, false) !== "sends") return false;
  if (isApprovalNode(n)) return false;
  const { fixed, other } = literalAddresses(n);
  if (other) return false;
  if (fixed.length > 0) return true;
  // A Discord or Slack webhook: the channel is the one the webhook credential posts to.
  return /\.(discord|slack)$/.test(n.type) && /webhook/i.test(textOf(n.parameters.authentication));
}

/** Literal addresses of a node: `${type}|${value}` per chat, channel, recipient or number. */
function literalAddresses(n: N8nNode): { fixed: string[]; other: boolean } {
  const base = n.type.replace(/Tool$/, "");
  const fixed: string[] = [];
  let other = false;
  walkStrings(n.parameters, [], (v, path, key) => {
    if (/^(mode|cachedResult\w*|__regex)$/.test(key)) return;
    const k = path
      .filter((y): y is string => typeof y === "string")
      .find((y) => ADDRESS_KEY_RE.test(y));
    if (k === undefined || v.trim() === "" || v === "=") return;
    if (v.startsWith("=")) other = true;
    else fixed.push(`${base}|${v.trim().toLowerCase()}`);
  });
  return { fixed, other };
}

const reviewerAddressCache = new WeakMap<N8nWorkflow, Set<string>>();
/** Every address the message goes to is fixed and is one an approval of the workflow asks in. */
function toReviewers(wf: N8nWorkflow, n: N8nNode): boolean {
  let asked = reviewerAddressCache.get(wf);
  if (!asked) {
    asked = new Set(
      wf.nodes
        .filter((x) => !x.disabled && isApprovalNode(x))
        .flatMap((x) => literalAddresses(x).fixed),
    );
    reviewerAddressCache.set(wf, asked);
  }
  if (!asked.size) return false;
  const { fixed, other } = literalAddresses(n);
  return !other && fixed.length > 0 && fixed.every((a) => asked.has(a));
}
/** Does this node's configuration look at the approval answer? */
function approvalTypeOf(n: N8nNode): unknown {
  const o = n.parameters.approvalOptions;
  return isRecord(o) && isRecord(o.values) ? o.values.approvalType : undefined;
}
function readsApproval(n: N8nNode): boolean {
  return /approv|declin|reject/i.test(JSON.stringify(n.parameters));
}
/** For an IF that reads the answer: which output carries "approved"? (0 unless the test is negated.) */
function approvedOutput(n: N8nNode): number {
  const c = isRecord(n.parameters.conditions) ? n.parameters.conditions : {};
  // IF v2+: conditions.conditions[]; IF v1: conditions.boolean[] / conditions.string[]
  const list: unknown[] = Array.isArray(c.conditions)
    ? c.conditions
    : [
        ...(Array.isArray(c.boolean) ? c.boolean : []),
        ...(Array.isArray(c.string) ? c.string : []),
      ];
  const cond = list.find((x) => /approv|declin|reject/i.test(JSON.stringify(x)));
  if (!isRecord(cond)) return 0;
  const op = textOf(
    isRecord(cond.operator) ? cond.operator.operation : cond.operation,
  ).toLowerCase();
  // "exists" / "is not empty": data.approved is false after Decline, which exists. Not a test.
  if (["exists", "notexists", "empty", "notempty"].includes(op)) return -1;
  const single =
    (isRecord(cond.operator) && cond.operator.singleValue === true) ||
    ["true", "false", "exists", "notexists", "empty", "notempty"].includes(op);
  const right = textOf(cond.rightValue ?? cond.value2)
    .replace(/^=/, "")
    .trim()
    .toLowerCase();
  let negated = ["false", "notequals", "notequal", "not_equal", "isfalse"].includes(op);
  const left = textOf(cond.leftValue ?? cond.value1);
  // The expression itself may negate: {{ !$json.data.approved }}, {{ $json.data.approved === false }}
  // (One optional "(" between the spaces: "\s*\(?\s*" was quadratic on "!" and a long run of spaces.)
  if (/!\s*(?:\(\s*)?\$json(\?\.|\.)data(\?\.|\.)approved/.test(left)) negated = !negated;
  if (/approved\s*(===?\s*false|!==?\s*true)/.test(left)) negated = !negated;
  if (!single && /^(false|declined?|rejected?|no)$/.test(right)) negated = !negated;
  return negated ? 1 : 0;
}

/**
 * Side-effect actions reachable from `starts`, walking through everything except approvals,
 * Stop-and-Error, error outputs and `stop` (nodes upstream of the approval: going back there is the
 * next loop item or a new run, which passes the approval again).
 */
function actionsFrom(
  wf: N8nWorkflow,
  starts: string[],
  byName: Map<string, N8nNode>,
  stop: { has(x: string): boolean } = NO_NAMES,
  firstOnly = false,
): N8nNode[] {
  const out: N8nNode[] = [];
  const seen = new Set<string>();
  const stack = [...starts];
  while (stack.length) {
    const x = stack.pop()!;
    const n = byName.get(x);
    if (!n || seen.has(x) || stop.has(x)) continue;
    seen.add(x);
    if (!n.disabled && (isApprovalNode(n) || /\.stopAndError$/i.test(n.type))) continue;
    if (!n.disabled && gateActs(wf, n)) {
      out.push(n);
      if (firstOnly) continue; // only the first action on each route
    }
    stack.push(...successTargets(wf, n, x));
  }
  return out;
}

const NO_NAMES: ReadonlySet<string> = new Set();

/** The first results of a walk in its own order, and whether there were more. */
interface Prefix<T> {
  items: T[];
  more: boolean;
}
/** Results kept per walk by the memoised NIV-018 walks; more are counted as "over". */
const MAX_WALK_RESULTS = 200;

/** Results in order, without repeats (by `key`), at most `cap` of them. */
class PrefixBuilder<T> {
  items: T[] = [];
  more = false;
  private keys = new Set<string>();
  constructor(
    private key: (t: T) => string,
    private cap: number,
  ) {}
  add(t: T) {
    const k = this.key(t);
    if (this.keys.has(k)) return;
    if (this.items.length >= this.cap) {
      this.more = true;
      return;
    }
    this.items.push(t);
    this.keys.add(k);
  }
  addAll(p: Prefix<T>) {
    if (p.more) this.more = true;
    for (const t of p.items) this.add(t);
  }
  done(): Prefix<T> {
    return { items: this.items, more: this.more };
  }
}

/**
 * What a stack walk reports from `starts` (pop an entry, skip it if seen, emit its results, push
 * its next entries), in the walk's own order, without repeats and capped. The steps do not depend
 * on where the walk started, so each entry's own walk is worked out once: an entry in no cycle of
 * the walk keeps its result, and a walk that reaches it splices that result in (everything it
 * would find from there was found then, before anything else). Entries in a cycle are walked
 * plainly, once per entry. The NIV-018 walks ran once per approval over the same nodes: k
 * approvals before one long chain were quadratic.
 */
function preorderWalker<T>(spec: {
  /** null: not a node, nothing happens. `more`: the results emitted here were capped. */
  expand: (id: string) => { emit: T[]; next: string[]; more?: boolean } | null;
  key: (t: T) => string;
  cap: number;
}): (starts: string[]) => Prefix<T> {
  const expanded = new Map<string, ReturnType<typeof spec.expand>>();
  const exp = (id: string) => {
    if (!expanded.has(id)) expanded.set(id, spec.expand(id));
    return expanded.get(id)!;
  };
  /** Next entries in the order the walk takes them: the last pushed first, repeats left out. */
  const order = (next: string[]) => {
    const out: string[] = [];
    const seen = new Set<string>();
    for (let i = next.length - 1; i >= 0; i--)
      if (!seen.has(next[i]!)) {
        seen.add(next[i]!);
        out.push(next[i]!);
      }
    return out;
  };
  const kids = (id: string) => order(exp(id)?.next ?? []);
  const builder = () => new PrefixBuilder<T>(spec.key, spec.cap);
  const memo = new Map<string, Prefix<T>>();
  const cyclic = new Set<string>();
  const plainMemo = new Map<string, Prefix<T>>();
  const index = new Map<string, number>();
  const low = new Map<string, number>();
  const tarjan: string[] = [];
  const onStack = new Set<string>();
  let counter = 0;

  const resultOf = (id: string): Prefix<T> => {
    if (!index.has(id)) compute(id);
    return memo.get(id) ?? plain(id);
  };
  /** The walk from a cyclic entry, done plainly, splicing in what entries in no cycle found. */
  const plain = (id: string): Prefix<T> => {
    let r = plainMemo.get(id);
    if (r) return r;
    const acc = builder();
    const seen = new Set<string>();
    const stack = [id];
    while (stack.length) {
      const x = stack.pop()!;
      if (seen.has(x)) continue;
      seen.add(x);
      if (!cyclic.has(x)) {
        acc.addAll(resultOf(x));
        continue;
      }
      const e = exp(x);
      if (!e) continue;
      if (e.more) acc.more = true;
      for (const t of e.emit) acc.add(t);
      stack.push(...e.next);
    }
    plainMemo.set(id, (r = acc.done()));
    return r;
  };
  /** Tarjan's walk over the entries; each one in no cycle gets its result once all after it have. */
  const compute = (root: string) => {
    const work: { v: string; succ: string[]; i: number }[] = [];
    const open = (v: string) => {
      index.set(v, counter);
      low.set(v, counter++);
      tarjan.push(v);
      onStack.add(v);
      work.push({ v, succ: kids(v), i: 0 });
    };
    open(root);
    while (work.length) {
      const top = work[work.length - 1]!;
      if (top.i < top.succ.length) {
        const w = top.succ[top.i++]!;
        if (!index.has(w)) open(w);
        else if (onStack.has(w)) low.set(top.v, Math.min(low.get(top.v)!, index.get(w)!));
        continue;
      }
      work.pop();
      const parent = work[work.length - 1];
      if (parent) low.set(parent.v, Math.min(low.get(parent.v)!, low.get(top.v)!));
      if (low.get(top.v) !== index.get(top.v)) continue;
      const members: string[] = [];
      let x: string;
      do {
        x = tarjan.pop()!;
        onStack.delete(x);
        members.push(x);
      } while (x !== top.v);
      if (members.length > 1 || top.succ.includes(top.v)) {
        for (const m of members) cyclic.add(m);
        continue;
      }
      const acc = builder();
      const e = exp(top.v);
      if (e?.more) acc.more = true;
      for (const t of e?.emit ?? []) acc.add(t);
      for (const c of top.succ) acc.addAll(memo.get(c) ?? plain(c));
      memo.set(top.v, acc.done());
    }
  };
  return (starts) => {
    const acc = builder();
    for (const s of order(starts)) acc.addAll(resultOf(s));
    return acc.done();
  };
}

/**
 * actionsFrom as a memoised walker (no stop set: callers leave out starts that could meet one).
 * In the walk's own order, capped at MAX_WALK_RESULTS.
 */
function actionWalker(
  wf: N8nWorkflow,
  byName: Map<string, N8nNode>,
  firstOnly: boolean,
): (starts: string[]) => Prefix<N8nNode> {
  return preorderWalker<N8nNode>({
    expand: (x) => {
      const n = byName.get(x);
      if (!n) return null;
      if (!n.disabled && (isApprovalNode(n) || /\.stopAndError$/i.test(n.type)))
        return { emit: [], next: [] };
      if (!n.disabled && gateActs(wf, n))
        return { emit: [n], next: firstOnly ? [] : successTargets(wf, n, x) };
      return { emit: [], next: successTargets(wf, n, x) };
    },
    key: (n) => n.name,
    cap: MAX_WALK_RESULTS,
  });
}

/** The memoised walks of one workflow's NIV-018 checks. */
interface ApprovalWalks {
  firstActs: (starts: string[]) => Prefix<N8nNode>;
  allActs: (starts: string[]) => Prefix<N8nNode>;
  /** What each decision node that reads the answer lets run after Decline, per node name. */
  decisions: Map<string, Prefix<[N8nNode, boolean]>>;
  decline?: (starts: string[]) => Prefix<DeclineReport>;
}
interface DeclineReport {
  node: N8nNode;
  via?: string;
  declineOnly?: boolean;
}

/** An expression that uses the approval answer itself ({{ $json.data.approved }}): the node records or relays the decision. */
function usesAnswer(n: N8nNode): boolean {
  return usesAnswerText(JSON.stringify(n.parameters).replace(/\\"/g, '"'));
}

const isWordChar = (c: number) =>
  (c >= 48 && c <= 57) || (c >= 65 && c <= 90) || (c >= 97 && c <= 122) || c === 95;
/** ".data" as a whole word starts at i. */
const dataWordAt = (s: string, i: number) =>
  s.startsWith(".data", i) && !isWordChar(s.charCodeAt(i + 5));
const NODE_ACCESSORS = ["item()", "first()", "last()", "all()"];

/**
 * The same test as /\{\{[^}]*(data\.approved|\$json\.data\b|\$\(['"][^'"]+['"]\)\.(item|first|last|all)\(\)[^}]*\.data\b)/
 * in one pass: an "{{" with no "}" after it, then the approval answer (data.approved, $json.data,
 * or $('Node').item()….data before the next "}"). The regex was quadratic on many "{{" or
 * $('…').item() pieces without a closing brace. Exported for tests.
 */
export function usesAnswerText(s: string): boolean {
  let openAt = -1; // an answer may start here or later: an "{{" with no "}" since
  // The first ".data" word or "}" at or after a position, cached: positions only grow.
  let stopFrom = -1;
  let stop = -1;
  const dataBeforeBrace = (from: number): boolean => {
    if (stopFrom < 0 || from < stopFrom || from > stop) {
      stop = from;
      while (stop < s.length && s.charCodeAt(stop) !== 0x7d && !dataWordAt(s, stop)) stop++;
    }
    stopFrom = from;
    return stop < s.length && s.charCodeAt(stop) !== 0x7d;
  };
  for (let p = 0; p < s.length; p++) {
    const c = s.charCodeAt(p);
    if (openAt >= 0 && p >= openAt) {
      if (s.startsWith("data.approved", p)) return true;
      if (s.startsWith("$json.data", p) && !isWordChar(s.charCodeAt(p + 10))) return true;
      // $('Node').item() … .data
      const q = s.charCodeAt(p + 2);
      if (c === 0x24 && s.charCodeAt(p + 1) === 0x28 && (q === 0x27 || q === 0x22)) {
        let j = p + 3;
        while (j < s.length && s.charCodeAt(j) !== 0x27 && s.charCodeAt(j) !== 0x22) j++;
        if (j > p + 3 && j < s.length && s.startsWith(").", j + 1)) {
          const acc = NODE_ACCESSORS.find((a) => s.startsWith(a, j + 3));
          if (acc && dataBeforeBrace(j + 3 + acc.length)) return true;
        }
      }
    }
    if (c === 0x7d) openAt = -1;
    else if (openAt < 0 && c === 0x7b && s.charCodeAt(p + 1) === 0x7b) openAt = p + 2;
  }
  return false;
}
/** Does an IF/Switch/Filter test the approval result? Words like "approved", or the raw answer field. */
function testsAnswer(n: N8nNode): boolean {
  return readsApproval(n) || readsField(n);
}
/** Reads the answer field itself (data.approved), not just the word "approved" in a text. */
function readsField(n: N8nNode): boolean {
  return /\$json\.data\b|\.approved\b|data\[\\?["']approved/.test(JSON.stringify(n.parameters));
}

/**
 * The actions a decision node `n` that reads the answer lets run after Decline, with "declineOnly"
 * (they run after Decline and not after Approve). `test` is approvedOutput(n) for an IF / Filter.
 * The same for every approval before it (the walks after it never meet the approval's own cycle).
 */
function decide(
  wf: N8nWorkflow,
  n: N8nNode,
  byName: Map<string, N8nNode>,
  walks: ApprovalWalks,
  test: number,
): Prefix<[N8nNode, boolean]> {
  const name = n.name;
  const out: [N8nNode, boolean][] = [];
  /** Is d among the first actions from `starts`? Exact also past the cap. */
  const firstHas = (starts: string[]) => {
    const p = walks.firstActs(starts);
    const names = new Set(p.items.map((x) => x.name));
    let full: Set<string> | undefined;
    return (d: N8nNode) =>
      names.has(d.name) ||
      (p.more &&
        (full ??= new Set(actionsFrom(wf, starts, byName, NO_NAMES, true).map((x) => x.name))).has(
          d.name,
        ));
  };
  if (/\.filter$/i.test(n.type)) {
    // A Filter passes on what its condition matches; matching "declined" passes Declines on.
    if (test !== 1) return { items: out, more: false };
    const p = walks.firstActs(successTargets(wf, n, name));
    return { items: p.items.map((d) => [d, true]), more: p.more };
  }
  if (/\.switch$/i.test(n.type)) {
    // Every wired output leads to the same first action: it runs whatever the answer.
    const wired = (wf.mainOutputs[n.name] ?? []).filter((t) => t.length);
    if (wired.length < 2) return { items: out, more: false };
    const firsts = wired.map(firstHas);
    const p = walks.firstActs(wired[0]!);
    for (const d of p.items)
      if (
        firsts.every((has) => has(d)) &&
        !usesAnswer(d) &&
        sideEffect(d, false) !== "writes" // a record every branch writes is the decision log
      )
        out.push([d, false]);
    return { items: out, more: p.more };
  }
  // classifier / Code that reads the answer: assume it gates
  if (!/\.if$/i.test(n.type)) return { items: out, more: false };
  const all = wf.mainOutputs[n.name] ?? [];
  const outputs = n.onError === "continueErrorOutput" && all.length > 2 ? all.slice(0, -1) : all;
  const yes = test;
  const declineStarts = outputs.flatMap((t, i) => (i === yes ? [] : t));
  // "Swapped" only when the Approved output really does nothing (empty or No-Op only); an
  // unrecognised node there (a community node, an HTTP call) counts as doing something.
  const doesSomething = reachesActiveWork(wf);
  if (!(outputs[yes] ?? []).some((x) => doesSomething.has(x))) {
    const p = walks.allActs(declineStarts);
    return { items: p.items.map((d) => [d, true]), more: p.more };
  }
  // The guarded action itself also runs after Decline: it is the first action on the approved
  // route and the decline route reaches it without doing anything else first (Decline ->
  // "Rewrite draft" -> the same Send). Steps further down that both routes share (an outcome
  // message, a decision log, cleanup) are by design: in the labelled sample of 7 Dec 2026 none
  // of 30 such findings was material. (A first action on the approved route is also among all its
  // actions, so that test is the only one needed.)
  const firstApproved = firstHas(outputs[yes] ?? []);
  const p = walks.firstActs(declineStarts);
  for (const d of p.items)
    if (
      firstApproved(d) &&
      !usesAnswer(d) &&
      sideEffect(d, false) !== "writes" && // a row both branches append is the decision log
      declinedItemsReach(wf, declineStarts, d.name, byName)
    )
      out.push([d, false]);
  return { items: out, more: p.more };
}

/**
 * Do declined items get to `target`? Like the first-action walk, but a later IF that checks the
 * decision again (Status equals "Approved", data.approved is true) sends them to its other output
 * only (blind labels, 10 Dec 2026, round 3: the receipt sent to finance after "Verify Approval
 * Status", once the outcome message before it was no longer an action).
 */
function declinedItemsReach(
  wf: N8nWorkflow,
  starts: string[],
  target: string,
  byName: Map<string, N8nNode>,
): boolean {
  const seen = new Set<string>();
  const stack = [...starts];
  while (stack.length) {
    const x = stack.pop()!;
    if (x === target) return true;
    const n = byName.get(x);
    if (!n || seen.has(x)) continue;
    seen.add(x);
    if (!n.disabled && (isApprovalNode(n) || /\.stopAndError$/i.test(n.type))) continue;
    if (!n.disabled && gateActs(wf, n)) continue;
    if (!n.disabled && /\.if$/i.test(n.type) && testsAnswer(n)) {
      const yes = approvedOutput(n);
      if (yes >= 0) {
        const outs = wf.mainOutputs[x] ?? [];
        stack.push(...outs.flatMap((t, i) => (i === yes ? [] : t)));
        continue;
      }
    }
    stack.push(...successTargets(wf, n, x));
  }
  return false;
}

const activeWorkCache = new WeakMap<N8nWorkflow, Set<string>>();
/**
 * Names from which reachableMain meets an active node other than a No-Op or a sticky note: the
 * same test as walking forward from each start, done once per workflow.
 */
function reachesActiveWork(wf: N8nWorkflow): Set<string> {
  let set = activeWorkCache.get(wf);
  if (!set) {
    set = reachingMain(
      wf,
      wf.nodes
        .filter((x) => !x.disabled && !/\.(noOp|stickyNote)$/i.test(x.type))
        .map((x) => x.name),
    );
    activeWorkCache.set(wf, set);
  }
  return set;
}

/**
 * Walk forward from a double (Approve/Decline) approval and return side-effect actions that run
 * after Decline.
 * - No node reads the answer before an action: the action runs on Decline too.
 * - An IF reads the answer: an action on its Decline output is reported only if the Approved output
 *   also reaches it (the guarded action runs either way), or if the Approved output reaches no
 *   action at all (the branches look swapped). Decline-only notifications and retries are normal.
 * - A Filter that keeps approved items gates; one that keeps declined items (or only tests that the
 *   field exists) passes Declines on. An IF "exists" / "is not empty" test is not a check either.
 * - A Switch reading the answer gates unless every wired output leads to the same first action.
 * - A Code or Set node gates only when it reads the answer field; the word "approved" in a text is not.
 * - After a second approval the answer is the second one's: a later check does not cover the first.
 * - An IF, Switch or Code node that does not read the answer gates nothing and is walked through.
 */
function declineReachesAction(
  wf: N8nWorkflow,
  approval: N8nNode,
  byName: Map<string, N8nNode>,
  upstream: { has(x: string): boolean },
  walks: ApprovalWalks,
): Prefix<DeclineReport> {
  // Entries are a node name after "0" (the answer is this approval's) or "1" (a later
  // Approve/Decline approval has replaced it). Of the approval's upstream, the walk can only meet
  // the nodes in a cycle with it, so those are left out of the starts and the walk is the same from
  // every approval: it is memoised per workflow.
  walks.decline ??= preorderWalker<DeclineReport>({
    expand: (id) => {
      const over = id[0] === "1";
      const name = id.slice(1);
      const n = byName.get(name);
      if (!n) return null;
      const next = (o: boolean) => successTargets(wf, n, name).map((t) => (o ? "1" : "0") + t);
      const none = { emit: [], next: [] };
      if (n.disabled) return { emit: [], next: next(over) };
      if (/\.stopAndError$/i.test(n.type)) return none;
      // A second Approve/Decline approval replaces data.approved: checks after it read its answer.
      if (isApprovalNode(n))
        return approvalTypeOf(n) === "double" ? { emit: [], next: next(true) } : none;
      if (over)
        // Nothing after the later approval tests the first answer: report the first action.
        return gateActs(wf, n) ? { emit: [{ node: n }], next: [] } : { emit: [], next: next(true) };
      const isIf = /\.if$/i.test(n.type);
      const isFilter = /\.filter$/i.test(n.type);
      const isCode = /\.(code|function|functionItem)$/i.test(n.type);
      if (DECISION_TYPE_RE.test(n.type) && (isCode ? readsField(n) : testsAnswer(n))) {
        const test = isIf || isFilter ? approvedOutput(n) : 0;
        // "exists" / "not empty": true after Decline as well
        if (test === -1) return { emit: [], next: next(false) };
        let found = walks.decisions.get(name);
        if (!found) walks.decisions.set(name, (found = decide(wf, n, byName, walks, test)));
        return {
          emit: found.items.map(([d, declineOnly]) => ({ node: d, via: name, declineOnly })),
          next: [],
          more: found.more,
        };
      }
      // A Set or Code node that maps the answer (status = approved/rejected) carries the decision on.
      if (/\.(set|code|function|functionItem)$/i.test(n.type) && (usesAnswer(n) || readsField(n)))
        return none;
      if (gateActs(wf, n)) return { emit: usesAnswer(n) ? [] : [{ node: n }], next: [] };
      return { emit: [], next: next(false) };
    },
    key: (r) => r.node.name,
    cap: MAX_WALK_RESULTS,
  });
  return walks.decline(
    successTargets(wf, approval, approval.name)
      .filter((t) => !upstream.has(t))
      .map((t) => `0${t}`),
  );
}

/** Does this node test or map the approval answer (an IF / Filter / Switch / Code on data.approved)? */
function checksAnswer(n: N8nNode): boolean {
  const isCode = /\.(code|function|functionItem)$/i.test(n.type);
  if (DECISION_TYPE_RE.test(n.type) && (isCode ? readsField(n) : testsAnswer(n))) return true;
  return /\.(set|code|function|functionItem)$/i.test(n.type) && (usesAnswer(n) || readsField(n));
}

/** n8n's Chat node: Send Message answers the person in the chat the run belongs to. */
const N8N_CHAT_RE = /^@n8n\/n8n-nodes-langchain\.chat$/;

/** At most this many actions are kept per walk in the memoised NIV-018 walks; the rest are counted as "over". */
const MAX_WALK_ACTIONS = 50;

interface Unanswered {
  /** The first actions, in the workflow's node order (at most MAX_WALK_ACTIONS). */
  acts: N8nNode[];
  /** There are more than `acts` holds. */
  more: boolean;
  /** At least one of all the actions does more than write. */
  strong: boolean;
}

/**
 * First actions after `starts` that run on items carrying no approval answer: n8n passes the input
 * of a disabled node to its first output (handleDisabledNode), and an approval whose Limit Wait Time
 * runs out is resumed the same way (the engine marks the waiting node disabled). A node that tests
 * or maps the answer stops the walk (without an answer it takes the "not approved" route), and an
 * action that uses the answer is left out. A reply in the n8n chat (to the person who was asked) is
 * walked through, and with `skipWrites` so is a node that only writes (the run's own record of the
 * request). The walk is the same from every approval, so it is memoised per node: one walk per
 * approval made a row of k disabled approvals quadratic.
 */
function unansweredWalk(
  wf: N8nWorkflow,
  byName: Map<string, N8nNode>,
  skipWrites: boolean,
): (starts: string[]) => Unanswered {
  const order = nodeOrder(wf);
  const walk = memoWalk({
    step: (x) => {
      const n = byName.get(x);
      if (!n) return "stop";
      if (n.disabled) return "pass";
      if (isApprovalNode(n) || /\.stopAndError$/i.test(n.type) || checksAnswer(n)) return "stop";
      if (gateActs(wf, n) && !(skipWrites && sideEffect(n, false) === "writes"))
        return usesAnswer(n) ? "stop" : "hit";
      return "pass";
    },
    next: (x) => {
      const n = byName.get(x)!;
      return n.disabled ? (wf.mainOutputs[x]?.[0] ?? []) : successTargets(wf, n, x);
    },
    key: (x) => order.get(byName.get(x)!)!,
    flag: (x) => sideEffect(byName.get(x)!, false) !== "writes",
    cap: MAX_WALK_ACTIONS,
  });
  return (starts) => {
    const r = walk(starts);
    return { acts: r.names.map((x) => byName.get(x)!), more: r.more, strong: r.flag };
  };
}

/**
 * The first actions on the approved route after an approval: an IF on the answer is followed on
 * its approved output only; a Filter that keeps approved items passes; a Switch, classifier or Code
 * node that reads the answer ends the route (which output means "approved" is not known). Names in
 * `claimed` (walked after an earlier approval: everything after them was seen then) are skipped,
 * and every name walked is added to it.
 */
function approvedFirstActions(
  wf: N8nWorkflow,
  approval: N8nNode,
  byName: Map<string, N8nNode>,
  stop: { has(x: string): boolean },
  claimed: Set<string>,
): N8nNode[] {
  const out: N8nNode[] = [];
  const stack = successTargets(wf, approval, approval.name);
  while (stack.length) {
    const x = stack.pop()!;
    const n = byName.get(x);
    if (!n || claimed.has(x) || stop.has(x)) continue;
    claimed.add(x);
    if (!n.disabled) {
      if (isApprovalNode(n) || /\.stopAndError$/i.test(n.type)) continue;
      const isCode = /\.(code|function|functionItem)$/i.test(n.type);
      if (DECISION_TYPE_RE.test(n.type) && (isCode ? readsField(n) : testsAnswer(n))) {
        const isIf = /\.if$/i.test(n.type);
        const isFilter = /\.filter$/i.test(n.type);
        if (!isIf && !isFilter) continue;
        const yes = approvedOutput(n);
        if (isFilter) {
          if (yes !== 1) stack.push(...successTargets(wf, n, x));
          continue;
        }
        stack.push(...(yes === -1 ? successTargets(wf, n, x) : (wf.mainOutputs[x]?.[yes] ?? [])));
        continue;
      }
      if (gateActs(wf, n)) {
        out.push(n);
        continue;
      }
    }
    stack.push(...successTargets(wf, n, x));
  }
  return out;
}

/**
 * Actions reported one by one per approval; the rest are summed up in one finding. A chain of k
 * approvals before k actions gave k x k findings (44 KB in, 22,500 findings, 11 MB out).
 */
const MAX_ACTIONS_PER_APPROVAL = 10;
/** The first five names, then how many more ("over" when `more`: the list was capped). */
const namesOf = (nodes: N8nNode[], more = false) =>
  `${nodes
    .slice(0, 5)
    .map((x) => `"${x.name}"`)
    .join(
      ", ",
    )}${nodes.length > 5 || more ? ` and ${more ? "over " : ""}${nodes.length - 5} more` : ""}`;

/** Started by a person in the editor (Test workflow): not a way for anyone else around an approval. */
const MANUAL_TRIGGER_RE = /^n8n-nodes-base\.(manualTrigger|start)$/;
/**
 * At most this many triggers are walked one by one in a workflow (those that can reach something
 * to report, in node order). A walk per trigger is linear; a workflow with more triggers that all
 * reach the same node is built to be slow, not to be run.
 */
const MAX_TRIGGER_WALKS = 50;

export function n8nApprovalGaps(docs: ParsedDocument[]): RawFinding[] {
  const out: RawFinding[] = [];
  for (const wf of all(docs)) {
    const nodes = activeNodes(wf);
    // All nodes: n8n passes items straight through a disabled node, so the walks go through them.
    const byName = new Map(wf.nodes.map((n) => [n.name, n]));
    // Free-text and form questions (a reference check, "pick an image") are not approvals.
    // n8n's Chat node asks for a free-text reply unless set otherwise (its saved approvals all say
    // responseType "approval"; one without it collects input). Blind labels, 10 Dec 2026, round 2.
    const asksApproval = (n: N8nNode) =>
      isApprovalNode(n) &&
      (n.parameters.responseType === undefined
        ? !N8N_CHAT_RE.test(n.type)
        : ["approval", "undefined"].includes(textOf(n.parameters.responseType)));
    const approvals = nodes.filter(asksApproval);
    const asTool = (a: N8nNode) => (wf.connections[a.name]?.ai_tool ?? []).length > 0;
    // Switched-off approvals on the main flow (a tool that is switched off is never offered).
    const offApprovals = wf.nodes.filter((n) => n.disabled && asksApproval(n) && !asTool(n));
    if (approvals.length === 0 && offApprovals.length === 0) continue;
    // A human-in-the-loop tool node wraps other tools and enforces the approval: that's the safe pattern.
    // A send-and-wait tool whose recipient the model picks ($fromAI), or one exposed on an MCP
    // Server Trigger, is a messaging tool, not an approval the workflow relies on.
    const aiRecipient = aiAddressed;
    const onMcp = (a: N8nNode) =>
      (wf.connections[a.name]?.ai_tool ?? []).some((h) =>
        /mcpTrigger$/i.test(byName.get(h)?.type ?? ""),
      );
    const toolApprovals = approvals.filter(
      (a) => asTool(a) && !/Hitl|humanInTheLoop/i.test(a.type) && !aiRecipient(a) && !onMcp(a),
    );
    const flowApprovals = approvals.filter((a) => !asTool(a));
    const triggers = triggerNodes(wf).map((t) => t.name);

    // a) the model decides whether to ask
    for (const a of toolApprovals) {
      out.push({
        title: `Approval "${a.name}" is a tool the AI may skip`,
        severity: "MEDIUM",
        confidence: "medium",
        method: "heuristic",
        detail:
          "This Send-and-Wait approval is connected as an agent tool, so the model decides whether to call it. Other tools of the same agent run without it. Put the approval in front of each risky tool (a human-in-the-loop tool node) instead.",
        evidence: [nodeEvidence(a, "connected as ai_tool", ["type"])],
      });
    }
    if (triggers.length === 0) continue;

    // g) the approval is switched off: n8n passes the items straight through a disabled node, so
    // the action after it runs with nobody asked. Only when a trigger leads to it.
    if (offApprovals.length) {
      const reached = downstreamOf(wf, triggers);
      const walk = unansweredWalk(wf, byName, false);
      for (const a of offApprovals) {
        if (!reached.has(a.name)) continue;
        // A disabled node passes its input to its first output only.
        const mates = cycleMates(wf, a.name);
        const { acts, more, strong } = walk(
          (wf.mainOutputs[a.name]?.[0] ?? []).filter((x) => !mates.has(x)),
        );
        if (!acts.length) continue;
        const first = acts[0]!;
        const single = acts.length === 1 && !more;
        // A check of the answer that is switched off too passes the items on its first (true)
        // output: say so, as the check is what a reader looks for (blind review, 10 Dec 2026).
        const offChecks: string[] = [];
        const seenOff = new Set<string>([a.name]);
        const stack = [...(wf.mainOutputs[a.name]?.[0] ?? [])];
        // A few steps through switched-off nodes only, stopping at another approval (a row of
        // disabled approvals walked to its end from each one was quadratic).
        while (stack.length && offChecks.length < 3 && seenOff.size <= 20) {
          const x = byName.get(stack.pop()!);
          if (!x?.disabled || seenOff.has(x.name) || isApprovalNode(x)) continue;
          seenOff.add(x.name);
          if (checksAnswer(x)) offChecks.push(x.name);
          stack.push(...(wf.mainOutputs[x.name]?.[0] ?? []));
        }
        const checkText = offChecks.length
          ? ` The check of the answer after it (${offChecks.map((x) => `"${x}"`).join(", ")}) is disabled too, so it passes every item on as if approved.`
          : "";
        out.push({
          title: single
            ? `Approval "${a.name}" is disabled: "${first.name}" runs without it`
            : `Approval "${a.name}" is disabled: "${first.name}" and ${more ? "over " : ""}${acts.length - 1} more actions run without it`,
          severity: strong ? "HIGH" : "MEDIUM",
          confidence: "high",
          method: "heuristic",
          detail: `"${a.name}" is switched off (disabled), and n8n passes items straight through a disabled node: ${namesOf(acts, more)} ${single ? "runs" : "run"} without anyone being asked.${checkText} Enable the approval, or remove it and the action if it is no longer wanted.`,
          evidence: [nodeEvidence(a, "disabled: true", ["disabled"])],
        });
      }
    }
    if (flowApprovals.length === 0) continue;

    const all_ = reachableMain(wf, triggers);
    const order = nodeOrder(wf);
    // Walks that are the same from every approval, memoised per node (one walk per approval was
    // quadratic). actionsFrom semantics: through everything but approvals and Stop-and-Error.
    const actionWalk = (hit: (n: N8nNode) => boolean) =>
      memoWalk({
        step: (x) => {
          const n = byName.get(x);
          if (!n) return "stop";
          if (!n.disabled && (isApprovalNode(n) || /\.stopAndError$/i.test(n.type))) return "stop";
          return !n.disabled && gateActs(wf, n) && hit(n) ? "hitPass" : "pass";
        },
        next: (x) => successTargets(wf, byName.get(x), x),
        key: (x) => order.get(byName.get(x)!)!,
        cap: 1,
      });
    let anyAction: ReturnType<typeof memoWalk> | undefined;
    let liveAction: ReturnType<typeof memoWalk> | undefined;
    let workflowActs: boolean | undefined;
    const anyApprovalRuns = flowApprovals.some((x) => all_.has(x.name));
    const timeoutWalk = unansweredWalk(wf, byName, true);
    const walks: ApprovalWalks = {
      firstActs: actionWalker(wf, byName, true),
      allActs: actionWalker(wf, byName, false),
      decisions: new Map(),
    };
    // (f) per parent output: the targets whose walk finds an action, and per such target what it
    // reaches (a target that leads into the approval runs before it, not beside it).
    const actingTargets = new Map<readonly string[], string[]>();
    const reachOf = new Map<string, Set<string>>();

    for (const a of flowApprovals) {
      // b) never runs. Only a gap when an action it was meant to guard still runs from a trigger
      // another way; an orphaned branch whose action never runs either is just dead wiring.
      if (!all_.has(a.name)) {
        const outs = successTargets(wf, a, a.name);
        const live = outs.length
          ? // wired to actions: only when one of them still runs from a trigger another way
            (liveAction ??= actionWalk((g) => all_.has(g.name)))(outs).names.length > 0
          : // wired to nothing: a gap only when the workflow acts and no approval of it runs at
            // all; beside approvals that do run, it is a leftover copy (blind labels, 10 Dec 2026)
            !/(Tool|Hitl)$/i.test(a.type) &&
            !anyApprovalRuns &&
            (workflowActs ??= nodes.some((x) => all_.has(x.name) && gateActs(wf, x)));
        if (!live) continue;
        out.push({
          title: `Approval "${a.name}" is never reached from a trigger`,
          severity: "MEDIUM",
          confidence: "medium",
          method: "heuristic",
          detail:
            "No trigger leads to this approval step, so it never runs, but an action after it can still be reached from a trigger another way and runs without the approval.",
          evidence: [nodeEvidence(a, "not reachable from any trigger", ["type"])],
        });
        continue;
      }
      // The walks below start after the approval: of its upstream, they can only meet the nodes
      // in a cycle with it.
      const stopAt = cycleMates(wf, a.name);
      const after = successTargets(wf, a, a.name).filter((x) => !stopAt.has(x));
      // f) the approval guards nothing: no action follows it on any branch, while an action starts
      // beside it from the same step (parallel branches run without waiting for the answer).
      if (
        approvalTypeOf(a) === "double" &&
        textOf(a.parameters.responseType ?? "approval") === "approval" &&
        !(anyAction ??= actionWalk(() => true))(after).names.length
      ) {
        const beside = new PrefixBuilder<N8nNode>((x) => x.name, MAX_WALK_RESULTS);
        const parents = [...new Set(mainSources(wf, a.name))]
          .map((x) => byName.get(x))
          .filter((p): p is N8nNode => p !== undefined && !p.disabled)
          .sort((p, q) => order.get(p)! - order.get(q)!);
        for (const p of parents) {
          // Parallel means the same output: an IF's other branch or a loop's "done" output is an
          // alternative route, not one that runs at the same time.
          const output = (wf.mainOutputs[p.name] ?? []).find((t) => t.includes(a.name));
          if (!output) continue;
          let acting = actingTargets.get(output);
          if (!acting)
            actingTargets.set(
              output,
              (acting = [...new Set(output)].filter((t) => walks.firstActs([t]).items.length)),
            );
          // The old walk stopped at the approval's upstream: a target that reaches the approval
          // finds nothing, and nothing a target that does not reach it meets can reach it either.
          const others = new Set(
            acting.filter((t) => {
              if (t === a.name) return false;
              let r = reachOf.get(t);
              if (!r) reachOf.set(t, (r = reachableMain(wf, [t])));
              return !r.has(a.name);
            }),
          );
          if (others.size) beside.addAll(walks.firstActs(output.filter((t) => others.has(t))));
        }
        const { items: parallel, more: moreBeside } = beside.done();
        for (const x of parallel.slice(0, MAX_ACTIONS_PER_APPROVAL))
          out.push({
            title: `"${x.name}" runs beside approval "${a.name}" without waiting for the answer`,
            severity: sideEffect(x, false) === "writes" ? "MEDIUM" : "HIGH",
            confidence: "medium",
            method: "heuristic",
            detail: `"${a.name}" and "${x.name}" are started by the same step on parallel branches, and nothing that acts follows the approval. The action runs straight away, whatever the answer. Connect it after the approval's approved branch.`,
            evidence: [
              nodeEvidence(x, `parallel to "${a.name}", which leads to no action`, ["type"]),
            ],
          });
        const rest = parallel.slice(MAX_ACTIONS_PER_APPROVAL);
        if (rest.length)
          out.push({
            title: `${moreBeside ? "Over " : ""}${rest.length} more actions run beside approval "${a.name}" without waiting for the answer`,
            severity: rest.some((x) => sideEffect(x, false) !== "writes") ? "HIGH" : "MEDIUM",
            confidence: "medium",
            method: "heuristic",
            detail: `Besides the ${MAX_ACTIONS_PER_APPROVAL} reported one by one, ${namesOf(rest, moreBeside)} are started by the same step as "${a.name}" on parallel branches, and nothing that acts follows the approval. They run straight away, whatever the answer. Connect them after the approval's approved branch.`,
            evidence: [
              nodeEvidence(a, `${moreBeside ? "over " : ""}${rest.length} more parallel actions`, [
                "type",
              ]),
            ],
          });
      }
      // e) the approval continues when it fails: if the message cannot be sent (expired token,
      // archived channel, rate limit), the next node gets an error item without an answer. A check
      // of data.approved then takes the Decline route, so only what runs on Decline is at risk;
      // for an Approve/Decline approval (c) below already reports that.
      if (a.onError === "continueRegularOutput" && approvalTypeOf(a) !== "double") {
        const next = declineReachesAction(wf, a, byName, stopAt, walks).items;
        if (next.length)
          out.push({
            title: `Approval "${a.name}" lets "${next[0]!.node.name}" run when the approval message fails`,
            severity: "MEDIUM",
            confidence: "medium",
            method: "heuristic",
            detail:
              'The approval node is set to continue on error ("On Error: Continue" or the older "Continue On Fail"). If the approval message cannot be sent, the workflow does not wait and the next step runs without anyone being asked. Set it to "Stop Workflow", or route the error output to an alert.',
            evidence: [nodeEvidence(a, "onError: continueRegularOutput", ["type"])],
          });
      }
      // h) the approval gives up after a time limit (Limit Wait Time): n8n then resumes the run with
      // the waiting node disabled, so its input goes on to the next node with no answer. For an
      // Approve-only approval nothing else separates "approved" from "timed out"; an Approve/Decline
      // approval with no check is (c)'s finding already.
      const limit = isRecord(a.parameters.options) ? a.parameters.options.limitWaitTime : undefined;
      if (
        isRecord(limit) &&
        isRecord(limit.values) &&
        approvalTypeOf(a) !== "double" &&
        textOf(a.parameters.responseType ?? "approval") === "approval"
      ) {
        const { acts, more, strong } = timeoutWalk(after);
        if (acts.length)
          out.push({
            title: `Approval "${a.name}" lets "${acts[0]!.name}" run when the approval times out`,
            severity: strong ? "HIGH" : "MEDIUM",
            confidence: "medium",
            method: "heuristic",
            detail: `"${a.name}" has a time limit (Limit Wait Time). When nobody answers in time, n8n resumes the workflow and passes the items on without an answer, so ${namesOf(acts, more)} ${acts.length === 1 && !more ? "runs" : "run"} unapproved. Add an IF on the approval result (data.approved) before the action, or remove the time limit.`,
            evidence: [
              nodeEvidence(a, "options.limitWaitTime set, answer not checked", [
                "parameters",
                "options",
                "limitWaitTime",
              ]),
            ],
          });
      }
      // c) the answer is not checked: approve/decline, then straight into an action
      const p = a.parameters;
      const responseType = textOf(p.responseType ?? "approval");
      const approvalType =
        isRecord(p.approvalOptions) && isRecord(p.approvalOptions.values)
          ? p.approvalOptions.values.approvalType
          : undefined;
      if (responseType === "approval" && approvalType === "double") {
        const { items: reached, more } = declineReachesAction(wf, a, byName, stopAt, walks);
        for (const f of reached.slice(0, MAX_ACTIONS_PER_APPROVAL)) {
          const strong = sideEffect(f.node, false) !== "writes";
          // Round 6: a message to the team's own chat (a fixed Slack, Teams, Discord or Telegram
          // channel), such as a summary or "request handled": nothing is changed or sent outside.
          if (internalChatNotice(f.node)) {
            out.push({
              title: `"${f.node.name}" posts to a team chat after "${a.name}" whatever the answer`,
              severity: "INFO",
              confidence: "medium",
              method: "manual_review",
              detail: `"${f.node.name}" runs after Approve and Decline alike, but it only posts a message to a chat channel fixed in the workflow (the team's own), and changes or sends nothing outside. Check that the message does not claim the request was approved; connect it after an IF on the answer if it should.`,
              evidence: [
                nodeEvidence(f.node, `runs after "${a.name}" without a check on the answer`, [
                  "type",
                ]),
              ],
            });
            continue;
          }
          out.push({
            title: f.declineOnly
              ? `"${f.node.name}" runs after Decline of "${a.name}", not after Approve`
              : f.via
                ? `"${f.node.name}" runs after both Approve and Decline of "${a.name}"`
                : `Approval "${a.name}" is not checked before "${f.node.name}" runs`,
            severity: strong ? "HIGH" : "MEDIUM",
            confidence: f.via ? "high" : "medium",
            method: "heuristic",
            detail: f.via
              ? `The answer is checked in "${f.via}", but this action is on the branch that runs after Decline (or is reached from it). Connect the action to the approved branch only.`
              : "The approval offers Approve and Decline, but nothing checks the answer before this action: it runs after Decline too. Add an IF on the approval result (data.approved) and connect the action to its true branch only.",
            evidence: [
              nodeEvidence(
                f.node,
                f.via
                  ? `runs on the Decline branch of "${f.via}" after "${a.name}"`
                  : `runs after "${a.name}" without a check on the answer`,
                ["type"],
              ),
            ],
          });
        }
        const rest = reached
          .slice(MAX_ACTIONS_PER_APPROVAL)
          .map((f) => f.node)
          .filter((x) => !internalChatNotice(x));
        if (rest.length)
          out.push({
            title: `Approval "${a.name}" does not stop ${more ? "over " : ""}${rest.length} more actions after Decline`,
            severity: rest.some((x) => sideEffect(x, false) !== "writes") ? "HIGH" : "MEDIUM",
            confidence: "medium",
            method: "heuristic",
            detail: `Besides the ${MAX_ACTIONS_PER_APPROVAL} reported one by one, ${namesOf(rest, more)} also run after Decline of "${a.name}" (nothing checks the answer before them, or they are on the Decline branch). Add an IF on the approval result (data.approved) and connect the actions to its true branch only.`,
            evidence: [
              nodeEvidence(
                a,
                `${more ? "over " : ""}${rest.length} more actions run after Decline`,
                ["type"],
              ),
            ],
          });
      }
    }

    // d) the very action an approval guards (the first one on its approved route) is also reached
    // from a trigger by a route with no approval on it. Only that same node: other actions on other
    // routes are alerts, logs and other processes (labelled sample, 7 Dec 2026: 0 of 30 material).
    // Each action goes with the first approval that guards it; a later approval's walk stops at the
    // names an earlier one walked, so all walks together are linear.
    const guarded = new Map<string, { node: N8nNode; approval: N8nNode }>();
    const walked = new Set<string>();
    for (const a of flowApprovals) {
      if (!all_.has(a.name)) continue;
      for (const g of approvedFirstActions(wf, a, byName, cycleMates(wf, a.name), walked))
        if (!guarded.has(g.name) && sideEffect(g, false) !== "writes" && !usesAnswer(g))
          guarded.set(g.name, { node: g, approval: a });
    }
    if (guarded.size) {
      // A Merge on the approved route waits for that route's items: going through it is not a
      // way around the approval.
      const afterApproval = downstreamOf(
        wf,
        flowApprovals.map((a) => a.name),
      );
      const blocked = new Set(flowApprovals.map((a) => a.name));
      for (const x of afterApproval)
        if (/\.merge$/i.test(byName.get(x)?.type ?? "")) blocked.add(x);
      // A trigger that reaches the guarding approval itself and also goes around it splits there on
      // purpose (an IF "anything to review?" sends clean results straight on): not a second way in.
      // A Manual Trigger is a person testing in the editor.
      const toGuarded = reachingMain(wf, guarded.keys());
      const starts = triggerNodes(wf)
        .filter((t) => !MANUAL_TRIGGER_RE.test(t.type) && toGuarded.has(t.name))
        .slice(0, MAX_TRIGGER_WALKS);
      // Unless nothing on that route can make the split: when the trigger reaches the guarded
      // node straight, or only through nodes that pass every item on (a Set, a No-op), every item
      // runs the action before anyone answers, and the approval only asks afterwards.
      let straight: Set<string> | undefined;
      const bypass = new Map<string, string>();
      for (const t of starts) {
        let reach: Set<string> | undefined;
        let direct: Set<string> | undefined;
        for (const x of reachableMain(wf, [t.name], blocked)) {
          const g = guarded.get(x);
          if (!g || bypass.has(x)) continue;
          if (!(reach ??= reachableMain(wf, [t.name])).has(g.approval.name)) bypass.set(x, t.name);
          else {
            straight ??= new Set(
              wf.nodes
                .filter((n) => !guarded.has(n.name) && !PASS_THROUGH_TYPE_RE.test(n.type))
                .map((n) => n.name),
            );
            if (!direct) {
              const stop = new Set(straight);
              stop.delete(t.name);
              direct = reachableMain(wf, [t.name], stop);
            }
            if (direct.has(x)) bypass.set(x, t.name);
          }
        }
      }
      for (const [name, { node: g, approval: a }] of guarded) {
        const t = bypass.get(name);
        if (t === undefined) continue;
        out.push({
          title: `"${g.name}" also runs from trigger "${t}" without approval "${a.name}"`,
          severity: "HIGH",
          confidence: "medium",
          method: "heuristic",
          detail: `"${g.name}" is the action that approval "${a.name}" guards, but a route from "${t}" reaches the same node without passing any approval, so on that route it runs with nobody asked. Put the approval on that route too, or give it its own action node.`,
          evidence: [nodeEvidence(g, `reached from "${t}" without "${a.name}"`, ["type"])],
        });
      }
    }
  }
  return out;
}

// NIV-011 (n8n) ---------------------------------------------------------------

/** Longest text read as an expression-mode JSON body. */
const MAX_EXPRESSION_JSON_CHARS = 64 * 1024;

/**
 * JSON text with each {{ }} expression made harmless: "{{}}" inside a string (the value is then
 * skipped as an expression), null outside one ("count": {{ $json.n }}). Quotes inside an expression
 * are skipped with it. Undefined when the text is too long or an expression is not closed. Linear.
 */
function blankJsonExpressions(text: string): string | undefined {
  if (text.length > MAX_EXPRESSION_JSON_CHARS) return undefined;
  let out = "";
  let inString = false;
  for (let i = 0; i < text.length; i++) {
    const c = text[i]!;
    if (c === "{" && text[i + 1] === "{") {
      const end = text.indexOf("}}", i + 2);
      if (end < 0) return undefined;
      out += inString ? "{{}}" : "null";
      i = end + 1;
      continue;
    }
    if (inString && c === "\\") {
      out += c + (text[i + 1] ?? "");
      i++;
      continue;
    }
    if (c === '"') inString = !inString;
    out += c;
  }
  return out;
}
// sessionKey: the conversation ID of n8n's chat-memory nodes, not a credential.
const AUTH_HEADER_RE =
  /^(authorization|proxy-authorization|x-api-key|api-key|apikey|x-auth-token|cookie)$/i;
const N8N_AUTH_MODE_KEYS =
  /^(authentication|genericAuthType|nodeCredentialType|authType|authenticationMethod|sessionKey)$/;

export function n8nSecrets(docs: ParsedDocument[]): RawFinding[] {
  const out: RawFinding[] = [];
  for (const wf of all(docs)) {
    for (const n of wf.nodes) {
      const seen = new Set<string>();
      // Name/value header & query pairs (HTTP Request node format)
      const push = (
        path: (string | number)[],
        key: string,
        value: string,
        c: {
          severity: "HIGH" | "MEDIUM" | "INFO";
          confidence: "high" | "medium";
          method: "static" | "heuristic" | "manual_review";
          reason: string;
        },
      ) => {
        const id = `${n.name}|${value}`; // one finding per value and node, whichever key leads to it
        if (seen.has(id)) return;
        if (notACredential(key, value, c.method)) return;
        seen.add(id);
        out.push({
          title: `Literal credential in n8n node "${n.name}" (${key || "value"})`,
          severity: c.severity,
          confidence: c.confidence,
          method: c.method,
          detail: `Value not shown: ${c.reason}. Use an n8n credential instead of a hard-coded value; exported workflows are shared and committed.`,
          secretValues: secretParts(value),
          evidence: [
            evidenceAt(wf.doc, path, `${wf.name} › ${n.name} ${key || "parameter"} = ${REDACTED}`),
          ],
        });
      };
      // Key/value pairs inside a value: JSON-mode headers/body/query and URL query strings.
      const nested = (path: (string | number)[], value: string) => {
        // An expression-mode JSON body ("={ \"api_key\": \"…\", \"email\": \"{{ $json.email }}\" }")
        // is read with its {{ }} parts blanked: the literal fields in it are sent as written
        // (recall test 10 Dec 2026, K13).
        const expressionJson = /^=\s*[[{]/.test(value) && value.includes("{{");
        const json = expressionJson ? blankJsonExpressions(value.replace(/^=\s*/, "")) : value;
        if (json !== undefined && /^\s*[[{]/.test(json)) {
          try {
            walkStrings(JSON.parse(json), path, (v, _p, k) => {
              if (/\{\{|^=/.test(v) || N8N_AUTH_MODE_KEYS.test(k)) return;
              if (expressionJson && isPlaceholderSecret(v)) return;
              const c = classifySecret(k, v);
              if (c)
                push(
                  path,
                  k,
                  v,
                  AUTH_HEADER_RE.test(k) && c.severity !== "INFO"
                    ? { ...c, severity: "HIGH", confidence: "high" }
                    : c,
                );
            });
          } catch {
            /* not JSON */
          }
        }
        // Expressions in a URL ("symbol={{ $json.stock }}") contain spaces; blank them out so the
        // literal parameters after them ("&apikey=…") are still read (blind sample 3, 7 Dec 2026).
        const q = /^=?\s*https?:\/\/[^\s?#]+\?([^#\s]+)/.exec(replaceExpressions(value, "{{}}"));
        if (q)
          for (const [k, v] of new URLSearchParams(q[1]!)) {
            if (/\{\{|^=|^\$/.test(v)) continue;
            const c = classifySecret(k, v);
            if (c) push(path, k, v, c);
          }
        // A form body typed as raw text: "grant_type=client_credentials&client_secret=…".
        const form = replaceExpressions(value, "{{}}").replace(/^=/, "");
        if (FORM_BODY_RE.test(form))
          for (const [k, v] of new URLSearchParams(form)) {
            if (!v || /\{\{|^=|^\$/.test(v)) continue;
            const c = classifySecret(k, v);
            if (c) push(path, k, v, c);
          }
      };
      // "const API_KEY = '…'" in code or in an expression: a literal under a secret-like name. Known
      // formats are reported for the whole value already; this adds generated-looking values only.
      const assignments = (path: (string | number)[], code: string) => {
        for (const a of literalAssignments(code)) {
          if (N8N_AUTH_MODE_KEYS.test(a.key) || sessionName(a.key)) continue;
          const c = classifySecret(a.key, a.value);
          if (c && c.method === "heuristic" && generatedValue(a.value))
            push(path, a.key, a.value, c);
        }
      };
      walkStrings(n.parameters, [...n.path, "parameters"], (raw, path, key) => {
        // Expression mode with no {{ }} ("=abc123…") sends the text after "=" as it is: a literal.
        const value = /^=(?![\s\S]*\{\{)/.test(raw) ? raw.slice(1) : raw;
        nested(path, value);
        if (value.startsWith("=") || value.includes("{{")) {
          // An expression: only its literal parts count, and only known credential formats
          // ("Bearer sk-live…" pasted next to an expression).
          // The string literals inside {{ }} count too, joined where they are concatenated:
          // ={{ 'Bearer ' + 'sk-…' }} sends a literal token.
          const parts = expressionLiteralParts(value);
          const literal = parts.text.replace(/^=/, "");
          const known = secretMatches(literal);
          if (known.length)
            push(path, key, known[0]!, {
              severity: "HIGH",
              confidence: "high",
              method: "static",
              reason: `matches known format: ${detectSecretFormats(literal).join(", ")}`,
            });
          for (const inner of parts.inner) assignments(path, inner);
          return;
        }
        if (CODE_PARAM_RE.test(key)) assignments(path, value);
        // Login-mode selectors ("genericCredentialType", "httpHeaderAuth", …) name how a node
        // authenticates (the secret itself lives in n8n's credential store); see N8N_AUTH_MODE_KEYS.
        if (N8N_AUTH_MODE_KEYS.test(key)) return;
        const parent = path.slice(0, -1);
        let effectiveKey = key;
        if (key === "value") {
          const sibling = n.parameters && lookup(n, parent.slice(n.path.length + 1), "name");
          if (typeof sibling === "string") effectiveKey = sibling;
        }
        const authHeader = AUTH_HEADER_RE.test(effectiveKey);
        const literalHeader =
          authHeader &&
          !PLACEHOLDER_RE.test(value) &&
          !isPlaceholderSecret(value) &&
          value.length >= 8;
        const c0 = classifySecret(effectiveKey, value);
        // A literal value in an auth header is a credential whatever its length: same severity
        // for 8 and for 40 characters (it was MEDIUM above 12 characters and HIGH below).
        // Round 8: a key that is public by design (INFO: a Supabase publishable key in the "apikey"
        // header) keeps its own level.
        const c =
          c0 && authHeader && c0.severity !== "INFO"
            ? { ...c0, severity: "HIGH" as const, confidence: "high" as const }
            : (c0 ??
              (literalHeader
                ? {
                    severity: "HIGH" as const,
                    confidence: "high" as const,
                    method: "static" as const,
                    reason: "literal credential header",
                  }
                : undefined));
        if (!c) return;
        push(path, effectiveKey, value, c);
      });
    }
    out.push(...savedDataSecrets(wf));
  }
  return out;
}

const UUID_RE = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i;
const JWT_RE = /\beyJ[A-Za-z0-9_-]{8,4096}\.[A-Za-z0-9_-]{8,4096}\.[A-Za-z0-9_-]{8,4096}/g;

/**
 * Values the secret checks would report that are not credentials (blind labels, 10 Dec 2026):
 * - a UUID under an identifier name read only for its name ("sessionId", "instanceId"): it names a
 *   session or record (OpenWA, WAHA), the login is in the node's credential;
 * - a token shaped like a JWT whose header has no "alg" (Amazon's "dib=" search parameter in a
 *   product URL), outside a secret-named field: every signed or encrypted JWT names its algorithm.
 */
function notACredential(key: string, value: string, method: string): boolean {
  if (method === "heuristic" && keyWords(key).at(-1) === "id" && UUID_RE.test(value.trim()))
    return true;
  if (method === "static" && !isSecretLikeKey(key)) {
    const formats = detectSecretFormats(value);
    if (formats.length === 1 && formats[0] === "JSON Web Token") {
      const tokens = [...value.matchAll(JWT_RE)].map((m) => m[0]);
      return tokens.length > 0 && tokens.every((t) => !jwtHeaderNamesAlg(t));
    }
  }
  return false;
}
function jwtHeaderNamesAlg(token: string): boolean {
  try {
    const b64 = token.split(".")[0]!.replace(/-/g, "+").replace(/_/g, "/");
    const header: unknown = JSON.parse(atob(b64 + "=".repeat((4 - (b64.length % 4)) % 4)));
    return isRecord(header) && typeof header.alg === "string";
  } catch {
    return true; // not readable: keep it
  }
}

/**
 * A key whose last word is a bare "session" (wahaSession, session): in code and saved state it
 * names a chat or WhatsApp session (WAHA), not a session secret; sessionId, sessionToken and
 * sessionKey are still read.
 */
function sessionName(key: string): boolean {
  return keyWords(key).at(-1) === "session";
}

/** Parameters that hold program code (Code, Function and AI code tool nodes). */
const CODE_PARAM_RE = /^(jsCode|pythonCode|functionCode|code)$/;

/** "a=1&b=2" with at least two pairs and no spaces: a raw form-encoded body. */
const FORM_BODY_RE = /^[\w.%[\]-]{1,128}=[^&\s]*(?:&[\w.%[\]-]{1,128}=[^&\s]*)+$/;

/**
 * name = 'literal' and name: 'literal' (also "name": "…" and 'x-api-key': '…'), not == or =>.
 * Name and value are bounded and a value stops at a quote or line end, so the scan is linear.
 */
const ASSIGNMENT_RE =
  /(?<![\w$])["']?([A-Za-z_$][\w$-]{0,63})["']?\s{0,4}(?:=(?![=>])|:)\s{0,4}(["'`])([^"'`\\\r\n]{8,512})\2/g;

/**
 * A value that looks generated, not written: high entropy and a run of 12+ letters and digits that
 * mixes both. "basic_auth_adapter_2024" and UUIDs (request ids, Postman's cache token) are not.
 */
export function generatedValue(v: string): boolean {
  return (
    looksLikeCredential(v) &&
    /(?=[A-Za-z0-9]{0,63}[0-9])(?=[A-Za-z0-9]{0,63}[A-Za-z])[A-Za-z0-9]{12,}/.test(v) &&
    !/^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i.test(v)
  );
}

function literalAssignments(code: string): { key: string; value: string }[] {
  const out: { key: string; value: string }[] = [];
  for (const m of code.matchAll(ASSIGNMENT_RE)) out.push({ key: m[1]!, value: m[3]! });
  return out;
}

/**
 * An expression split into the text n8n sends as it is and the code inside each "{{ … }}". `text`
 * keeps the literal parts and, in place of each expression, its string literals: joined when only
 * "+" stands between them, otherwise separated by a space.
 */
function expressionLiteralParts(value: string): { text: string; inner: string[] } {
  let text = "";
  const inner: string[] = [];
  let i = 0;
  for (;;) {
    const open = value.indexOf("{{", i);
    const close = open === -1 ? -1 : value.indexOf("}}", open + 2);
    if (close === -1) return { text: text + value.slice(i), inner };
    const code = value.slice(open + 2, close);
    inner.push(code);
    text += `${value.slice(i, open)}${SEP}${joinedStringLiterals(code)}${SEP}`;
    i = close + 2;
  }
}

/**
 * Between parts that are not concatenated: whitespace and quotes, which no credential pattern reads
 * across, so "Bearer " and an unrelated later literal such as a node name do not join into a token.
 */
const SEP = "\n'\n";

function joinedStringLiterals(code: string): string {
  let out = "";
  let joinable = false; // only whitespace and "+" since the last literal
  for (let i = 0; i < code.length; i++) {
    const q = code[i]!;
    if (q !== "'" && q !== '"' && q !== "`") {
      if (!/[\s+]/.test(q)) joinable = false;
      continue;
    }
    let j = i + 1;
    let lit = "";
    while (j < code.length && code[j] !== q) {
      if (code[j] === "\\") j++;
      lit += code[j] ?? "";
      j++;
    }
    out += (joinable ? "" : SEP) + lit;
    joinable = true;
    i = j;
  }
  return out;
}

/** At most this many findings per workflow from pinned and static data (each costs a line lookup). */
const MAX_SAVED_DATA_FINDINGS = 10;

/**
 * Credentials in pinned test data and static data (audit C17, E09). Every string is checked for
 * known credential formats. Under a "headers" object, credential header names count too (a captured
 * webhook request). Static data is the workflow's own state, where Code nodes cache tokens, so a
 * generated-looking value under a secret-like key counts there; in pinned data such keys are mostly
 * sample payload fields ("token", "password" in a form submission) and are not read.
 */
function savedDataSecrets(wf: N8nWorkflow): RawFinding[] {
  const out: RawFinding[] = [];
  let more = 0;
  for (const saved of savedDataOf(wf)) {
    const seen = new Set<string>();
    walkStrings(saved.value, saved.path, (v, path, key) => {
      const rel = path.slice(saved.path.length);
      const inHeaders = rel.length >= 2 && rel[rel.length - 2] === "headers";
      const known = secretMatches(v);
      let c: ReturnType<typeof classifySecret>;
      if (known.length)
        c = {
          severity: "HIGH",
          confidence: "high",
          method: "static",
          reason: `matches known format: ${detectSecretFormats(v).join(", ")}`,
        };
      else if (inHeaders && (AUTH_HEADER_RE.test(key) || isCredentialHeaderName(key))) {
        // A Cookie header holds several "name=value" pairs: judged as cookies, not as one token.
        const h = classifySecret(/^cookie$/i.test(key) ? "cookie" : "token", v);
        c = h && (h.severity === "INFO" ? h : { ...h, severity: "HIGH" });
      } else if (inHeaders && isSecretLikeKey(key)) c = classifySecret(key, v);
      else if (
        saved.key === "staticData" &&
        !N8N_AUTH_MODE_KEYS.test(key) &&
        !sessionName(key) &&
        looksLikeCredential(v)
      )
        c = classifySecret(key, v);
      if (!c) return;
      const node = saved.key === "pinData" ? textOf(rel[0]) : "";
      const id = `${node}|${v}`;
      if (seen.has(id)) return;
      seen.add(id);
      if (out.length >= MAX_SAVED_DATA_FINDINGS) {
        more++;
        return;
      }
      const name = key || "value";
      out.push({
        title:
          saved.key === "pinData"
            ? `Credential in pinned data of n8n node "${node}" (${name})`
            : `Credential in n8n workflow static data (${name})`,
        severity: c.severity,
        confidence: c.confidence,
        method: c.method,
        detail:
          saved.key === "pinData"
            ? `Value not shown: ${c.reason}. Pinned test data is saved in the workflow and exported with it; a captured request keeps its real credentials. Unpin the data or remove the value before sharing the workflow, and rotate the credential.`
            : `Value not shown: ${c.reason}. Static data is saved in the workflow and exported with it. Keep tokens in n8n credentials, not in workflow static data, and rotate this one.`,
        secretValues: [...new Set([...secretParts(v), ...known])],
        evidence: [evidenceAt(wf.doc, path, `${wf.name} › ${saved.key} ${name} = ${REDACTED}`)],
      });
    });
  }
  if (more > 0 && out.length) {
    const last = out[out.length - 1]!;
    last.detail = `${last.detail ?? ""} ${more} more value(s) in pinned or static data of this workflow are not listed.`;
  }
  return out;
}

/**
 * Every "{{ … }}" in `value` replaced by `by`, as `value.replace(/\{\{[\s\S]*?\}\}/g, by)` would,
 * in one pass: the regular expression rescans to the end of the string from every unclosed "{{",
 * which made a long run of braces quadratic (audit R4).
 */
function replaceExpressions(value: string, by: string): string {
  let out = "";
  let i = 0;
  for (;;) {
    const open = value.indexOf("{{", i);
    const close = open === -1 ? -1 : value.indexOf("}}", open + 2);
    if (close === -1) return out + value.slice(i);
    out += value.slice(i, open) + by;
    i = close + 2;
  }
}

function lookup(n: N8nNode, rel: (string | number)[], key: string): unknown {
  let cur: unknown = n.parameters;
  for (const seg of rel) {
    if (Array.isArray(cur)) cur = cur[seg as number];
    else if (isRecord(cur)) cur = cur[seg as string];
    else return undefined;
  }
  return isRecord(cur) ? cur[key] : undefined;
}

// NIV-012 (n8n) ---------------------------------------------------------------

/** Header and query parameter names that carry a credential. */
const N8N_CREDENTIAL_PARAM_RE =
  /authori[sz]ation|cookie|token|secret|passw(or)?d|api[-_]?key|access[-_]?key|^key$|[-_]key$|session|bearer|^auth$|x-auth/i;

/** Body field names that carry a sign-in. */
const BODY_CREDENTIAL_RE =
  /^(client[-_]?secret|passw(or)?d|api[-_]?key|access[-_]?token|refresh[-_]?token|secret|private[-_]?key)$/i;
const BODY_CREDENTIAL_JSON_RE =
  /["'](client[-_]?secret|passw(or)?d|api[-_]?key|access[-_]?token|refresh[-_]?token|private[-_]?key)["']\s*:\s*["'][^"'\s<]/i;

/**
 * The request carries a credential: the node signs in (authentication other than none), its URL
 * has user:password or a key in the query string, or a header or query parameter is named like a
 * credential and has a value. A transport weakness then exposes that credential, not only the data.
 */
function n8nSendsCredential(n: N8nNode, url: URL | undefined): boolean {
  const auth = n.parameters.authentication;
  if (typeof auth === "string" && auth !== "" && auth !== "none") return true;
  if (url && (url.username || url.password)) return true;
  if (url)
    for (const [k, v] of url.searchParams)
      if (N8N_CREDENTIAL_PARAM_RE.test(k) && !placeholderSecret(v)) return true;
  for (const key of [
    "headerParameters",
    "queryParameters",
    "headerParametersUi",
    "queryParametersUi",
  ]) {
    const block = n.parameters[key];
    const list = isRecord(block) ? (block.parameters ?? block.parameter) : undefined;
    if (!Array.isArray(list)) continue;
    for (const p of list)
      if (
        isRecord(p) &&
        typeof p.name === "string" &&
        N8N_CREDENTIAL_PARAM_RE.test(p.name) &&
        p.value !== undefined &&
        p.value !== null &&
        p.value !== "" &&
        !(typeof p.value === "string" && placeholderSecret(p.value))
      )
        return true;
  }
  // A sign-in in the body: client_secret, password, api_key (a token request with the certificate
  // check off; round 4 sampling). Stricter names than for headers: "page_token" is not one.
  for (const key of ["bodyParameters", "bodyParametersUi"]) {
    const block = n.parameters[key];
    const list = isRecord(block) ? (block.parameters ?? block.parameter) : undefined;
    if (!Array.isArray(list)) continue;
    for (const p of list)
      if (
        isRecord(p) &&
        typeof p.name === "string" &&
        BODY_CREDENTIAL_RE.test(p.name) &&
        typeof p.value === "string" &&
        !placeholderSecret(p.value)
      )
        return true;
  }
  for (const key of ["jsonBody", "body", "bodyParametersJson"]) {
    const v = n.parameters[key];
    if (typeof v === "string" && BODY_CREDENTIAL_JSON_RE.test(v)) return true;
  }
  for (const key of ["jsonHeaders", "jsonQuery", "headerParametersJson", "queryParametersJson"]) {
    const v = n.parameters[key];
    if (
      typeof v === "string" &&
      /["']?(authori[sz]ation|api[-_]?key|x-api-key|token|cookie)["']?\s*:/i.test(v)
    )
      return true;
  }
  return false;
}

/**
 * A credential value left as the template's stand-in ("your-api-key", "Bearer <token>",
 * "API_KEY_HERE", "xxx"): nothing real is sent until someone fills it in.
 */
function placeholderSecret(value: string): boolean {
  const v = value.trim().replace(/^(bearer|token|basic|apikey)\s+/i, "");
  return v === "" || PLACEHOLDER_RE.test(v) || /^(your|my)[A-Z]\w*$/.test(v);
}

/**
 * A URL host that is a stand-in the template's user replaces: isPlaceholderHost's spellings
 * ("YOUR_HOST", "api-here"), a host written as an upper-case constant with underscores
 * ("MY_HOST_OR_IP", "N8N_HOST"; URL parsing lowers it, so the text as written decides), or a
 * lower-case "my_host" / "your-server-ip" / "host_or_ip" (blind labels, 10 Dec 2026, round 4).
 * A real name ("qdrant", "my-api.example.com") is not one.
 */
function templateHost(raw: string, u: URL): boolean {
  if (isPlaceholderHost(u.hostname)) return true;
  const written = /^[a-z][a-z0-9+.-]*:\/\/(?:[^@/?#]*@)?([^/:?#]+)/i.exec(raw)?.[1] ?? "";
  if (/^[A-Z][A-Z0-9]*(?:_[A-Z0-9]+)+$/.test(written)) return true;
  return /^(?:my|your)[-_](?:host|server|ip|domain|instance|machine|nas|pc)(?:$|[-_.])|(?:^|[-_])(?:host|server)[-_]or[-_]ip(?:$|[-_.])|^ip[-_]address(?:$|\.)/i.test(
    u.hostname,
  );
}

/** Triggers that receive requests and open no outbound connection of their own. */
const INBOUND_TRIGGER_RE =
  /^(n8n-nodes-base\.(webhook|formTrigger)|@n8n\/n8n-nodes-langchain\.(chatTrigger|mcpTrigger))$/;

/**
 * A host name that stands in for one to fill in: a name with "_" that also says it is a host to
 * fill in ("ha_host", "YOUR_HOST"; a Compose service such as "qdrant_db" is a real name), "host"/"hostname"/"your-host", or the bare documentation domain itself
 * ("example.com", "www.example.org"; RFC 2606). Since round 6 a name under it ("api.example.org"),
 * *.test and *.invalid count too, as for MCP servers.
 */
function exampleHost(hostname: string): boolean {
  const h = hostname.toLowerCase().replace(/\.$/, "");
  return (
    (h.includes("_") && /host|server|domain|your|addr|(^|_)ip($|_)|url/.test(h)) ||
    /^(?:host|hostname|server|domain|your-?host|my-?host)$/.test(h) ||
    // Round 6: every name reserved for documentation and tests (RFC 2606, RFC 6761), as for MCP
    // servers and download commands: example.com and the names under it, *.test, *.invalid.
    isReservedDocHost(h)
  );
}

/**
 * The URL an expression starts with, when its scheme and host are written out before the first
 * "{{": "=https://localhost:8123/api/{{ $json.id }}". Undefined when the host itself is computed.
 */
function expressionUrl(n: N8nNode): URL | undefined {
  for (const key of ["endpointUrl", "sseEndpoint", "url"]) {
    const v = n.parameters[key];
    if (typeof v !== "string" || !v.startsWith("=")) continue;
    const m = /^=\s*([a-z][a-z0-9+.-]*:\/\/[^/?#{}\s]+)(?:[/?#]|$)/i.exec(v);
    if (!m) continue;
    try {
      return new URL(m[1]!);
    } catch {
      /* not a URL */
    }
  }
  return undefined;
}

/** The node's fixed URL, when it has one that parses; undefined for an expression or no URL. */
function fixedUrl(n: N8nNode): URL | undefined {
  for (const key of ["endpointUrl", "sseEndpoint", "url"]) {
    const v = n.parameters[key];
    if (typeof v !== "string" || v.startsWith("=")) continue;
    try {
      return new URL(v);
    } catch {
      /* not a URL */
    }
  }
  return undefined;
}

export function n8nTransport(docs: ParsedDocument[]): RawFinding[] {
  const out: RawFinding[] = [];
  for (const wf of all(docs)) {
    for (const n of activeNodes(wf)) {
      const mcp = N8N_TYPES.mcpClient.test(n.type);
      if (mcp || N8N_TYPES.httpRequest.test(n.type)) {
        for (const key of ["endpointUrl", "sseEndpoint", "url"]) {
          const v = n.parameters[key];
          if (typeof v !== "string" || v.startsWith("=")) continue;
          let u: URL;
          try {
            u = new URL(v);
          } catch {
            continue; // not a URL
          }
          // "http:/YOUR_HOST_HERE/x", "http://your-api.com", "http://MY_HOST_OR_IP:32400": an
          // unfilled template value.
          if (u.protocol !== "http:" || isLocalHost(u.hostname) || templateHost(v, u)) continue;
          // Round 7: "http://xx.xx.xx.xx:5678": an address written as a stand-in; no server is
          // there, so the template's user picks the real address (and can pick https).
          if (isPlaceholderAddress(u.hostname)) {
            out.push({
              title: `n8n node "${n.name}" calls a placeholder host over plain HTTP`,
              severity: "INFO",
              confidence: "medium",
              method: "manual_review",
              detail:
                "The host is an address written as a stand-in to fill in (such as xx.xx.xx.xx), so this reads as a template. Use an https:// URL when filling it in.",
              evidence: [
                nodeEvidence(n, `${key}: http://${u.host}${u.pathname}`, ["parameters", key]),
              ],
            });
            continue;
          }
          // Round 5: "http://ha_host:8123", "http://example.com/api": a stand-in to fill in.
          // A credential sent this way stays reported (LOW): the scheme is the author's, and it
          // usually survives the host being filled in (corpus self-check, round 5).
          if (exampleHost(u.hostname)) {
            const signsIn = n8nSendsCredential(n, u);
            out.push({
              title: `n8n node "${n.name}" calls a placeholder host over plain HTTP`,
              severity: signsIn ? "LOW" : "INFO",
              confidence: "medium",
              ...(signsIn ? {} : { method: "manual_review" as const }),
              detail: signsIn
                ? "The host is a stand-in to fill in (such as ha_host or example.com), but the node signs in over plain http://. Whoever fills in the host keeps that scheme and sends the credential in the clear: use https://."
                : "The host is a stand-in to fill in (such as ha_host or example.com), so this reads as a template. Use an https:// URL when filling it in.",
              evidence: [
                nodeEvidence(n, `${key}: http://${u.host}${u.pathname}`, ["parameters", key]),
              ],
            });
            continue;
          }
          const where = plainHttpHostClass(u.hostname);
          const credential = n8nSendsCredential(n, u);
          // A Compose service, a Kubernetes service.namespace name or a LAN address, with nothing
          // secret sent: the traffic stays on the owner's network (as for MCP servers).
          const quiet = where === "private" && !credential;
          // Round 6: a one-label service name ("http://llm-proxy:8080") with a credential: the
          // credential crosses only the owner's network in the clear, LOW as for MCP servers.
          const serviceName = credential && isSingleLabelHost(u.hostname);
          const what = mcp ? "an MCP server" : "a remote endpoint";
          out.push({
            title: quiet
              ? `n8n node "${n.name}" calls ${mcp ? "an MCP server" : "a service"} over plain HTTP on a private network`
              : `n8n node "${n.name}" calls ${what} over unencrypted HTTP`,
            // Public host: HIGH when a credential or an agent's tool traffic (MCP) crosses the
            // internet in the clear; MEDIUM when only the request data and the answer do.
            severity: quiet
              ? "INFO"
              : serviceName
                ? "LOW"
                : where === "private"
                  ? "MEDIUM"
                  : credential || mcp
                    ? "HIGH"
                    : "MEDIUM",
            confidence: "high",
            detail: quiet
              ? "The host is a private-network, container or cluster-internal name and no credential is sent to it, so the traffic stays on the owner's network. Use HTTPS if that network is shared."
              : where === "private"
                ? "The host is on a private network, but a credential is sent to it in the clear: anyone on that network can read and reuse it."
                : credential
                  ? "The request signs in over plain HTTP: anyone on the network path can read the credential and reuse it, and can change the answer."
                  : mcp
                    ? "The agent's tool calls and their results cross the internet in plain text: anyone on the path can read them and change what the tools return."
                    : "No credential is sent, but the request and its answer cross the internet in plain text: anyone on the path can read them and change the answer the workflow acts on.",
            evidence: [
              nodeEvidence(n, `${key}: http://${u.host}${u.pathname}`, ["parameters", key]),
            ],
          });
        }
      }
      const options = isRecord(n.parameters.options) ? n.parameters.options : {};
      if (options.allowUnauthorizedCerts === true || n.parameters.allowUnauthorizedCerts === true) {
        // Round 5: a webhook, form, chat or MCP trigger receives requests; it opens no outbound
        // TLS connection, so the flag checks nothing there.
        if (INBOUND_TRIGGER_RE.test(n.type)) continue;
        const u = fixedUrl(n) ?? expressionUrl(n);
        if (u && templateHost(textOf(n.parameters.url ?? u.href), u)) continue;
        // Round 7: the request goes to a plain http:// URL (written out or at the start of an
        // expression): no TLS connection is made, so there is no certificate to check and the
        // flag changes nothing. A plain-HTTP finding, where one applies, stands on its own.
        if (u?.protocol === "http:" && fixedUrl(n)) continue;
        // Round 5: a stand-in host left in a shared template ("ha_host", "example.com").
        if (u && (exampleHost(u.hostname) || isPlaceholderAddress(u.hostname))) {
          out.push({
            title: `n8n node "${n.name}" disables TLS certificate verification`,
            severity: "INFO",
            confidence: "medium",
            method: "manual_review",
            detail:
              "The URL's host is a stand-in to fill in (such as ha_host or example.com), so this reads as a template. Whoever fills it in gets a node that accepts any certificate; turn the option off unless the real server uses a self-signed certificate you trust.",
            evidence: [nodeEvidence(n, "allowUnauthorizedCerts: true", ["parameters"])],
          });
          continue;
        }
        // A mail, FTP or database node signs in with its stored login (no "authentication" field).
        const credential =
          n8nSendsCredential(n, u) ||
          (!N8N_TYPES.httpRequest.test(n.type) && n.credentialTypes.length > 0);
        const local = u !== undefined && isLocalHost(u.hostname);
        out.push({
          title: `n8n node "${n.name}" disables TLS certificate verification`,
          // A connection to this machine that carries no credential does not leave it. Elsewhere,
          // a request that sends no credential risks only its own answer: LOW (blind labels, 10 Dec
          // 2026: reviewers split LOW / INFO on credential-less public scrapes in rounds 2 and 4).
          // A credential sent with the check off stays MEDIUM.
          // Round 5: to this machine (loopback or Docker's host gateway) the connection does not
          // leave it, credential or not: nobody else is on the path to intercept it.
          severity: local ? "INFO" : credential ? "MEDIUM" : "LOW",
          confidence: "high",
          detail: local
            ? "The host is this machine, so the connection does not leave it and nobody else is on the path to present a false certificate. Self-signed certificates are usual there."
            : credential
              ? "The node accepts any certificate while it signs in: anyone who can intercept the connection can read and reuse the credential and change the answer."
              : "The node accepts any certificate. No credential is sent, but anyone who can intercept the connection can read the request and change the answer the workflow acts on.",
          evidence: [nodeEvidence(n, "allowUnauthorizedCerts: true", ["parameters"])],
        });
      }
    }
  }
  return out;
}

// NIV-019 ---------------------------------------------------------------------
// Outside input steers an action: AI-written text goes to a recipient the sender of that input
// chose, or a request goes to a host that input chose. Precision first: only triggers that carry
// input from people outside the deployer's own systems count, and only dynamic recipients/hosts.

/** Triggers whose payload is written by someone outside: callers, form fillers, email senders. */
const OUTSIDE_TRIGGER_RE =
  /^(n8n-nodes-base\.(webhook|formTrigger|emailReadImap|gmailTrigger|microsoftOutlookTrigger|telegramTrigger|whatsAppTrigger|slackTrigger|discordTrigger|twilioTrigger|typeformTrigger|jotFormTrigger|tallyTrigger|githubTrigger|gitlabTrigger|intercomTrigger|zendeskTrigger|helpScoutTrigger|facebookLeadAdsTrigger|calendlyTrigger|rssFeedReadTrigger|mailjetTrigger|postmarkTrigger|wufooTrigger|surveyMonkeyTrigger)|@n8n\/n8n-nodes-langchain\.chatTrigger)$/;
const ANONYMOUS_TRIGGER_RE =
  /^(n8n-nodes-base\.(webhook|formTrigger)|@n8n\/n8n-nodes-langchain\.chatTrigger)$/;
/** Triggers that start a workflow on an incoming email: anyone who can send mail writes the input. */
const EMAIL_TRIGGER_RE = /^n8n-nodes-base\.(gmailTrigger|emailReadImap|microsoftOutlookTrigger)$/;
/** Gmail and Outlook nodes that reply to a message: the reply goes to whoever sent it. */
const MAIL_REPLY_TYPE_RE = /^n8n-nodes-base\.(gmail|microsoftOutlook)$/;
/** Nodes that turn their input into free text with a language model. */
const LLM_TEXT_RE =
  /^(@n8n\/n8n-nodes-langchain\.(agent|chainLlm|chainRetrievalQa|chainSummarization|openAi|anthropic|googleGemini|mistralAi|ollama)|n8n-nodes-base\.openAi)$/;
/** Nodes that publish to the public (anyone can read what they post). */
const PUBLISH_TYPE_RE =
  /^n8n-nodes-base\.(twitter|linkedIn|facebookGraphApi|wordpress|medium|reddit|mastodon|ghost|discourse)$/;
/** Email and text-message senders: the recipient is an address or number, not a chat to answer. */
const MAIL_TYPE_RE =
  /^n8n-nodes-base\.(gmail|microsoftOutlook|emailSend|sendGrid|mailgun|mailjet|brevo|sendInBlue|postmark|awsSes|twilio|vonage|messageBird|plivo|sms77|mandrill|sparkPost)(Tool)?$/;
const RECIPIENT_KEY_RE =
  /^(sendTo|toEmail|to|toRecipients|ccList|bccList|email|recipient|recipients|phone|phoneNumber|toNumber|recipientPhoneNumber)$/;

function outsideTriggers(wf: N8nWorkflow): N8nNode[] {
  return activeNodes(wf).filter(
    (t) =>
      OUTSIDE_TRIGGER_RE.test(t.type) &&
      (!N8N_TYPES.chatTrigger.test(t.type) || t.parameters.public === true) &&
      // A form that asks for an n8n login is filled in by the instance's own users.
      !(N8N_TYPES.formTrigger.test(t.type) && t.parameters.authentication === "n8nUserAuth"),
  );
}
/**
 * A feed the workflow polls at a fixed URL: its items' links are where the deployer chose to read
 * from, and fetching them is what a feed reader does (blind labels, 10 Dec 2026, round 2).
 */
const FEED_TRIGGER_RE = /^n8n-nodes-base\.rssFeedReadTrigger$/;

/** A Gmail or Outlook node set to reply to a message (fixed operation, message resource). */
function isMailReply(n: N8nNode): boolean {
  if (!MAIL_REPLY_TYPE_RE.test(n.type)) return false;
  const r = n.parameters.resource;
  return n.parameters.operation === "reply" && (r === undefined || r === "message");
}

function anonymous(t: N8nNode): boolean {
  const a = t.parameters.authentication;
  return ANONYMOUS_TRIGGER_RE.test(t.type) && (a === undefined || a === "none" || a === "");
}

/**
 * Recipient fields whose value is read from the workflow's data at run time. A field a Set node
 * fixes (a subscriber list or admin address in a "Configuration" node) is not.
 */
function dynamicRecipients(n: N8nNode, byName: ReadonlyMap<string, N8nNode>): string[] {
  const keys: string[] = [];
  walkStrings(n.parameters, [], (v, _p, k) => {
    if (RECIPIENT_KEY_RE.test(k) && readsRunData(v, byName)) keys.push(k);
  });
  return [...new Set(keys)];
}

/**
 * "=https://{{ … }}/x", "={{ $json.url }}", "=https://api.{{ … }}/x", "=https://api.acme.example{{ … }}":
 * the scheme or host comes from data. An expression anywhere in the host counts, also one glued to
 * the end of a literal host with no "/" before it (".evil.example/x" or "@evil.example/" moves the
 * request). So does one in the user info or the port: a value holding "@" or "#" there moves the
 * host ("https://api.acme.example:{{ p }}/x" with p = "@evil.example" requests evil.example).
 */
function dynamicHost(url: unknown): boolean {
  if (typeof url !== "string" || !url.startsWith("=")) return false;
  const v = url.slice(1).trim();
  // {{ 'https://api.fixed.com/x/' + id }}: the host is a literal inside the expression.
  if (/^\{\{\s*['"`]https?:\/\/[^'"`{$/]+\//i.test(v)) return false;
  if (/^\{\{/.test(v)) return true;
  const scheme = /^https?:\/\//i.exec(v);
  return scheme ? expressionInHost(v.slice(scheme[0].length)) : false;
}

/**
 * The text of the {{ }} parts of a URL that can decide its scheme or host (what dynamicHost looks
 * at): "={{ $vars.BASE }}/items/{{ $json.id }}" gives [" $vars.BASE "]. [] when the host is fixed.
 */
function hostExpressions(url: string): string[] {
  if (!url.startsWith("=")) return [];
  const v = url.slice(1).trim();
  if (/^\{\{\s*['"`]https?:\/\/[^'"`{$/]+\//i.test(v)) return [];
  const parts: string[] = [];
  let rest = v;
  if (v.startsWith("{{")) {
    // Leading expressions up to the first literal "/", "?" or "#" (or "://", after which the
    // host follows).
    let i = 0;
    while (rest.startsWith("{{", i)) {
      const close = rest.indexOf("}}", i + 2);
      if (close < 0) return [...parts, rest.slice(i + 2)];
      parts.push(rest.slice(i + 2, close));
      i = close + 2;
    }
    const lit = rest.slice(i);
    if (!lit.startsWith("://")) return parts;
    rest = lit.slice(3);
  } else {
    const scheme = /^https?:\/\//i.exec(v);
    if (!scheme) return [];
    rest = v.slice(scheme[0].length);
  }
  // Same walk as expressionInHost: every part in the authority (user info, host and port).
  const hostParts: string[] = [];
  for (let i = 0; i < rest.length;) {
    if (rest.startsWith("{{", i)) {
      PATH_EXPR_RE.lastIndex = i + 2;
      if (i > 0 && PATH_EXPR_RE.test(rest)) break;
      const close = rest.indexOf("}}", i + 2);
      if (close < 0) break;
      hostParts.push(rest.slice(i + 2, close));
      i = close + 2;
      continue;
    }
    const c = rest[i];
    if (c === "/" || c === "?" || c === "#") break;
    i++;
  }
  return [...parts, ...hostParts];
}

/** Fields of the item read as $json.a.b or $json["a"].b: each path, one per read. */
const JSON_PATH_RE = /\$json((?:\s*\.\s*[A-Za-z_$][\w$]*|\s*\[\s*(['"])[^'"\n]{1,200}\2\s*\])+)/g;
function jsonPaths(expr: string): string[][] | undefined {
  const paths: string[][] = [];
  for (const m of expr.matchAll(JSON_PATH_RE))
    paths.push(
      [...m[1]!.matchAll(/\.\s*([A-Za-z_$][\w$]*)|\[\s*(['"])([^'"\n]{1,200})\2\s*\]/g)].map(
        (x) => (x[1] ?? x[3])!,
      ),
    );
  // Any other read of the item ($input, a bare $json, $items()) is not followed.
  const rest = expr.replace(JSON_PATH_RE, " ");
  if (!paths.length || /\$json\b|\$input\b|\$items\b/.test(rest)) return undefined;
  return paths;
}

/** Nodes that pass the item on as they got it (or pick among items). */
const PASS_ITEM_RE =
  /^n8n-nodes-base\.(wait|if|filter|switch|noOp|limit|sort|splitInBatches|removeDuplicates|merge)$/;
/** A literal URL with a host in code ('https://api.example.com/...'). */
const CODE_URL_RE = /['"`]https?:\/\/[A-Za-z0-9.-]+/;

/** Code that takes a URL apart to look at its host. */
const PARSES_URL_RE = /\bnew\s+URL\s*\(|\bURL\.parse\s*\(|\burl\.parse\s*\(|\.hostname\b/;
/** Code that compares the host with a list of allowed hosts or with private ranges. */
const HOST_CHECK_RE =
  /allow(?:ed)?[-_ ]?(?:list|hosts?|domains?|origins?)|white[-_ ]?list|trusted[-_ ]?(?:hosts?|domains?)|block(?:ed)?[-_ ]?(?:list|hosts?|ranges?)|private[-_ ]?(?:ip|range|network|address)|169\.254|192\.168|\b127\.0|\blocalhost\b|metadata\.google/i;
/** Code that stops the item when the check fails. */
const REJECTS_RE =
  /\bthrow\b|return\s*\[\s*\]|\.filter\s*\(|\b(?:valid|allowed|ok|safe)\s*:\s*false\b|\bblocked\s*:\s*true\b/;
/** IF / Filter operations that pin a value to a fixed prefix, pattern or value. */
const PIN_OP_RE = /^(startsWith|regex|equals|equal|isEqual)$/i;

/**
 * A node that checks a URL before a request uses it: a Code node that parses the URL, compares its
 * host with an allowlist or private ranges and stops the item otherwise, or an IF / Filter / Switch
 * that requires a URL or host field to start with a fixed "https://host/", match a pattern anchored
 * at the scheme, or equal a fixed host name. Judged by what it does, not by its name.
 */
function urlGuard(n: N8nNode): boolean {
  if (n.disabled) return false;
  if (N8N_TYPES.code.test(n.type)) {
    const { code, python } = codeOf(n);
    if (!code || python) return false;
    const clean = stripComments(code, false);
    return PARSES_URL_RE.test(clean) && HOST_CHECK_RE.test(clean) && REJECTS_RE.test(clean);
  }
  if (!/^n8n-nodes-base\.(if|filter|switch)$/.test(n.type)) return false;
  let pinned = false;
  const visit = (x: unknown, depth: number): void => {
    if (pinned || depth > 8) return;
    if (Array.isArray(x)) {
      for (const y of x) visit(y, depth + 1);
      return;
    }
    if (!isRecord(x)) return;
    const op = isRecord(x.operator) ? x.operator.operation : x.operation;
    const left = x.leftValue ?? x.value1;
    const right = x.rightValue ?? x.value2;
    if (
      typeof op === "string" &&
      PIN_OP_RE.test(op) &&
      typeof left === "string" &&
      /url|host|domain|link|href/i.test(left) &&
      typeof right === "string" &&
      !right.startsWith("=")
    ) {
      const r = right.trim();
      if (
        (/^startsWith$/i.test(op) && /^https?:\/\/[^\s/{}]+\//i.test(r)) ||
        // "^https://(www\.)?shop\.example\.com/": a fixed host; "^https?:\/\/.+$" is not.
        (/^regex$/i.test(op) &&
          /^\/?\^https\??:\\?\/\\?\/(?:\(www\\\.\)\??)?[a-z0-9-]+\\\.[a-z0-9-]/i.test(r)) ||
        (/^(equals|equal|isEqual)$/i.test(op) &&
          /host|domain/i.test(left) &&
          /^[a-z0-9-]+(\.[a-z0-9-]+)+$/i.test(r))
      ) {
        pinned = true;
        return;
      }
    }
    for (const y of Object.values(x)) visit(y, depth + 1);
  };
  visit(n.parameters, 0);
  return pinned;
}

/**
 * Do the fields the URL's host reads from $json come from a node on the way that sets them to the
 * deployer's own values? A Set node that gives the field a fixed value, or a Code node that writes
 * literal URLs and reads no field of that name from its input (a CONFIG object of endpoints), or
 * that reads only such nodes by name (a list of peers built from a config node). Anything else, or
 * a route back to a trigger, is not.
 */
function configuredHost(
  wf: N8nWorkflow,
  h: N8nNode,
  host: string,
  byName: ReadonlyMap<string, N8nNode>,
): boolean {
  const paths = jsonPaths(host);
  if (!paths) return false;
  return paths.every((path) => {
    const leaf = path[path.length - 1]!;
    // Producers of the item: walk back through nodes that pass it on.
    const seen = new Set<string>();
    const stack = [...mainSources(wf, h.name)];
    if (!stack.length) return false;
    while (stack.length) {
      const x = stack.pop()!;
      if (seen.has(x)) continue;
      seen.add(x);
      if (seen.size > 50) return false;
      const n = byName.get(x);
      if (!n) return false;
      if (n.disabled || PASS_ITEM_RE.test(n.type)) {
        stack.push(...mainSources(wf, x));
        continue;
      }
      if (SET_NODE_RE.test(n.type)) {
        const v = setFieldValue(n, path[0]!) ?? setFieldValue(n, path.join("."));
        if (v === undefined) stack.push(...mainSources(wf, x));
        else if (!fixedValue(v)) return false;
        continue;
      }
      if (!N8N_TYPES.code.test(n.type) || !codeGivesHost(n, leaf, byName, 0)) return false;
    }
    return true;
  });
}

function codeGivesHost(
  n: N8nNode,
  leaf: string,
  byName: ReadonlyMap<string, N8nNode>,
  depth: number,
): boolean {
  const { code, python } = codeOf(n);
  if (python || !code) return false;
  const clean = stripComments(code, false);
  const esc = leaf.replace(/[.*+?^${}()|[\]\\]/g, "\\$&");
  const readsLeaf = new RegExp(String.raw`\.\s*${esc}\b|\[\s*['"]${esc}['"]\s*\]`);
  if (CODE_URL_RE.test(clean) && !readsLeaf.test(clean)) return true;
  // Built only from other nodes read by name, each a config source itself.
  if (depth >= 3 || /\$json\b|\$input\b|\$items\b|\bitems\b/.test(clean)) return false;
  const named = [...new Set(namedSources(clean))];
  return (
    named.length > 0 &&
    named.every((x) => {
      const s = byName.get(x);
      return (
        s !== undefined && N8N_TYPES.code.test(s.type) && codeGivesHost(s, leaf, byName, depth + 1)
      );
    })
  );
}

/** An expression that begins with a quoted "/", "?" or "#": it adds the path, query or fragment. */
const PATH_EXPR_RE = /\s*['"`][/?#]/y;

/**
 * Is there an {{ }} in the authority (user info, host or port) of this text after "scheme://"?
 * One pass, outside-{{ }} characters only. A literal "/", "?" or "#" ends the authority.
 */
function expressionInHost(rest: string): boolean {
  for (let i = 0; i < rest.length;) {
    if (rest.startsWith("{{", i)) {
      // {{ '/' + id }} right after a literal host starts the path: the host is fixed.
      PATH_EXPR_RE.lastIndex = i + 2;
      if (i > 0 && PATH_EXPR_RE.test(rest)) return false;
      return true;
    }
    const c = rest[i];
    if (c === "/" || c === "?" || c === "#") return false;
    i++;
  }
  return false;
}

/**
 * Node names an expression reads by name: $('Config'), $node["Config"], $items('Config'). For the
 * first two, the same matches as
 * matchAll(/\$\(\s*(['"])(.+?)\1\s*\)|\$node\[\s*(['"])(.+?)\3\s*\]/g), in linear time: the
 * regex scanned to the end of the line again for every unclosed "$('" (quadratic). For each quote
 * and closer, the first closing quote at or after every position is computed once, right to left.
 * Exported for tests.
 */
export function namedSources(expr: string): string[] {
  if (!expr.includes("$(") && !expr.includes("$node[") && !expr.includes("$items(")) return [];
  const n = expr.length;
  const SPACE = /\s/;
  const LINE_BREAK = /[\n\r\u2028\u2029]/;
  // First index at or after i that is not whitespace / that is a line break (n if none).
  const solid = new Int32Array(n + 1).fill(n);
  const lineBreak = new Int32Array(n + 1).fill(n);
  for (let i = n - 1; i >= 0; i--) {
    solid[i] = SPACE.test(expr[i]!) ? solid[i + 1]! : i;
    lineBreak[i] = LINE_BREAK.test(expr[i]!) ? i : lineBreak[i + 1]!;
  }
  const closers = new Map<string, Int32Array>();
  // First index e at or after i where `quote` is followed (after spaces) by `closer`.
  const closeFrom = (quote: string, closer: string): Int32Array => {
    let a = closers.get(quote + closer);
    if (!a) {
      a = new Int32Array(n + 1).fill(n);
      for (let i = n - 1; i >= 0; i--)
        a[i] = expr[i] === quote && expr[solid[i + 1]!] === closer ? i : a[i + 1]!;
      closers.set(quote + closer, a);
    }
    return a;
  };
  const names: string[] = [];
  let p = 0;
  while (p < n) {
    const opener = expr.startsWith("$(", p)
      ? 2
      : expr.startsWith("$node[", p)
        ? 6
        : expr.startsWith("$items(", p)
          ? 7
          : 0;
    if (opener) {
      const qi = solid[p + opener]!;
      const quote = expr[qi];
      if (quote === "'" || quote === '"') {
        // The name is at least one character and does not cross a line break.
        const e = closeFrom(quote, opener === 6 ? "]" : ")")[Math.min(qi + 2, n)]!;
        if (e < n && e < lineBreak[qi + 1]!) {
          names.push(expr.slice(qi + 1, e));
          p = solid[e + 1]! + 1;
          continue;
        }
      }
    }
    p++;
  }
  return names;
}

/** Nodes that only reshape the data they get (no new data from the deployer's systems). */
const SHAPING_RE =
  /\.(set|if|switch|filter|noOp|merge|code|splitOut|itemLists|dateTime|wait|respondToWebhook|html|markdown|crypto|aggregate|limit|sort|removeDuplicates|splitInBatches)$/i;
/** SQL nodes whose query text is sent as written (agent tools take $fromAI and are NIV-017's). */
const SQL_NODE_RE =
  /^n8n-nodes-base\.(mySql|postgres|microsoftSql|oracleDatabase|snowflake|questDb|crateDb|timescaleDb|cockroachDb)$/;
/**
 * An interpolation that escapes quotes or forces a number cannot break out of the SQL string:
 * Number(x), parseInt(x), x.toNumber(); x.replace(/'/g, "''") (a replace whose pattern has a
 * single quote, not .replace(/ /g, '')); a called function named like escape / quote / sanitize
 * (not a field called quote_id).
 */
const SQL_NUMBER_RE = /\b(Number|parseInt|parseFloat|Math\.\w+)\s*\(|\.(toNumber|toInt|toFloat)\(/;
/**
 * The pattern itself holds a single quote: /'/g, /['"]/g, "'", `'`, '\''. (Not '-' or ' ': the
 * quote that opens such a pattern is not a quote in it.)
 */
const QUOTE_REPLACE_RE =
  /\.replace(?:All)?\(\s*(?:\/[^/,)]{0,12}'|"[^",)]{0,12}'|`[^`,)]{0,12}'|'\\'')/;
function sqlSafe(e: string): boolean {
  if (SQL_NUMBER_RE.test(e) || QUOTE_REPLACE_RE.test(e)) return true;
  // Identifiers directly followed by "(": each run of word characters is looked at once.
  for (const m of e.matchAll(/[\w$]+/g)) {
    let j = m.index + m[0].length;
    while (j < e.length && /\s/.test(e[j]!)) j++;
    if (e[j] === "(" && /escape|quote|sanitize/i.test(m[0])) return true;
  }
  return false;
}

/** Does an expression read the item coming from upstream (or a named node's data)? */
const READS_ITEM_RE = /\$json\b|\$input\b|\$\(\s*['"]|\$node\[|\$items\(\s*['"]/;

/** .json.<field>, or .json['field name'] (the editor writes brackets for names with spaces). */
const JSON_FIELD = String.raw`\s*\.\s*json\s*(?:\.\s*([A-Za-z_$][\w$]*)|\[\s*(['"])([^'"\n]{1,200})\2\s*\])`;
/** $('Node') followed by .item / .first() / .last() / .all()[i], then the json field. */
const FIELD_ACCESS_RE = new RegExp(
  String.raw`\s*\.\s*(?:item|first\(\s*\)|last\(\s*\)|all\(\s*\)\s*\[\s*\d+\s*\])` + JSON_FIELD,
  "y",
);
/** The legacy $node["Node"] is followed by the json field directly. */
const LEGACY_FIELD_ACCESS_RE = new RegExp(JSON_FIELD, "y");

/**
 * The fields an expression reads from node `name` as $('name').item.json.<field> (or first(),
 * last(), all()[i], or json['field']), or as the legacy $node["name"].json.<field>. undefined when a
 * read of that node has any other shape, or there is none.
 */
function fieldsReadFrom(expr: string, name: string): string[] | undefined {
  const fields: string[] = [];
  for (const q of ["'", '"'])
    for (const [needle, re] of [
      [`$(${q}${name}${q})`, FIELD_ACCESS_RE],
      [`$node[${q}${name}${q}]`, LEGACY_FIELD_ACCESS_RE],
    ] as const)
      for (let i = expr.indexOf(needle); i >= 0; i = expr.indexOf(needle, i + needle.length)) {
        re.lastIndex = i + needle.length;
        const m = re.exec(expr);
        if (!m) return undefined;
        fields.push((m[1] ?? m[3])!);
      }
  return fields.length ? fields : undefined;
}

/** The value an Edit Fields (Set) node gives `field`: assignments (v3) or values.string[] etc. (v1-v2). */
function setFieldValue(n: N8nNode, field: string): unknown {
  const p = n.parameters;
  if (isRecord(p.assignments) && Array.isArray(p.assignments.assignments))
    for (const x of p.assignments.assignments) if (isRecord(x) && x.name === field) return x.value;
  if (isRecord(p.values))
    for (const list of Object.values(p.values))
      if (Array.isArray(list))
        for (const x of list) if (isRecord(x) && x.name === field) return x.value;
  return undefined;
}

/** A parameter value fixed in the workflow: literal text, or an expression that reads no run data. */
function fixedValue(v: unknown): boolean {
  if (typeof v === "number" || typeof v === "boolean") return true;
  if (typeof v !== "string") return false;
  return !v.startsWith("=") || (!READS_ITEM_RE.test(v) && !FROM_AI_RE.test(v));
}
const FROM_AI_RE = /\$fromAI\s*\(/;
const SET_NODE_RE = /^n8n-nodes-base\.set$/;

/**
 * Does this parameter value take data from the run (the trigger's items, another node's output, the
 * model's $fromAI)? A literal does not, and neither does a read of a field that an Edit Fields (Set)
 * node gives a fixed value ($('Config').first().json.admin_email = "ops@acme.example"): that is the
 * deployer's own setting (blind labels, 10 Dec 2026: recipients and commands read from such a node
 * were not outside input).
 */
function readsRunData(v: string, byName: ReadonlyMap<string, N8nNode>): boolean {
  if (!v.startsWith("=")) return false;
  if (FROM_AI_RE.test(v)) return true;
  if (!READS_ITEM_RE.test(v)) return false;
  const names = [...new Set(namedSources(v))];
  if (!names.length || names.length > 20) return true;
  let rest = v;
  for (const x of names) {
    const node = byName.get(x);
    if (!node || node.disabled || !SET_NODE_RE.test(node.type)) return true;
    const fields = fieldsReadFrom(v, x);
    if (!fields || !fields.every((f) => fixedValue(setFieldValue(node, f)))) return true;
    for (const q of ["'", '"'])
      rest = rest.split(`$(${q}${x}${q})`).join("").split(`$node[${q}${x}${q}]`).join("");
  }
  return READS_ITEM_RE.test(rest);
}

/** Workflows larger than this keep the conservative answer in aiTextReaches. */
const MAX_AI_REACH_NODES = 1500;
/** The Edit Fields (Set) nodes of a workflow, once per workflow. */
const setNodesCache = new WeakMap<N8nWorkflow, N8nNode[]>();
function setNodesOf(wf: N8nWorkflow): N8nNode[] {
  let r = setNodesCache.get(wf);
  if (!r)
    setNodesCache.set(wf, (r = wf.nodes.filter((n) => !n.disabled && SET_NODE_RE.test(n.type))));
  return r;
}
/** Fields AI nodes write their answer to: the agent's output, a chain's text, a chat message. */
const AI_OUTPUT_FIELD_RE =
  /^(output|text|response|choices|message|content|completion|answer|result|generated\w*)$/i;
/** $json.<field> or $json['field'] (the editor writes brackets for names with spaces). */
const JSON_READ_RE = /\$json\s*(?:\.\s*([A-Za-z_$][\w$]*)|\[\s*(['"])([^'"\n]{1,200})\2\s*\])/g;
const escapeRe = (x: string) => x.replace(/[.*+?^${}()|[\]\\]/g, "\\$&");
/** Parameters that hold the body of a message (not its subject). */
const BODY_KEY_RE = /^(text|message|body|content|html|emailBody|htmlBody|caption|blocksUi)$/;
/** Parameters that send a file from the item's binary data along with the message. */
const SENDS_FILE_KEY_RE =
  /"(attachments\w*|binaryPropertyName|binaryData|sendBinaryData|binaryProperty\w*|inputDataFieldName)"\s*:\s*(?!false|""|\[\]|\{\})/;

/**
 * Can text an AI node writes reach what `s` sends: its message, subject or recipient? Each {{ }}
 * part of `s` must read only fields that come from before the AI nodes: a field an Edit Fields
 * (Set) node gives a value before them, carried past them unchanged (a later Set or sheet column
 * copies it from a node before the AI or from the same field; no Code node writes it; the AI's
 * prompt does not ask for a field of that name), and not named like a model's answer. Reads of
 * nodes before the AI are fine. $fromAI, $input, whole-item reads or anything else: it can reach.
 * Blind labels, 10 Dec 2026, round 4: a lead's name and address copied around a scoring agent.
 */
function aiTextReaches(
  wf: N8nWorkflow,
  s: N8nNode,
  llms: N8nNode[],
  byName: ReadonlyMap<string, N8nNode>,
): boolean {
  // Past this size the walks below, once per sender, would grow with the square of the graph:
  // keep the earlier answer (it can reach).
  if (wf.nodes.length > MAX_AI_REACH_NODES) return true;
  const aiNames = new Set(llms.map((l) => l.name));
  // The graph walks run only once a field needs them (most sends read no Set field at all).
  let g: { afterAi: Set<string>; between: N8nNode[]; preSet: N8nNode[]; asked: string } | undefined;
  const ctx = () => {
    if (g) return g;
    const afterAi = downstreamOf(wf, aiNames);
    for (const x of aiNames) afterAi.add(x);
    const toSend = reachingMain(wf, [s.name]);
    const between = [...afterAi]
      .filter((x) => x !== s.name && toSend.has(x))
      .map((x) => byName.get(x))
      .filter((x): x is N8nNode => x !== undefined && !x.disabled && !aiNames.has(x.name));
    const preSet = [...reachingMain(wf, aiNames)]
      .filter((x) => !afterAi.has(x))
      .map((x) => byName.get(x))
      .filter((x): x is N8nNode => x !== undefined && !x.disabled && SET_NODE_RE.test(x.type));
    // What the AI is asked to return: its parameters and output parsers, without the fields its
    // prompt reads from the item ("email " + $('Lead').item.json.contact_email asks for no field).
    const parsers = wf.nodes.filter((x) =>
      (wf.connections[x.name]?.ai_outputParser ?? []).some((y) => aiNames.has(y)),
    );
    const asked = [...llms, ...parsers]
      .map((l) => JSON.stringify(l.parameters))
      .join("\n")
      .replace(/\$\(\s*\\?['"][^'"\\]*\\?['"]\s*\)[\w$.()[\]\\'"\s]*|\$json[\w$.[\]\\'"]*/g, " ");
    return (g = { afterAi, between, preSet, asked });
  };
  const before = (x: string) => byName.has(x) && !ctx().afterAi.has(x);
  const memo = new Map<string, boolean>();
  const preAiField = (f: string): boolean => {
    let r = memo.get(f);
    if (r !== undefined) return r;
    memo.set(f, false);
    // Cheap test first: some Set node of the workflow gives the field a value.
    if (
      AI_OUTPUT_FIELD_RE.test(f) ||
      !setNodesOf(wf).some((n) => setFieldValue(n, f) !== undefined)
    )
      return false;
    const { preSet, asked, between } = ctx();
    r =
      preSet.some((n) => setFieldValue(n, f) !== undefined) &&
      // Named as a key the AI returns: "company": / 'company' / company (string) / company: …
      // ("a B2B SaaS company" in the instructions is not).
      !new RegExp(`["'\`]${escapeRe(f)}["'\`]|(^|[\\s,{(\\[-])${escapeRe(f)}\\s*[:(=]`, "i").test(
        asked,
      ) &&
      between.every((n) => carriesField(n, f));
    memo.set(f, r);
    return r;
  };
  /** A node after the AI leaves `f` as it came, or sets it from before the AI. */
  const carriesField = (n: N8nNode, f: string): boolean => {
    if (N8N_TYPES.code.test(n.type)) {
      const { code } = codeOf(n);
      const e = escapeRe(f);
      return !new RegExp(
        `(^|[\\s,{])['"]?${e}['"]?\\s*:|\\.${e}\\s*=[^=]|\\[\\s*['"]${e}['"]\\s*\\]\\s*=[^=]`,
      ).test(code ?? "");
    }
    const columns = isRecord(n.parameters.columns) ? n.parameters.columns.value : undefined;
    const v = SET_NODE_RE.test(n.type)
      ? setFieldValue(n, f)
      : isRecord(columns)
        ? columns[f]
        : undefined;
    if (v === undefined || typeof v !== "string" || !v.startsWith("=")) return true;
    return expressionParts(v).every((part) => partFromBefore(part, (g) => g === f));
  };
  /** One {{ }} part reads only nodes before the AI, or fields `ok` accepts. */
  const partFromBefore = (part: string, ok: (f: string) => boolean): boolean => {
    if (FROM_AI_RE.test(part)) return false;
    if (!READS_ITEM_RE.test(part)) return true;
    let rest = part;
    for (const x of new Set(namedSources(part))) {
      if (!before(x)) {
        const fields = fieldsReadFrom(part, x);
        if (!fields || !fields.every((g) => preAiField(g))) return false;
      }
      for (const q of ["'", '"'])
        rest = rest.split(`$(${q}${x}${q})`).join("").split(`$node[${q}${x}${q}]`).join("");
    }
    if (/\$input\b|\$items\(|\$node\[|\$\(\s*['"]/.test(rest)) return false;
    const reads = rest.match(/\$json\b/g)?.length ?? 0;
    const fields = [...rest.matchAll(JSON_READ_RE)].map((m) => (m[1] ?? m[3])!);
    return fields.length === reads && fields.every(ok);
  };
  // A file goes with it (an attachment, a sent document or audio): it may be what the AI wrote
  // (a transcript, a generated resume), which the expressions do not show.
  if (SENDS_FILE_KEY_RE.test(JSON.stringify(s.parameters))) return true;
  if (
    /^send(Photo|Audio|Document|Video|Animation|MediaGroup|Sticker|Voice|File|Image)$/i.test(
      textOf(s.parameters.operation),
    )
  )
    return true;
  // No message text saved at all (the node's defaults): what it sends is not shown.
  let text = false;
  walkStrings(s.parameters, [], (v, _p, k) => {
    if (BODY_KEY_RE.test(k) && v.trim() !== "" && v !== "=") text = true;
  });
  if (!text) return true;
  let reaches = false;
  walkStrings(s.parameters, [], (v) => {
    if (reaches || !v.startsWith("=")) return;
    if (FROM_AI_RE.test(v)) reaches = true;
    else if (!expressionParts(v).every((part) => partFromBefore(part, (f) => preAiField(f))))
      reaches = true;
    // "={{ $json.a }}" is the common case; a "=" value without {{ }} is fixed text.
  });
  return reaches;
}

/** At most this many AI nodes are named, and given as evidence, in one grouped NIV-019 finding. */
const MAX_LISTED_AI_NODES = 5;
/** AI nodes are counted per sender up to this many; past it the finding says "more than". */
const MAX_COUNTED_AI_NODES = 50;

/**
 * (a) AI text from outside input sent to a recipient chosen at run time, or published. One finding
 * per sender: a chain of k AI nodes before k senders gave k x k findings (30 KB in, 38 MB out,
 * audit R3). A sender reached by one AI node keeps the title it always had.
 */
function aiTextToSenders(
  wf: N8nWorkflow,
  triggers: N8nNode[],
  byName: Map<string, N8nNode>,
  approvals: Set<string>,
): RawFinding[] {
  // Answering the person in the chat or thread they wrote from is what a chatbot is for; the relay
  // risk is an anonymous caller choosing an email address or phone number, or a public post in the
  // deployer's name. Each AI node goes with the first such trigger that reaches it: a node an
  // earlier trigger reached was reached with everything after it, so later walks stop there.
  const disabled = new Set(wf.nodes.filter((n) => n.disabled).map((n) => n.name));
  const llms: { llm: N8nNode; trigger: N8nNode }[] = [];
  const claimed = new Set<string>();
  // An email trigger counts too: the sender of the message writes the input, and a reply or a send
  // to an address from the data answers whoever sent it (recall test 10 Dec 2026, Y03).
  // Anonymous triggers first: a node both reach is named after the webhook, form or chat.
  const ordered = [...triggers.filter(anonymous), ...triggers.filter((t) => !anonymous(t))];
  for (const t of ordered) {
    if (!anonymous(t) && !EMAIL_TRIGGER_RE.test(t.type)) continue;
    for (const name of reachableMain(wf, [t.name], claimed)) {
      claimed.add(name);
      const llm = byName.get(name);
      if (llm && !disabled.has(name) && LLM_TEXT_RE.test(llm.type)) llms.push({ llm, trigger: t });
    }
  }
  if (!llms.length) return [];
  const targetOf = (s: N8nNode) => {
    const recipients = MAIL_TYPE_RE.test(s.type) ? dynamicRecipients(s, byName) : [];
    const publishes = PUBLISH_TYPE_RE.test(s.type);
    // A reply has no recipient field: it goes back to the sender of the message it answers.
    const replies = !recipients.length && !publishes && isMailReply(s);
    return sideEffect(s, false) === "sends" && (recipients.length || publishes || replies)
      ? { recipients, publishes, replies }
      : null;
  };
  // Which AI nodes reach each sender, in the order above: one labelling walk for all of them (one
  // walk per AI node kept a pair per AI node and sender: 917 KB took 20 s and 772 MB).
  const { labels, overflow } = reachLabels(
    wf,
    llms.map(({ llm }) => successTargets(wf, llm, llm.name)),
    approvals,
    MAX_COUNTED_AI_NODES,
  );
  // With tools or retrieval the model can read private data and put it in the message.
  const reads = (llm: N8nNode) =>
    agentTools(wf, llm).length > 0 || /chainRetrievalQa/.test(llm.type);
  const readerStarts = llms.filter(({ llm }) => reads(llm));
  const readerReach = readerStarts.length
    ? reachableMain(
        wf,
        readerStarts.flatMap(({ llm }) => successTargets(wf, llm, llm.name)),
        approvals,
      )
    : new Set<string>();
  const out: RawFinding[] = [];
  for (const s of wf.nodes) {
    const found = labels.get(s.name);
    if (!found?.length || s.disabled || byName.get(s.name) !== s) continue;
    const what = targetOf(s);
    if (!what) continue;
    const { recipients, publishes, replies } = what;
    // A reply only answers outside input when the message it answers came in by email.
    const from = replies
      ? found.filter((i) => EMAIL_TRIGGER_RE.test(llms[i]!.trigger.type))
      : found;
    if (!from.length) continue;
    const list = from.map((i) => llms[i]!.llm);
    const t = llms[from[0]!]!.trigger;
    // The AI nodes run before the send but none of their text reaches it: the message is the
    // workflow's template and the address comes from the input. Said as that, LOW: the input can
    // only choose who gets the template (blind labels, 10 Dec 2026, round 4: a lead form's reply
    // after a scoring agent). A template reply or post is not reported.
    if (!aiTextReaches(wf, s, list, byName)) {
      if (recipients.length && !publishes && !replies)
        out.push({
          title: `"${s.name}" sends a fixed-template message to an address taken from outside input ("${t.name}")`,
          severity: "LOW",
          confidence: "medium",
          method: "heuristic",
          detail: `The AI node${list.length > 1 ? "s" : ""} before "${s.name}" do${list.length > 1 ? "" : "es"} not write its text or choose its address: the message is the workflow's own template. But whoever writes the input to "${t.name}" chooses the address (${recipients.join(", ")}), so they can have your account send that template, with any input fields copied into it, to anyone. Check the address (a confirmation step, a rate limit) or send only to fixed addresses.`,
          evidence: [nodeEvidence(s, `${s.type} to an address from "${t.name}"`, ["parameters"])],
        });
      continue;
    }
    const sendsTo = replies
      ? `, and the reply goes out from your account to the sender of the email`
      : `, and the message goes out from your account to an address taken from the data (${recipients.join(", ")})`;
    const more = overflow.has(s.name);
    if (list.length === 1 && !more) {
      const llm = list[0]!;
      const r = reads(llm);
      out.push({
        title: publishes
          ? `"${s.name}" publishes text that AI node "${llm.name}" writes from outside input ("${t.name}"), with no human review`
          : replies
            ? `"${s.name}" replies with text that AI node "${llm.name}" writes from an incoming email ("${t.name}"), with no human review`
            : `"${s.name}" sends text that AI node "${llm.name}" writes from outside input ("${t.name}") to a recipient set at run time, with no human review`,
        severity: r ? "HIGH" : "MEDIUM",
        confidence: "medium",
        method: "heuristic",
        detail: `Whoever writes the input to "${t.name}" can steer what the model writes (prompt injection)${publishes ? ", and the result is posted publicly from your account" : sendsTo}${r ? `. "${llm.name}" also has tools or retrieval, so it can be told to include private data` : ""}. Put a human approval (Send and Wait) between the AI node and the send, or send only to fixed addresses.`,
        evidence: [
          nodeEvidence(s, `${s.type} after "${llm.name}" (${llm.type.split(".").pop()})`, [
            "parameters",
          ]),
        ],
      });
      continue;
    }
    const count = more ? `more than ${list.length}` : `${list.length}`;
    const listed = list.slice(0, MAX_LISTED_AI_NODES);
    const rest = list.length - listed.length;
    const names = `${listed.map((x) => `"${x.name}"`).join(", ")}${rest || more ? ` and ${more ? "over " : ""}${rest} more` : ""}`;
    const readers = list.filter(reads);
    const anyReader = readerReach.has(s.name);
    const readerText = !anyReader
      ? ""
      : more && readers.length === 0
        ? ". Some of them have tools or retrieval, so they can be told to include private data"
        : `. ${readers.length === 1 && !more ? `"${readers[0]!.name}" has` : `${more ? "at least " : ""}${readers.length} of them have`} tools or retrieval, so ${readers.length === 1 && !more ? "it" : "they"} can be told to include private data`;
    out.push({
      title: publishes
        ? `"${s.name}" publishes text that ${count} AI nodes write from outside input ("${t.name}"), with no human review`
        : replies
          ? `"${s.name}" replies with text that ${count} AI nodes write from an incoming email ("${t.name}"), with no human review`
          : `"${s.name}" sends text that ${count} AI nodes write from outside input ("${t.name}") to a recipient set at run time, with no human review`,
      severity: anyReader ? "HIGH" : "MEDIUM",
      confidence: "medium",
      method: "heuristic",
      detail: `AI nodes ${names} write text that reaches "${s.name}" with no human review. Whoever writes the input to "${t.name}" can steer what the models write (prompt injection)${publishes ? ", and the result is posted publicly from your account" : sendsTo}${readerText}. Put a human approval (Send and Wait) between the AI nodes and the send, or send only to fixed addresses.`,
      evidence: [
        nodeEvidence(s, `${s.type} after ${count} AI nodes`, ["parameters"]),
        ...listed.map((llm) =>
          nodeEvidence(llm, `${llm.type.split(".").pop()} writes text sent by "${s.name}"`, [
            "type",
          ]),
        ),
      ],
    });
  }
  return out;
}

export function n8nUntrustedFlows(docs: ParsedDocument[]): RawFinding[] {
  const out: RawFinding[] = [];
  for (const wf of all(docs)) {
    const triggers = outsideTriggers(wf);
    if (!triggers.length) continue;
    const byName = new Map(activeNodes(wf).map((n) => [n.name, n]));
    const approvals = new Set(
      activeNodes(wf)
        .filter(isApprovalNode)
        .map((n) => n.name),
    );
    out.push(...aiTextToSenders(wf, triggers, byName, approvals));
    // (b) and (c) depend on the trigger: walk from each one, but only when there is a candidate.
    const sql = (d: N8nNode) =>
      SQL_NODE_RE.test(d.type) &&
      typeof d.parameters.query === "string" &&
      d.parameters.query.startsWith("=");
    const http = (h: N8nNode) =>
      N8N_TYPES.httpRequest.test(h.type) &&
      !/Tool$/.test(h.type) &&
      dynamicHost(h.parameters.url) &&
      READS_ITEM_RE.test(hostExpressions(textOf(h.parameters.url)).join("\n"));
    const candidates = [...byName.values()].filter((n) => sql(n) || http(n));
    if (!candidates.length) continue;
    const reported = new Set<string>();
    // Only triggers that can reach a candidate, and no more once every candidate is reported:
    // each walk is linear, one per trigger was quadratic on many triggers (audit R5, verifier).
    const toCandidate = reachingMain(
      wf,
      candidates.map((n) => n.name),
    );
    const walkTriggers = triggers
      .filter((t) => toCandidate.has(t.name))
      .slice(0, MAX_TRIGGER_WALKS);
    for (const t of walkTriggers) {
      if (reported.size >= candidates.length) break;
      const reach = reachableMain(wf, [t.name]);
      // A route from the trigger that passes outside input through plain shaping nodes only. Data
      // fetched in between (another HTTP call, a database or sheet read) is the deployer's own.
      // Nodes after such a step are computed once per trigger (it was an upstream walk per node).
      let fed: Set<string> | undefined;
      const clean = (name: string) =>
        !(fed ??= downstreamOf(
          wf,
          [...reach].filter(
            (x) => x !== t.name && byName.has(x) && !SHAPING_RE.test(byName.get(x)!.type),
          ),
        )).has(name);
      // $('Edit Fields').item.json.target, where "Edit Fields" is a Set node on a clean route from the
      // trigger that sets target from the trigger's data: the editor writes this spelling when a
      // field is dragged in. A field the Set node gives a fixed value is the deployer's setting.
      const SET_TYPE_RE = /^n8n-nodes-base\.set$/;
      const viaSet = (x: string, expr: string, valueOk: (v: string) => boolean) => {
        const node = byName.get(x);
        if (!node || !SET_TYPE_RE.test(node.type) || !reach.has(x) || !clean(x)) return false;
        const fields = fieldsReadFrom(expr, x);
        return (
          fields !== undefined &&
          fields.every((f) => {
            const v = setFieldValue(node, f);
            return (
              typeof v === "string" &&
              v.startsWith("=") &&
              READS_ITEM_RE.test(v) &&
              valueOk(v) &&
              namedSources(v).every((y) => y === t.name)
            );
          })
        );
      };
      const MAX_NAMED = 20; // more names in one piece: not followed (each is a scan of the text)
      // (c) A database query with outside input pasted into the SQL text (SQL injection). Each
      // {{ }} piece counts on its own: it must read the trigger's data (by name, or $json over a
      // route of shaping nodes) and must not escape quotes or convert to a number.
      for (const name of reach) {
        const d = byName.get(name);
        if (!d || !sql(d)) continue;
        const tainted = expressionParts(d.parameters.query as string).filter((e) => {
          if (sqlSafe(e) || !READS_ITEM_RE.test(e)) return false;
          const named = namedSources(e);
          if (!named.length) return clean(d.name);
          return (
            named.length <= MAX_NAMED &&
            named.every(
              (x) =>
                x === t.name ||
                viaSet(x, e, (v) => expressionParts(v).every((part) => !sqlSafe(part))),
            )
          );
        });
        if (!tainted.length) continue;
        const id = `c|${d.name}`;
        if (reported.has(id)) continue;
        reported.add(id);
        out.push({
          title: `Database node "${d.name}" pastes outside input ("${t.name}") into its SQL query`,
          severity: anonymous(t) ? "HIGH" : "MEDIUM",
          confidence: "medium",
          method: "heuristic",
          detail: `Whoever sends the input to "${t.name}" can change the query (SQL injection): read other rows, change or delete data. Use the node's query parameters (Query Parameters / $1, $2) instead of {{ }} inside the SQL text, or validate the value first.`,
          evidence: [
            nodeEvidence(d, "query built with {{ }} from outside input", ["parameters", "query"]),
          ],
        });
      }
      // (b) A request whose scheme or host comes from the outside input. Not a link from a feed
      // the workflow polls at a fixed address.
      const feedLinks = FEED_TRIGGER_RE.test(t.type) && fixedValue(t.parameters.feedUrl);
      for (const name of feedLinks ? [] : reach) {
        const h = byName.get(name);
        if (!h || !http(h)) continue;
        const url = textOf(h.parameters.url);
        // Only what decides the host: "{{ $vars.API_BASE }}/items/{{ $json.id }}" takes the id
        // from the input but not where the request goes (blind labels, 10 Dec 2026, round 3).
        const host = hostExpressions(url).join("\n");
        // $('Config').json.site_url is the deployer's own setting; only the trigger's data counts.
        const named = namedSources(host);
        if (named.length > MAX_NAMED) continue;
        if (named.some((x) => x !== t.name && !viaSet(x, host, dynamicHost))) continue;
        if (!clean(h.name) && !named.length) continue;
        // $json.url set by a Code or Set node on the way that writes the deployer's own addresses
        // (a config object, a list of peer servers): no host from the input (round 3).
        if (!named.length && configuredHost(wf, h, host, byName)) continue;
        const id = `b|${h.name}`;
        if (reported.has(id)) continue;
        reported.add(id);
        const sendsLogin =
          h.credentialTypes.length > 0 ||
          (typeof h.parameters.authentication === "string" &&
            h.parameters.authentication !== "none") ||
          /authorization|x-api-key|api[-_]?key/i.test(
            JSON.stringify(h.parameters.headerParameters ?? ""),
          );
        // Every route from the trigger to the request passes a node that checks the URL (an
        // allowlist, a block on private ranges): mitigated. INFO when the trigger also needs a
        // login, LOW when anyone can call it, as a check can miss redirects and DNS tricks (blind
        // labels, 10 Dec 2026, round 4: an "SSRF URL Guard" Code node after a header-auth webhook).
        const guards = [...reach].filter(
          (x) => x !== h.name && x !== t.name && urlGuard(byName.get(x) ?? h),
        );
        const guard =
          guards.length > 0 && !reachableMain(wf, [t.name], new Set(guards)).has(h.name)
            ? guards.find((x) => reachingMain(wf, [h.name]).has(x))
            : undefined;
        out.push({
          title: guard
            ? `HTTP Request "${h.name}" calls a host taken from outside input ("${t.name}"), after URL check "${guard}"`
            : `HTTP Request "${h.name}" calls a host taken from outside input ("${t.name}")`,
          severity: guard ? (anonymous(t) ? "LOW" : "INFO") : sendsLogin ? "HIGH" : "MEDIUM",
          confidence: "medium",
          method: "heuristic",
          detail: guard
            ? `The input to "${t.name}" chooses the URL, but every route to "${h.name}" passes "${guard}", which checks the URL's host (an allowlist or a block on private addresses) and stops the item otherwise${anonymous(t) ? "" : `, and "${t.name}" requires authentication`}. Keep the check in front of the request; make sure it also covers redirects (turn off "follow redirects" or re-check) and names that resolve to private addresses.`
            : `Whoever sends the input to "${t.name}" chooses where n8n connects (SSRF): internal services, cloud metadata (169.254.169.254) or their own server${sendsLogin ? ", which then receives the login this request carries" : ""}. Fix the host in the URL and pass only paths or parameters from the input, or check the host against an allowlist first.`,
          evidence: [nodeEvidence(h, `url = ${url.slice(0, 80)}`, ["parameters", "url"])],
        });
      }
    }
  }
  return out;
}
