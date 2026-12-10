import type { RawFinding } from "../rule";
import { evidenceAt, isLocalHost, isRecord, PLACEHOLDER_RE, textOf } from "../model";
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

// NIV-015 ---------------------------------------------------------------------
export function n8nCommandExecution(docs: ParsedDocument[]): RawFinding[] {
  const out: RawFinding[] = [];
  const workflows = all(docs);
  const sub = subWorkflows(workflows);
  for (const wf of workflows) {
    out.push(...subWorkflowCommands(wf, sub));
    for (const n of activeNodes(wf)) {
      const viaAgent = isAgentTool(wf, n);
      const sshFiles = N8N_TYPES.ssh.test(n.type) && n.parameters.resource === "file";
      if (sshFiles) {
        out.push({
          title: viaAgent
            ? `AI agent can move files to or from a remote host through n8n SSH node "${n.name}"`
            : `n8n SSH node "${n.name}" uploads or downloads files on a remote host`,
          severity: viaAgent ? "HIGH" : "MEDIUM",
          confidence: "high",
          detail:
            "The node uses an SSH login to read or write files on another machine. If the path or content comes from workflow input, it can overwrite or leak files there.",
          evidence: [nodeEvidence(n, `${n.type} resource: file`, ["parameters", "resource"])],
        });
      } else if (N8N_TYPES.executeCommand.test(n.type) || N8N_TYPES.ssh.test(n.type)) {
        const kind = N8N_TYPES.ssh.test(n.type) ? "SSH" : "Execute Command";
        // Started only by a person, a clock or an instance event: no outside input reaches the
        // command, so it is an admin script by design (blind labels, 7 Dec 2026: 0 of 2 such
        // findings were real issues). Still reported: it runs with the host's privileges.
        const internal = !viaAgent && onlyInternalStarts(wf, n);
        out.push({
          title: viaAgent
            ? `AI agent can run shell commands through n8n ${kind} node "${n.name}"`
            : `n8n ${kind} node "${n.name}" runs shell commands on ${kind === "SSH" ? "a remote host" : "the n8n host"}`,
          severity: viaAgent ? "CRITICAL" : internal ? "MEDIUM" : "HIGH",
          confidence: "high",
          detail: viaAgent
            ? "The node is connected to an AI agent as a tool, so the model chooses when and with what input it runs."
            : internal
              ? "Only manual, scheduled or instance triggers start this workflow, so no outside input reaches the command today. It still runs with the host's privileges: keep it out of workflows that outside input can start."
              : "If any part of the command comes from workflow input (webhook body, email, AI output), an attacker can inject commands.",
          evidence: [nodeEvidence(n, n.type, ["type"])],
        });
      } else if (N8N_TYPES.code.test(n.type)) {
        const { code, python } = codeOf(n);
        const clean = code ? stripComments(code, python) : "";
        const match = code ? (python ? RISKY_PY_RE : RISKY_CODE_RE).exec(clean) : null;
        if (match) {
          out.push({
            title: `n8n Code node "${n.name}" uses ${match[1] ? `the ${match[1]} module` : match[0].trim()}`,
            severity: viaAgent ? "CRITICAL" : "HIGH",
            confidence: "medium",
            method: "heuristic",
            detail: `Code nodes run with the n8n process's privileges. Access to ${match[1] ?? "environment variables / dynamic code"} can expose instance secrets or execute commands${viaAgent ? ", and this node is an AI agent tool" : ""}.`,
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
    for (const n of nodes) {
      const powerful =
        N8N_TYPES.webhook.test(n.type) ||
        N8N_TYPES.chatTrigger.test(n.type) ||
        N8N_TYPES.formTrigger.test(n.type)
          ? powerfulFrom(n)
          : false;
      const auth = n.parameters.authentication;
      const noAuth = auth === undefined || auth === "none" || auth === "";
      if (N8N_TYPES.webhook.test(n.type) && noAuth) {
        out.push({
          title: `n8n webhook "${n.name}" accepts unauthenticated requests`,
          severity: powerful ? "HIGH" : "MEDIUM",
          confidence: "high",
          detail: powerful
            ? "Anyone who learns the webhook URL can trigger a workflow that contains an AI agent or code/command execution."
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
        out.push({
          title: `n8n ${N8N_TYPES.chatTrigger.test(n.type) ? "chat" : "form"} trigger "${n.name}" is public without authentication`,
          severity: powerful ? "HIGH" : "MEDIUM",
          confidence: "high",
          detail:
            "Public chat and form triggers expose the workflow (and any AI agent behind it) to arbitrary internet input — a direct prompt-injection entry point.",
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
        out.push({
          title: `n8n MCP Server Trigger "${n.name}" accepts connections without authentication`,
          severity: acts ? "HIGH" : spendsAccount ? "MEDIUM" : "LOW",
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
  if (known !== undefined) return known;
  const t = n.type;
  const p = n.parameters;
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
    const e = typeof p.operation === "string" ? mcpToolEffect(p.operation) : undefined;
    return e === undefined ? "unknown" : e;
  }
  return null;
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
const POST_READ_PATH = /^(search|scrape|crawl|extract|lookup|find|serp|map)$/;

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
    if (e === null) read = true;
    else if (
      e !== undefined &&
      (worst === null || EFFECT_RANK.indexOf(e) < EFFECT_RANK.indexOf(worst))
    )
      worst = e;
  }
  return worst ?? (read ? null : "calls tools");
}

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
    const e = mcpToolEffect(name);
    if (e === undefined) return "calls tools";
    if (e !== null && (worst === null || EFFECT_RANK.indexOf(e) < EFFECT_RANK.indexOf(worst)))
      worst = e;
  }
  return worst;
}

/** Does this node change something outside the workflow (send, write, delete, pay, execute)? */
function hasSideEffect(n: N8nNode, asTool: boolean): boolean {
  const e = sideEffect(n, asTool);
  return e !== null && e !== "unknown";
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
        let severity = EFFECT_SEVERITY[effect];
        if (viaMcp && !mcpAuth && severity === "MEDIUM") severity = "HIGH";
        // Started only by a schedule or by hand: injected text can only come from data the
        // workflow itself reads, so a write is LOW (blind labels, 7 Dec 2026).
        const internal = !viaMcp && onlyInternalStarts(wf, host);
        if (internal && severity === "MEDIUM") severity = "LOW";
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

// NIV-018 ---------------------------------------------------------------------
// The approval step exists on paper but does not stop the action: the answer is never checked,
// another route reaches the action without it, it can never run, or the model may skip it.
const DECISION_TYPE_RE = /\.(if|switch|filter|textClassifier|code|function|stopAndError)$/i;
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
    if (!n.disabled && hasSideEffect(n, false)) {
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
      if (!n.disabled && hasSideEffect(n, false))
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
      sideEffect(d, false) !== "writes" // a row both branches append is the decision log
    )
      out.push([d, false]);
  return { items: out, more: p.more };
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
        return hasSideEffect(n, false)
          ? { emit: [{ node: n }], next: [] }
          : { emit: [], next: next(true) };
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
      if (hasSideEffect(n, false)) return { emit: usesAnswer(n) ? [] : [{ node: n }], next: [] };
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
      const e = sideEffect(n, false);
      if (
        e !== null &&
        e !== "unknown" &&
        !N8N_CHAT_RE.test(n.type) &&
        !(skipWrites && e === "writes")
      )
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
      if (hasSideEffect(n, false)) {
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
    const asksApproval = (n: N8nNode) =>
      isApprovalNode(n) &&
      (n.parameters.responseType === undefined ||
        ["approval", "undefined"].includes(textOf(n.parameters.responseType)));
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
        out.push({
          title: single
            ? `Approval "${a.name}" is disabled: "${first.name}" runs without it`
            : `Approval "${a.name}" is disabled: "${first.name}" and ${more ? "over " : ""}${acts.length - 1} more actions run without it`,
          severity: strong ? "HIGH" : "MEDIUM",
          confidence: "high",
          method: "heuristic",
          detail: `"${a.name}" is switched off (disabled), and n8n passes items straight through a disabled node: ${namesOf(acts, more)} ${single ? "runs" : "run"} without anyone being asked. Enable the approval, or remove it and the action if it is no longer wanted.`,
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
          return !n.disabled && hasSideEffect(n, false) && hit(n) ? "hitPass" : "pass";
        },
        next: (x) => successTargets(wf, byName.get(x), x),
        key: (x) => order.get(byName.get(x)!)!,
        cap: 1,
      });
    let anyAction: ReturnType<typeof memoWalk> | undefined;
    let liveAction: ReturnType<typeof memoWalk> | undefined;
    let workflowActs: boolean | undefined;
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
          : // not wired at all (and not a tool node): a gap when the workflow does act
            !/(Tool|Hitl)$/i.test(a.type) &&
            (workflowActs ??= nodes.some((x) => all_.has(x.name) && hasSideEffect(x, false)));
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
        const rest = reached.slice(MAX_ACTIONS_PER_APPROVAL).map((f) => f.node);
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
      const bypass = new Map<string, string>();
      for (const t of starts) {
        let reach: Set<string> | undefined;
        for (const x of reachableMain(wf, [t.name], blocked)) {
          const g = guarded.get(x);
          if (!g || bypass.has(x)) continue;
          if (!(reach ??= reachableMain(wf, [t.name])).has(g.approval.name)) bypass.set(x, t.name);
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
          severity: "HIGH" | "MEDIUM";
          confidence: "high" | "medium";
          method: "static" | "heuristic";
          reason: string;
        },
      ) => {
        const id = `${n.name}|${value}`; // one finding per value and node, whichever key leads to it
        if (seen.has(id)) return;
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
                  AUTH_HEADER_RE.test(k) ? { ...c, severity: "HIGH", confidence: "high" } : c,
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
        const c =
          c0 && authHeader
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
function generatedValue(v: string): boolean {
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
        c = h && { ...h, severity: "HIGH" };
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
export function n8nTransport(docs: ParsedDocument[]): RawFinding[] {
  const out: RawFinding[] = [];
  for (const wf of all(docs)) {
    for (const n of activeNodes(wf)) {
      if (N8N_TYPES.mcpClient.test(n.type) || N8N_TYPES.httpRequest.test(n.type)) {
        for (const key of ["endpointUrl", "sseEndpoint", "url"]) {
          const v = n.parameters[key];
          if (typeof v !== "string" || v.startsWith("=")) continue;
          try {
            const u = new URL(v);
            if (u.protocol === "http:" && !isLocalHost(u.hostname)) {
              out.push({
                title: `n8n node "${n.name}" calls ${N8N_TYPES.mcpClient.test(n.type) ? "an MCP server" : "a remote endpoint"} over unencrypted HTTP`,
                confidence: "high",
                evidence: [
                  nodeEvidence(n, `${key}: http://${u.host}${u.pathname}`, ["parameters", key]),
                ],
              });
            }
          } catch {
            /* not a URL */
          }
        }
      }
      const options = isRecord(n.parameters.options) ? n.parameters.options : {};
      if (options.allowUnauthorizedCerts === true || n.parameters.allowUnauthorizedCerts === true) {
        out.push({
          title: `n8n node "${n.name}" disables TLS certificate verification`,
          severity: "MEDIUM",
          confidence: "high",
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
      (!N8N_TYPES.chatTrigger.test(t.type) || t.parameters.public === true),
  );
}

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

/** Recipient fields whose value is read from the workflow's data at run time. */
function dynamicRecipients(n: N8nNode): string[] {
  const keys: string[] = [];
  walkStrings(n.parameters, [], (v, _p, k) => {
    if (RECIPIENT_KEY_RE.test(k) && v.startsWith("=") && READS_ITEM_RE.test(v)) keys.push(k);
  });
  return [...new Set(keys)];
}

/**
 * "=https://{{ … }}/x", "={{ $json.url }}", "=https://api.{{ … }}/x", "=https://api.acme.example{{ … }}":
 * the scheme or host comes from data. An expression anywhere in the host counts, also one glued to
 * the end of a literal host with no "/" before it (".evil.example/x" or "@evil.example/" moves the
 * request). One in the user info before a literal "@", or in the port, does not.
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

/** An expression that begins with a quoted "/", "?" or "#": it adds the path, query or fragment. */
const PATH_EXPR_RE = /\s*['"`][/?#]/y;

/** Is there an {{ }} in the host of this text after "scheme://"? One pass, outside-{{ }} characters only. */
function expressionInHost(rest: string): boolean {
  let hostStart = 0; // after the last literal "@" so far
  let firstExpr = -1; // first "{{" since hostStart
  let port = -1; // first literal ":" since hostStart
  for (let i = 0; i < rest.length;) {
    if (rest.startsWith("{{", i)) {
      // {{ '/' + id }} right after a literal host starts the path: the host is fixed.
      PATH_EXPR_RE.lastIndex = i + 2;
      if (i > hostStart && PATH_EXPR_RE.test(rest)) break;
      if (firstExpr < 0) firstExpr = i;
      const close = rest.indexOf("}}", i + 2);
      if (close < 0) break;
      i = close + 2;
      continue;
    }
    const c = rest[i];
    if (c === "/" || c === "?" || c === "#") break;
    if (c === "@") {
      hostStart = i + 1;
      firstExpr = -1;
      port = -1;
    } else if (c === ":" && port < 0) port = i;
    i++;
  }
  return firstExpr >= hostStart && firstExpr >= 0 && (port < 0 || firstExpr < port);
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
    const recipients = MAIL_TYPE_RE.test(s.type) ? dynamicRecipients(s) : [];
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
      READS_ITEM_RE.test(textOf(h.parameters.url));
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
      // (b) A request whose scheme or host comes from the outside input.
      for (const name of reach) {
        const h = byName.get(name);
        if (!h || !http(h)) continue;
        const url = textOf(h.parameters.url);
        // $('Config').json.site_url is the deployer's own setting; only the trigger's data counts.
        const named = namedSources(url);
        if (named.length > MAX_NAMED) continue;
        if (named.some((x) => x !== t.name && !viaSet(x, url, dynamicHost))) continue;
        if (!clean(h.name) && !named.length) continue;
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
        out.push({
          title: `HTTP Request "${h.name}" calls a host taken from outside input ("${t.name}")`,
          severity: sendsLogin ? "HIGH" : "MEDIUM",
          confidence: "medium",
          method: "heuristic",
          detail: `Whoever sends the input to "${t.name}" chooses where n8n connects (SSRF): internal services, cloud metadata (169.254.169.254) or their own server${sendsLogin ? ", which then receives the login this request carries" : ""}. Fix the host in the URL and pass only paths or parameters from the input, or check the host against an allowlist first.`,
          evidence: [nodeEvidence(h, `url = ${url.slice(0, 80)}`, ["parameters", "url"])],
        });
      }
    }
  }
  return out;
}
