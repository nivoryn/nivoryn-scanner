import type { RawFinding } from "../rule";
import { evidenceAt, isLocalHost, isRecord, PLACEHOLDER_RE } from "../model";
import type { ParsedDocument } from "../model";
import {
  activeNodes,
  agentTools,
  isApprovalNode,
  isToolOfAny,
  onlyInternalStarts,
  toolHosts,
  N8N_TYPES,
  n8nWorkflowsOf,
  reachableMain,
  successTargets,
  triggerNodes,
  upstreamOf,
  walkStrings,
  type N8nNode,
  type N8nWorkflow,
} from "../n8n";
import { operationImpact, type Impact } from "../n8n-impact";
import { classifySecret, isPlaceholderSecret, secretParts } from "./secrets";
import { detectSecretFormats, REDACTED, secretMatches } from "@nivoryn/shared";

const all = (docs: ParsedDocument[]) => docs.flatMap(n8nWorkflowsOf);
const nodeEvidence = (n: N8nNode, snippet: string, extra: (string | number)[] = []) =>
  evidenceAt(n.workflow.doc, [...n.path, ...extra], `${n.workflow.name} › ${n.name}: ${snippet}`);

const isAgentTool = (wf: N8nWorkflow, node: N8nNode) => isToolOfAny(wf, node);

const RISKY_CODE_RE =
  /(?:require\(\s*|import\s*\(\s*|\bfrom\s+)['"`](?:node:)?(child_process|fs|fs\/promises|net|http|https|os|vm)['"`]|\bprocess\.(env|binding|mainModule)|\$env\b|\beval\s*\(|new\s+Function\s*\(|\bexecSync\b|\bspawn\s*\(/;
/** Python Code nodes (n8n runs them with Pyodide or a native runner). */
const RISKY_PY_RE =
  /\bimport\s+(subprocess|os|socket|ctypes)\b|\bfrom\s+(subprocess|os|socket|ctypes)\s+import\b|\b(subprocess)\.|\bos\.(system|popen|environ|exec\w*|spawn\w*)\b|\b(eval|exec)\s*\(|__import__\s*\(/;

/** Code without comments, so "never use eval()" in a comment is not reported. */
function stripComments(code: string, python: boolean): string {
  return python
    ? code.replace(/(^|\s)#.*$/gm, "$1")
    : code.replace(/\/\*[\s\S]*?\*\//g, " ").replace(/(^|[\s;{}])\/\/.*$/gm, "$1");
}

// NIV-015 ---------------------------------------------------------------------
export function n8nCommandExecution(docs: ParsedDocument[]): RawFinding[] {
  const out: RawFinding[] = [];
  for (const wf of all(docs)) {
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
        const python =
          n.parameters.language === "python" || n.parameters.language === "pythonNative";
        const code = (python ? ["pythonCode", "code"] : ["jsCode", "functionCode", "code"])
          .map((k) => n.parameters[k])
          .find((v) => typeof v === "string") as string | undefined;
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

// NIV-016 ---------------------------------------------------------------------
export function n8nUnauthenticatedTriggers(docs: ParsedDocument[]): RawFinding[] {
  const out: RawFinding[] = [];
  for (const wf of all(docs)) {
    const nodes = activeNodes(wf);
    const byName = new Map(nodes.map((n) => [n.name, n]));
    // What this trigger can start: nodes on its routes and the tools of agents on them. A
    // command node or an agent elsewhere in the file (another trigger's flow) does not count.
    const isPowerful = (n: N8nNode) =>
      N8N_TYPES.agent.test(n.type) ||
      N8N_TYPES.executeCommand.test(n.type) ||
      N8N_TYPES.ssh.test(n.type) ||
      (N8N_TYPES.code.test(n.type) && RISKY_CODE_RE.test(JSON.stringify(n.parameters)));
    const powerfulFrom = (t: N8nNode) => {
      for (const name of reachableMain(wf, [t.name])) {
        const x = byName.get(name);
        if (!x) continue;
        // An agent or any model node with tools attached decides on its own what to call.
        if (isPowerful(x) || agentTools(wf, x).length > 0) return true;
      }
      return false;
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

type Effect = Impact | "runs code" | "calls tools" | "unknown";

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
    const m = String(p.method ?? p.requestMethod ?? "GET").toUpperCase();
    if (m.startsWith("=")) return asTool ? "unknown" : null;
    if (!["POST", "PUT", "PATCH", "DELETE"].includes(m)) return null;
    // A POST to a fixed search/query endpoint ("google.serper.dev/search") only reads
    // (blind labels, 7 Dec 2026).
    if (m === "POST" && urlPathReads(p.url)) return null;
    return "writes";
  }
  if (N8N_TYPES.code.test(t))
    return asTool && CODE_REACH_RE.test(JSON.stringify(p)) ? "runs code" : null;
  if (N8N_TYPES.mcpClient.test(t)) return asTool ? mcpToolsEffect(p) : null;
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

// Verbs in MCP tool names ("get_file_contents", "smtp_emails_send", "create-project").
const MCP_VERB_EFFECT: [RegExp, Effect][] = [
  [/^(delete|remove|drop|destroy|purge|truncate|wipe|revoke|ban|kick)$/, "destructive"],
  [/^(pay|charge|refund|transfer|payout|invoice|purchase|buy)$/, "money"],
  [/^(send|email|mail|post|publish|reply|tweet|message|notify|sms|dm|broadcast|invite)$/, "sends"],
  [/^(run|exec|execute|eval|shell|command|bash|script|deploy|restart|reboot|kill)$/, "runs code"],
  [
    /^(create|update|edit|write|set|add|insert|upload|put|patch|modify|move|rename|merge|close|assign|approve|generate|save|apply|commit|push|upsert|enable|disable|schedule|book|cancel)$/,
    "writes",
  ],
];
const MCP_READ_VERB =
  /^(get|list|search|read|fetch|scrape|find|query|lookup|retrieve|describe|view|show|resolve|check|status|info|history|log|logs|crawl|extract|analyze|analyse|count|browse|explore|inspect|discover|summarize|docs|schema|ping|validate|whoami|stats)$/;

/** Effect of one MCP tool, from the verbs in its name; undefined when the name says nothing. */
function mcpToolEffect(name: string): Effect | null | undefined {
  const words = name
    .replace(/([a-z0-9])([A-Z])/g, "$1 $2")
    .toLowerCase()
    .split(/[^a-z0-9]+/)
    .filter(Boolean);
  for (const [re, effect] of MCP_VERB_EFFECT) if (words.some((w) => re.test(w))) return effect;
  return words.some((w) => MCP_READ_VERB.test(w)) ? null : undefined;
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
  for (const wf of all(docs)) {
    const mainFlowApproval = activeNodes(wf).some((n) => isApprovalNode(n) && !isAgentTool(wf, n));
    // A human-in-the-loop node receives the tools it wraps: it is the safe pattern, not a host.
    for (const host of toolHosts(wf).filter((h) => !isApprovalNode(h))) {
      const viaMcp = /mcpTrigger$/i.test(host.type);
      const mcpAuth =
        viaMcp && !["none", "", undefined].includes(host.parameters.authentication as string);
      for (const tool of agentTools(wf, host)) {
        const effect = sideEffect(tool, true);
        if (effect === null) continue;
        const resource =
          typeof tool.parameters.resource === "string" ? `${tool.parameters.resource}.` : "";
        const op = String(tool.parameters.operation ?? tool.parameters.method ?? "");
        const what = `${tool.type.split(".").pop()}${op ? `: ${resource}${op}` : ""}`;
        let severity = EFFECT_SEVERITY[effect];
        if (viaMcp && !mcpAuth && severity === "MEDIUM") severity = "HIGH";
        // Started only by a schedule or by hand: injected text can only come from data the
        // workflow itself reads, so a write is LOW (blind labels, 7 Dec 2026).
        const internal = !viaMcp && onlyInternalStarts(wf, host);
        if (internal && severity === "MEDIUM") severity = "LOW";
        out.push({
          title: viaMcp
            ? `MCP Server Trigger "${host.name}" exposes "${tool.name}" (${what}), which ${EFFECT_WORDS[effect]}, with no human approval`
            : `AI agent "${host.name}" can call "${tool.name}" (${what}), which ${EFFECT_WORDS[effect]}, without a human approval step`,
          severity,
          confidence: effect === "unknown" ? "low" : "medium",
          method: "heuristic",
          detail: viaMcp
            ? mcpAuth
              ? "Any MCP client with the trigger's credential can call the tool directly; there is no model or human in between. Expose only read tools, or put the tool behind a human-in-the-loop step."
              : "Any MCP client that can reach this trigger can call the tool directly; there is no model or human in between. Require authentication on the trigger and expose only read tools, or put the tool behind a human-in-the-loop step."
            : mainFlowApproval
              ? "The workflow has an approval step, but it does not gate this tool: the model calls agent tools directly, outside the workflow's routing. Wrap the tool in a human-in-the-loop tool node so every call waits for approval."
              : internal
                ? "Only a schedule or a manual run starts this agent, so injected instructions can only arrive through data the workflow reads (emails, pages, rows). Without a human-in-the-loop step, such text can still trigger the tool."
                : "The model decides when to call this tool. Without a human-in-the-loop step, injected instructions in the agent's input can trigger it.",
          evidence: [nodeEvidence(tool, `connected to "${host.name}" as ai_tool`, ["type"])],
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
  const op = String(
    (isRecord(cond.operator) ? cond.operator.operation : cond.operation) ?? "",
  ).toLowerCase();
  // "exists" / "is not empty": data.approved is false after Decline, which exists. Not a test.
  if (["exists", "notexists", "empty", "notempty"].includes(op)) return -1;
  const single =
    (isRecord(cond.operator) && cond.operator.singleValue === true) ||
    ["true", "false", "exists", "notexists", "empty", "notempty"].includes(op);
  const right = String(cond.rightValue ?? cond.value2 ?? "")
    .replace(/^=/, "")
    .trim()
    .toLowerCase();
  let negated = ["false", "notequals", "notequal", "not_equal", "isfalse"].includes(op);
  const left = String(cond.leftValue ?? cond.value1 ?? "");
  // The expression itself may negate: {{ !$json.data.approved }}, {{ $json.data.approved === false }}
  if (/!\s*\(?\s*\$json(\?\.|\.)data(\?\.|\.)approved/.test(left)) negated = !negated;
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
  stop: Set<string> = new Set(),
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

/** An expression that uses the approval answer itself ({{ $json.data.approved }}): the node records or relays the decision. */
const USES_ANSWER_RE =
  /\{\{[^}]*(data\.approved|\$json\.data\b|\$\(['"][^'"]+['"]\)\.(item|first|last|all)\(\)[^}]*\.data\b)/;
function usesAnswer(n: N8nNode): boolean {
  return USES_ANSWER_RE.test(JSON.stringify(n.parameters).replace(/\\"/g, '"'));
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
  upstream: Set<string>,
): { node: N8nNode; via?: string; declineOnly?: boolean }[] {
  const found: { node: N8nNode; via?: string; declineOnly?: boolean }[] = [];
  const reported = new Set<string>();
  const report = (node: N8nNode, via?: string, declineOnly = false) => {
    if (reported.has(node.name)) return;
    reported.add(node.name);
    found.push({ node, via, declineOnly });
  };
  const seen = new Set<string>();
  // [node, answer overwritten by a later approval]
  const stack: [string, boolean][] = successTargets(wf, approval, approval.name).map((t) => [
    t,
    false,
  ]);
  const push = (n: N8nNode, over: boolean) =>
    stack.push(...successTargets(wf, n, n.name).map((t): [string, boolean] => [t, over]));
  while (stack.length) {
    const [name, over] = stack.pop()!;
    const n = byName.get(name);
    const key = `${name}|${over}`;
    if (!n || seen.has(key) || upstream.has(name)) continue;
    seen.add(key);
    if (n.disabled) {
      push(n, over);
      continue;
    }
    if (/\.stopAndError$/i.test(n.type)) continue;
    if (isApprovalNode(n)) {
      // A second Approve/Decline approval replaces data.approved: checks after it read its answer.
      if (approvalTypeOf(n) === "double") push(n, true);
      continue;
    }
    if (over) {
      // Nothing after the later approval tests the first answer: report the first action.
      if (hasSideEffect(n, false)) {
        report(n);
        continue;
      }
      push(n, over);
      continue;
    }
    const isIf = /\.if$/i.test(n.type);
    const isFilter = /\.filter$/i.test(n.type);
    const isCode = /\.(code|function|functionItem)$/i.test(n.type);
    if (DECISION_TYPE_RE.test(n.type) && (isCode ? readsField(n) : testsAnswer(n))) {
      const test = isIf || isFilter ? approvedOutput(n) : 0;
      if (test === -1) {
        push(n, false); // "exists" / "not empty": true after Decline as well
        continue;
      }
      if (isFilter) {
        // A Filter passes on what its condition matches; matching "declined" passes Declines on.
        if (test === 1)
          for (const d of actionsFrom(wf, successTargets(wf, n, name), byName, upstream, true))
            report(d, n.name, true);
        continue;
      }
      if (/\.switch$/i.test(n.type)) {
        // Every wired output leads to the same first action: it runs whatever the answer.
        const wired = (wf.mainOutputs[n.name] ?? []).filter((t) => t.length);
        if (wired.length >= 2) {
          const firsts = wired.map(
            (t) => new Set(actionsFrom(wf, t, byName, upstream, true).map((x) => x.name)),
          );
          for (const d of actionsFrom(wf, wired[0]!, byName, upstream, true))
            if (
              firsts.every((f) => f.has(d.name)) &&
              !usesAnswer(d) &&
              sideEffect(d, false) !== "writes" // a record every branch writes is the decision log
            )
              report(d, n.name);
        }
        continue;
      }
      if (!isIf) continue; // classifier / Code that reads the answer: assume it gates
      const all = wf.mainOutputs[n.name] ?? [];
      const outputs =
        n.onError === "continueErrorOutput" && all.length > 2 ? all.slice(0, -1) : all;
      const yes = approvedOutput(n);
      const approvedActions = actionsFrom(wf, outputs[yes] ?? [], byName, upstream);
      const declineActions = actionsFrom(
        wf,
        outputs.flatMap((t, i) => (i === yes ? [] : t)),
        byName,
        upstream,
      );
      const approvedNames = new Set(approvedActions.map((x) => x.name));
      // "Swapped" only when the Approved output really does nothing (empty or No-Op only); an
      // unrecognised node there (a community node, an HTTP call) counts as doing something.
      const approvedNodes = [...reachableMain(wf, outputs[yes] ?? [])].map((x) => byName.get(x));
      const approvedDoesNothing = approvedNodes.every(
        (x) => !x || /\.(noOp|stickyNote)$/i.test(x.type),
      );
      if (approvedDoesNothing) {
        for (const d of declineActions) report(d, n.name, true);
        continue;
      }
      // The guarded action itself also runs after Decline: it is the first action on the approved
      // route and the decline route reaches it without doing anything else first (Decline ->
      // "Rewrite draft" -> the same Send). Steps further down that both routes share (an outcome
      // message, a decision log, cleanup) are by design: in the labelled sample of 7 Dec 2026 none
      // of 30 such findings was material.
      const firstApproved = new Set(
        actionsFrom(wf, outputs[yes] ?? [], byName, upstream, true).map((x) => x.name),
      );
      const firstDecline = actionsFrom(
        wf,
        outputs.flatMap((t, i) => (i === yes ? [] : t)),
        byName,
        upstream,
        true,
      );
      for (const d of firstDecline)
        if (
          approvedNames.has(d.name) &&
          firstApproved.has(d.name) &&
          !usesAnswer(d) &&
          sideEffect(d, false) !== "writes" // a row both branches append is the decision log
        )
          report(d, n.name);
      continue;
    }
    // A Set or Code node that maps the answer (status = approved/rejected) carries the decision on.
    if (/\.(set|code|function|functionItem)$/i.test(n.type) && (usesAnswer(n) || readsField(n)))
      continue;
    if (hasSideEffect(n, false) && !n.disabled) {
      if (!usesAnswer(n)) report(n);
      continue;
    }
    push(n, false);
  }
  return found;
}

export function n8nApprovalGaps(docs: ParsedDocument[]): RawFinding[] {
  const out: RawFinding[] = [];
  for (const wf of all(docs)) {
    const nodes = activeNodes(wf);
    // All nodes: n8n passes items straight through a disabled node, so the walks go through them.
    const byName = new Map(wf.nodes.map((n) => [n.name, n]));
    // Free-text and form questions (a reference check, "pick an image") are not approvals.
    const approvals = nodes.filter(
      (n) =>
        isApprovalNode(n) && ["approval", "undefined"].includes(String(n.parameters.responseType)),
    );
    if (approvals.length === 0) continue;
    const asTool = (a: N8nNode) => (wf.connections[a.name]?.ai_tool ?? []).length > 0;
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
    if (flowApprovals.length === 0 || triggers.length === 0) continue;

    const all_ = reachableMain(wf, triggers);
    const blocked = new Set(flowApprovals.map((a) => a.name));
    // Only the flows the approval belongs to: a separate trigger (an error handler, a "contract
    // signed" notification) is a different process.
    const ownTriggers = triggers.filter((t) => {
      const r = reachableMain(wf, [t]);
      return flowApprovals.some((a) => r.has(a.name));
    });
    const withoutApproval = reachableMain(wf, ownTriggers, blocked);

    for (const a of flowApprovals) {
      // b) never runs. Only a gap when an action it was meant to guard still runs from a trigger
      // another way; an orphaned branch whose action never runs either is just dead wiring.
      if (!all_.has(a.name)) {
        const outs = successTargets(wf, a, a.name);
        const live = outs.length
          ? // wired to actions: only when one of them still runs from a trigger another way
            actionsFrom(wf, outs, byName).some((g) => all_.has(g.name))
          : // not wired at all (and not a tool node): a gap when the workflow does act
            !/(Tool|Hitl)$/i.test(a.type) &&
            nodes.some((x) => all_.has(x.name) && hasSideEffect(x, false));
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
      // f) the approval guards nothing: no action follows it on any branch, while an action starts
      // beside it from the same step (parallel branches run without waiting for the answer).
      const stopAt = upstreamOf(wf, a.name);
      if (
        approvalTypeOf(a) === "double" &&
        String(a.parameters.responseType ?? "approval") === "approval" &&
        !actionsFrom(wf, successTargets(wf, a, a.name), byName, stopAt).length
      ) {
        const beside = new Map<string, N8nNode>();
        for (const p of nodes) {
          // Parallel means the same output: an IF's other branch or a loop's "done" output is an
          // alternative route, not one that runs at the same time.
          const output = (wf.mainOutputs[p.name] ?? []).find((t) => t.includes(a.name));
          if (!output) continue;
          const others = output.filter((t) => t !== a.name);
          for (const x of actionsFrom(wf, others, byName, stopAt, true)) beside.set(x.name, x);
        }
        for (const x of beside.values())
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
      }
      // e) the approval continues when it fails: if the message cannot be sent (expired token,
      // archived channel, rate limit), the next node gets an error item without an answer. A check
      // of data.approved then takes the Decline route, so only what runs on Decline is at risk;
      // for an Approve/Decline approval (c) below already reports that.
      if (a.onError === "continueRegularOutput" && approvalTypeOf(a) !== "double") {
        const next = declineReachesAction(wf, a, byName, upstreamOf(wf, a.name));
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
      // c) the answer is not checked: approve/decline, then straight into an action
      const p = a.parameters;
      const responseType = String(p.responseType ?? "approval");
      const approvalType =
        isRecord(p.approvalOptions) && isRecord(p.approvalOptions.values)
          ? p.approvalOptions.values.approvalType
          : undefined;
      if (responseType === "approval" && approvalType === "double") {
        for (const f of declineReachesAction(wf, a, byName, upstreamOf(wf, a.name))) {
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
      }
    }

    // d) (removed 7 Dec 2026) "another route reaches an action without the approval": in the
    // labelled sample 0 of 30 were material; those routes are alerts, logs and other processes.
    void withoutApproval;
  }
  return out;
}

// NIV-011 (n8n) ---------------------------------------------------------------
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
        if (/^\s*[[{]/.test(value)) {
          try {
            walkStrings(JSON.parse(value), path, (v, _p, k) => {
              if (/\{\{|^=/.test(v) || N8N_AUTH_MODE_KEYS.test(k)) return;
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
        const q = /^=?\s*https?:\/\/[^\s?#]+\?([^#\s]+)/.exec(
          value.replace(/\{\{[\s\S]*?\}\}/g, "{{}}"),
        );
        if (q)
          for (const [k, v] of new URLSearchParams(q[1]!)) {
            if (/\{\{|^=|^\$/.test(v)) continue;
            const c = classifySecret(k, v);
            if (c) push(path, k, v, c);
          }
      };
      walkStrings(n.parameters, [...n.path, "parameters"], (raw, path, key) => {
        // Expression mode with no {{ }} ("=abc123…") sends the text after "=" as it is: a literal.
        const value = /^=(?![\s\S]*\{\{)/.test(raw) ? raw.slice(1) : raw;
        nested(path, value);
        if (value.startsWith("=") || value.includes("{{")) {
          // An expression: only its literal parts count, and only known credential formats
          // ("Bearer sk-live…" pasted next to an expression).
          const literal = value.replace(/\{\{[\s\S]*?\}\}/g, " ").replace(/^=/, "");
          const known = secretMatches(literal);
          if (known.length)
            push(path, key, known[0]!, {
              severity: "HIGH",
              confidence: "high",
              method: "static",
              reason: `matches known format: ${detectSecretFormats(literal).join(", ")}`,
            });
          return;
        }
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
  }
  return out;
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

/** "=https://{{ … }}/x", "={{ $json.url }}": the scheme or host comes from data. */
function dynamicHost(url: unknown): boolean {
  if (typeof url !== "string" || !url.startsWith("=")) return false;
  const v = url.slice(1).trim();
  // {{ 'https://api.fixed.com/x/' + id }}: the host is a literal inside the expression.
  if (/^\{\{\s*['"`]https?:\/\/[^'"`{$/]+\//i.test(v)) return false;
  return /^\{\{/.test(v) || /^https?:\/\/\{\{/i.test(v);
}

/** Node names an expression reads by name: $('Config'), $node["Config"]. */
function namedSources(expr: string): string[] {
  return [...expr.matchAll(/\$\(\s*(['"])(.+?)\1\s*\)|\$node\[\s*(['"])(.+?)\3\s*\]/g)].map(
    (m) => m[2] ?? m[4]!,
  );
}

/** Nodes that only reshape the data they get (no new data from the deployer's systems). */
const SHAPING_RE =
  /\.(set|if|switch|filter|noOp|merge|code|splitOut|itemLists|dateTime|wait|respondToWebhook|html|markdown|crypto|aggregate|limit|sort|removeDuplicates|splitInBatches)$/i;
/** SQL nodes whose query text is sent as written (agent tools take $fromAI and are NIV-017's). */
const SQL_NODE_RE =
  /^n8n-nodes-base\.(mySql|postgres|microsoftSql|oracleDatabase|snowflake|questDb|crateDb|timescaleDb|cockroachDb)$/;
/** An interpolation that escapes quotes or forces a number cannot break out of the SQL string. */
const SQL_SAFE_RE =
  /\.replace\(|\b(Number|parseInt|parseFloat|Math\.\w+)\s*\(|\.(toNumber|toInt|toFloat)\(|escape|sanitize|quote/i;

/** Does an expression read the item coming from upstream (or a named trigger's data)? */
const READS_ITEM_RE = /\$json\b|\$input\b|\$\(\s*['"]|\$node\[/;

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
    const reported = new Set<string>();
    for (const t of triggers) {
      const reach = reachableMain(wf, [t.name]);
      // (a) AI text from outside input sent to a recipient chosen at run time, or published.
      for (const llmName of reach) {
        const llm = byName.get(llmName);
        if (!llm || !LLM_TEXT_RE.test(llm.type)) continue;
        const unreviewed = reachableMain(wf, successTargets(wf, llm, llm.name), approvals);
        for (const sName of unreviewed) {
          const s = byName.get(sName);
          if (!s || sideEffect(s, false) !== "sends") continue;
          // Answering the person in the chat or thread they wrote from is what a chatbot is for;
          // the relay risk is an anonymous caller choosing an email address or phone number, or a
          // public post in the deployer's name.
          if (!anonymous(t)) continue;
          const recipients = MAIL_TYPE_RE.test(s.type) ? dynamicRecipients(s) : [];
          const publishes = PUBLISH_TYPE_RE.test(s.type);
          if (!recipients.length && !publishes) continue;
          const id = `a|${llm.name}|${s.name}`;
          if (reported.has(id)) continue;
          reported.add(id);
          // With tools or retrieval the model can read private data and put it in the message.
          const reads = agentTools(wf, llm).length > 0 || /chainRetrievalQa/.test(llm.type);
          out.push({
            title: publishes
              ? `"${s.name}" publishes text that AI node "${llm.name}" writes from outside input ("${t.name}"), with no human review`
              : `"${s.name}" sends text that AI node "${llm.name}" writes from outside input ("${t.name}") to a recipient set at run time, with no human review`,
            severity: reads ? "HIGH" : "MEDIUM",
            confidence: "medium",
            method: "heuristic",
            detail: `Whoever writes the input to "${t.name}" can steer what the model writes (prompt injection)${publishes ? ", and the result is posted publicly from your account" : `, and the message goes out from your account to an address taken from the data (${recipients.join(", ")})`}${reads ? `. "${llm.name}" also has tools or retrieval, so it can be told to include private data` : ""}. Put a human approval (Send and Wait) between the AI node and the send, or send only to fixed addresses.`,
            evidence: [
              nodeEvidence(s, `${s.type} after "${llm.name}" (${llm.type.split(".").pop()})`, [
                "parameters",
              ]),
            ],
          });
        }
      }
      // (c) A database query with outside input pasted into the SQL text (SQL injection). Each
      // {{ }} piece counts on its own: it must read the trigger's data (by name, or $json over a
      // route of shaping nodes) and must not escape quotes or convert to a number.
      for (const name of reach) {
        const d = byName.get(name);
        if (!d || !SQL_NODE_RE.test(d.type)) continue;
        const query = d.parameters.query;
        if (typeof query !== "string" || !query.startsWith("=")) continue;
        const between = [...upstreamOf(wf, d.name)].filter(
          (x) => reach.has(x) && byName.has(x) && x !== t.name,
        );
        const clean = between.every((x) => SHAPING_RE.test(byName.get(x)!.type));
        const tainted = [...query.matchAll(/\{\{([\s\S]*?)\}\}/g)]
          .map((m) => m[1]!)
          .filter((e) => {
            if (SQL_SAFE_RE.test(e) || !READS_ITEM_RE.test(e)) return false;
            const named = namedSources(e);
            return named.length ? named.every((x) => x === t.name) : clean;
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
        if (!h || !N8N_TYPES.httpRequest.test(h.type) || /Tool$/.test(h.type)) continue;
        const url = h.parameters.url;
        if (!dynamicHost(url) || !READS_ITEM_RE.test(String(url))) continue;
        // Data fetched in between (another HTTP call, a database or sheet read) is the deployer's
        // own; only a route that passes outside input through plain shaping nodes counts.
        const between = [...upstreamOf(wf, h.name)].filter(
          (x) => reach.has(x) && byName.has(x) && x !== t.name,
        );
        const clean = between.every((x) => SHAPING_RE.test(byName.get(x)!.type));
        // $('Config').json.site_url is the deployer's own setting; only the trigger's data counts.
        const named = namedSources(String(url));
        if (named.some((x) => x !== t.name)) continue;
        if (!clean && !named.includes(t.name)) continue;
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
          evidence: [nodeEvidence(h, `url = ${String(url).slice(0, 80)}`, ["parameters", "url"])],
        });
      }
    }
  }
  return out;
}
