import type { RawFinding } from "../rule";
import { evidenceAt, isLocalHost, isRecord, PLACEHOLDER_RE } from "../model";
import type { ParsedDocument } from "../model";
import {
  activeNodes,
  agentTools,
  isApprovalNode,
  toolHosts,
  N8N_TYPES,
  n8nWorkflowsOf,
  reachableMain,
  triggerNodes,
  walkStrings,
  type N8nNode,
  type N8nWorkflow,
} from "../n8n";
import { operationImpact, type Impact } from "../n8n-impact";
import { classifySecret, isPlaceholderSecret } from "./secrets";
import { REDACTED } from "@nivoryn/shared";

const all = (docs: ParsedDocument[]) => docs.flatMap(n8nWorkflowsOf);
const nodeEvidence = (n: N8nNode, snippet: string, extra: (string | number)[] = []) =>
  evidenceAt(n.workflow.doc, [...n.path, ...extra], `${n.workflow.name} › ${n.name}: ${snippet}`);

function isAgentTool(wf: N8nWorkflow, node: N8nNode) {
  return toolHosts(wf).some((a) => agentTools(wf, a).some((t) => t.name === node.name));
}

const RISKY_CODE_RE =
  /require\(\s*['"`](child_process|fs|fs\/promises|net|http|https|os|vm)['"`]\s*\)|\bprocess\.(env|binding|mainModule)|\$env\b|\beval\s*\(|new\s+Function\s*\(|\bexecSync\b|\bspawn\s*\(/;

// NIV-015 ---------------------------------------------------------------------
export function n8nCommandExecution(docs: ParsedDocument[]): RawFinding[] {
  const out: RawFinding[] = [];
  for (const wf of all(docs)) {
    for (const n of activeNodes(wf)) {
      const viaAgent = isAgentTool(wf, n);
      if (N8N_TYPES.executeCommand.test(n.type) || N8N_TYPES.ssh.test(n.type)) {
        const kind = N8N_TYPES.ssh.test(n.type) ? "SSH" : "Execute Command";
        out.push({
          title: viaAgent
            ? `AI agent can run shell commands through n8n ${kind} node "${n.name}"`
            : `n8n ${kind} node "${n.name}" runs shell commands on ${kind === "SSH" ? "a remote host" : "the n8n host"}`,
          severity: viaAgent ? "CRITICAL" : "HIGH",
          confidence: "high",
          detail: viaAgent
            ? "The node is connected to an AI agent as a tool, so the model chooses when and with what input it runs."
            : "If any part of the command comes from workflow input (webhook body, email, AI output), an attacker can inject commands.",
          evidence: [nodeEvidence(n, n.type, ["type"])],
        });
      } else if (N8N_TYPES.code.test(n.type)) {
        const code = ["jsCode", "functionCode", "code", "pythonCode"]
          .map((k) => n.parameters[k])
          .find((v) => typeof v === "string") as string | undefined;
        const match = code ? RISKY_CODE_RE.exec(code) : null;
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
    const powerful = nodes.some(
      (n) =>
        N8N_TYPES.agent.test(n.type) ||
        N8N_TYPES.executeCommand.test(n.type) ||
        N8N_TYPES.ssh.test(n.type) ||
        N8N_TYPES.code.test(n.type),
    );
    for (const n of nodes) {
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
function sideEffect(n: N8nNode, asTool: boolean): Effect | null {
  if (isApprovalNode(n)) return null;
  const known = operationImpact(n);
  if (known !== undefined) return known;
  const t = n.type;
  const p = n.parameters;
  if (N8N_TYPES.executeCommand.test(t) || N8N_TYPES.ssh.test(t)) return "runs code";
  if (N8N_TYPES.httpRequest.test(t)) {
    const m = String(p.method ?? p.requestMethod ?? "GET").toUpperCase();
    if (m.startsWith("=")) return asTool ? "unknown" : null;
    return ["POST", "PUT", "PATCH", "DELETE"].includes(m) ? "writes" : null;
  }
  if (N8N_TYPES.code.test(t))
    return asTool && CODE_REACH_RE.test(JSON.stringify(p)) ? "runs code" : null;
  if (N8N_TYPES.mcpClient.test(t) || /toolWorkflow|workflowTool|executeWorkflow/i.test(t))
    return asTool ? "calls tools" : null;
  if (typeof p.operation === "string" && p.operation.startsWith("="))
    return asTool ? "unknown" : null;
  // Community / unlisted nodes: as a tool, the model can use whatever they do.
  if (asTool && !/^(n8n-nodes-base|@n8n\/n8n-nodes-langchain)\./.test(t)) return "unknown";
  return null;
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
      for (const tool of agentTools(wf, host)) {
        const effect = sideEffect(tool, true);
        if (effect === null) continue;
        const resource =
          typeof tool.parameters.resource === "string" ? `${tool.parameters.resource}.` : "";
        const op = String(tool.parameters.operation ?? tool.parameters.method ?? "");
        const what = `${tool.type.split(".").pop()}${op ? `: ${resource}${op}` : ""}`;
        let severity = EFFECT_SEVERITY[effect];
        if (viaMcp && severity === "MEDIUM") severity = "HIGH";
        out.push({
          title: viaMcp
            ? `MCP Server Trigger "${host.name}" exposes "${tool.name}" (${what}), which ${EFFECT_WORDS[effect]}, with no human approval`
            : `AI agent "${host.name}" can call "${tool.name}" (${what}), which ${EFFECT_WORDS[effect]}, without a human approval step`,
          severity,
          confidence: effect === "unknown" ? "low" : "medium",
          method: "heuristic",
          detail: viaMcp
            ? "Any MCP client that can reach this trigger can call the tool directly; there is no model or human in between. Require authentication on the trigger and expose only read tools, or put the tool behind a human-in-the-loop step."
            : mainFlowApproval
              ? "The workflow has an approval step, but it does not gate this tool: the model calls agent tools directly, outside the workflow's routing. Wrap the tool in a human-in-the-loop tool node so every call waits for approval."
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
  const single =
    (isRecord(cond.operator) && cond.operator.singleValue === true) ||
    ["true", "false", "exists", "notexists", "empty", "notempty"].includes(op);
  const right = String(cond.rightValue ?? cond.value2 ?? "")
    .replace(/^=/, "")
    .trim()
    .toLowerCase();
  let negated = ["false", "notequals", "notequal", "not_equal", "isfalse"].includes(op);
  if (!single && /^(false|declined?|rejected?|no)$/.test(right)) negated = !negated;
  return negated ? 1 : 0;
}

/** Side-effect actions reachable from `starts`, walking through everything except approvals and Stop-and-Error. */
function actionsFrom(wf: N8nWorkflow, starts: string[], byName: Map<string, N8nNode>): N8nNode[] {
  const out: N8nNode[] = [];
  const seen = new Set<string>();
  const stack = [...starts];
  while (stack.length) {
    const x = stack.pop()!;
    const n = byName.get(x);
    if (!n || seen.has(x)) continue;
    seen.add(x);
    if (isApprovalNode(n) || /\.stopAndError$/i.test(n.type)) continue;
    if (hasSideEffect(n, false)) out.push(n);
    stack.push(...(wf.connections[x]?.main ?? []));
  }
  return out;
}

/**
 * Walk forward from a double (Approve/Decline) approval and return side-effect actions that run
 * after Decline.
 * - No node reads the answer before an action: the action runs on Decline too.
 * - An IF reads the answer: an action on its Decline output is reported only if the Approved output
 *   also reaches it (the guarded action runs either way), or if the Approved output reaches no
 *   action at all (the branches look swapped). Decline-only notifications and retries are normal.
 * - A Filter reading the answer gates; a Switch, classifier or Code node reading it is assumed to gate.
 * - An IF, Switch or Code node that does not read the answer gates nothing and is walked through.
 */
function declineReachesAction(
  wf: N8nWorkflow,
  approval: N8nNode,
  byName: Map<string, N8nNode>,
): { node: N8nNode; via?: string }[] {
  const found: { node: N8nNode; via?: string }[] = [];
  const reported = new Set<string>();
  const report = (node: N8nNode, via?: string) => {
    if (reported.has(node.name)) return;
    reported.add(node.name);
    found.push({ node, via });
  };
  const seen = new Set<string>();
  const stack = [...(wf.connections[approval.name]?.main ?? [])];
  while (stack.length) {
    const name = stack.pop()!;
    const n = byName.get(name);
    if (!n || seen.has(name)) continue;
    seen.add(name);
    if (isApprovalNode(n) || /\.stopAndError$/i.test(n.type)) continue;
    if (DECISION_TYPE_RE.test(n.type) && readsApproval(n)) {
      if (!/\.if$/i.test(n.type)) continue; // Filter / Switch / classifier / Code: assume it gates
      const outputs = wf.mainOutputs[n.name] ?? [];
      const yes = approvedOutput(n);
      const approvedActions = actionsFrom(wf, outputs[yes] ?? [], byName);
      const declineActions = actionsFrom(
        wf,
        outputs.flatMap((t, i) => (i === yes ? [] : t)),
        byName,
      );
      const approvedNames = new Set(approvedActions.map((x) => x.name));
      // "Swapped" only when the Approved output really does nothing (empty or No-Op only); an
      // unrecognised node there (a community node, an HTTP call) counts as doing something.
      const approvedNodes = [...reachableMain(wf, outputs[yes] ?? [])].map((x) => byName.get(x));
      const approvedDoesNothing = approvedNodes.every(
        (x) => !x || /\.(noOp|stickyNote)$/i.test(x.type),
      );
      for (const d of declineActions)
        if (approvedDoesNothing || approvedNames.has(d.name)) report(d, n.name);
      continue;
    }
    if (hasSideEffect(n, false)) {
      report(n);
      continue;
    }
    stack.push(...(wf.connections[name]?.main ?? []));
  }
  return found;
}

export function n8nApprovalGaps(docs: ParsedDocument[]): RawFinding[] {
  const out: RawFinding[] = [];
  for (const wf of all(docs)) {
    const nodes = activeNodes(wf);
    const byName = new Map(nodes.map((n) => [n.name, n]));
    // Free-text and form questions (a reference check, "pick an image") are not approvals.
    const approvals = nodes.filter(
      (n) =>
        isApprovalNode(n) && ["approval", "undefined"].includes(String(n.parameters.responseType)),
    );
    if (approvals.length === 0) continue;
    const asTool = (a: N8nNode) => (wf.connections[a.name]?.ai_tool ?? []).length > 0;
    // A human-in-the-loop tool node wraps other tools and enforces the approval: that's the safe pattern.
    const toolApprovals = approvals.filter(
      (a) => asTool(a) && !/Hitl|humanInTheLoop/i.test(a.type),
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
      // b) never runs
      if (!all_.has(a.name)) {
        out.push({
          title: `Approval "${a.name}" is never reached from a trigger`,
          severity: "MEDIUM",
          confidence: "medium",
          method: "heuristic",
          detail:
            "No trigger leads to this approval step, so it never runs. Anything it was meant to guard runs without it.",
          evidence: [nodeEvidence(a, "not reachable from any trigger", ["type"])],
        });
        continue;
      }
      // c) the answer is not checked: approve/decline, then straight into an action
      const p = a.parameters;
      const responseType = String(p.responseType ?? "approval");
      const approvalType =
        isRecord(p.approvalOptions) && isRecord(p.approvalOptions.values)
          ? p.approvalOptions.values.approvalType
          : undefined;
      if (responseType === "approval" && approvalType === "double") {
        for (const f of declineReachesAction(wf, a, byName)) {
          out.push({
            title: `Approval "${a.name}" is not checked before "${f.node.name}" runs`,
            severity: "HIGH",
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

    // d) another route reaches the action without the approval (steps that feed the approval excluded)
    const feedsApproval = new Set<string>();
    for (const n of nodes) {
      const r = reachableMain(wf, [n.name]);
      if (flowApprovals.some((a) => a.name !== n.name && r.has(a.name))) feedsApproval.add(n.name);
    }
    for (const n of nodes) {
      if (isApprovalNode(n) || isAgentTool(wf, n) || feedsApproval.has(n.name)) continue;
      if (!withoutApproval.has(n.name) || !hasSideEffect(n, false)) continue;
      out.push({
        title: `"${n.name}" can run without passing the workflow's approval step`,
        severity: "LOW",
        confidence: "low",
        method: "heuristic",
        detail: `This workflow asks for approval in ${flowApprovals.map((a) => `"${a.name}"`).join(", ")}, but a route from a trigger reaches this action without it. Check whether this action needs the same approval.`,
        evidence: [nodeEvidence(n, "reachable from a trigger without an approval step", ["type"])],
      });
    }
  }
  return out;
}

// NIV-011 (n8n) ---------------------------------------------------------------
// sessionKey: the conversation ID of n8n's chat-memory nodes, not a credential.
const N8N_AUTH_MODE_KEYS =
  /^(authentication|genericAuthType|nodeCredentialType|authType|authenticationMethod|sessionKey)$/;

export function n8nSecrets(docs: ParsedDocument[]): RawFinding[] {
  const out: RawFinding[] = [];
  for (const wf of all(docs)) {
    for (const n of wf.nodes) {
      const seen = new Set<string>();
      // Name/value header & query pairs (HTTP Request node format)
      walkStrings(n.parameters, [...n.path, "parameters"], (value, path, key) => {
        if (value.startsWith("=") || value.includes("{{")) return; // n8n expression, not a literal
        // Login-mode selectors ("genericCredentialType", "httpHeaderAuth", …) name how a node
        // authenticates (the secret itself lives in n8n's credential store); see N8N_AUTH_MODE_KEYS.
        if (N8N_AUTH_MODE_KEYS.test(key)) return;
        const parent = path.slice(0, -1);
        let effectiveKey = key;
        if (key === "value") {
          const sibling = n.parameters && lookup(n, parent.slice(n.path.length + 1), "name");
          if (typeof sibling === "string") effectiveKey = sibling;
        }
        const c =
          classifySecret(effectiveKey, value) ??
          (/^(authorization|x-api-key|api-key|apikey|cookie)$/i.test(effectiveKey) &&
          !PLACEHOLDER_RE.test(value) &&
          !isPlaceholderSecret(value) &&
          value.length >= 8
            ? {
                severity: "HIGH" as const,
                confidence: "high" as const,
                method: "static" as const,
                reason: "literal credential header",
              }
            : undefined);
        if (!c) return;
        const id = path.join("/");
        if (seen.has(id)) return;
        seen.add(id);
        out.push({
          title: `Literal credential in n8n node "${n.name}" (${effectiveKey || "value"})`,
          severity: c.severity,
          confidence: c.confidence,
          method: c.method,
          detail: `Value not shown: ${c.reason}. Use an n8n credential instead of a hard-coded value; exported workflows are shared and committed.`,
          evidence: [
            evidenceAt(
              wf.doc,
              path,
              `${wf.name} › ${n.name} ${effectiveKey || "parameter"} = ${REDACTED}`,
            ),
          ],
        });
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
