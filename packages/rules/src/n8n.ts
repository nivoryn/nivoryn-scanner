import { isRecord, type ParsedDocument, type PathSegment } from "./model";

/**
 * Normalised view of exported n8n workflows. Supports a single workflow object
 * ({ name, nodes, connections }) and arrays of workflows (`n8n export:workflow --all`).
 */
export interface N8nNode {
  name: string;
  type: string;
  parameters: Record<string, unknown>;
  disabled: boolean;
  /** The node's typeVersion, when the export has one. */
  typeVersion?: number;
  /** "continueErrorOutput" sends failed items to an extra, last main output. */
  onError?: string;
  /** Credential types the node uses from n8n's store (the `credentials` block); never values. */
  credentialTypes: string[];
  path: PathSegment[];
  workflow: N8nWorkflow;
}

export interface N8nWorkflow {
  name: string;
  doc: ParsedDocument;
  path: PathSegment[];
  nodes: N8nNode[];
  /** Edges: source node name -> connection type -> target node names. */
  connections: Record<string, Record<string, string[]>>;
  /** Main edges per output index: source node name -> [output 0 targets, output 1 targets, ...]. */
  mainOutputs: Record<string, string[][]>;
}

function looksLikeWorkflow(v: unknown): v is { nodes: unknown[] } {
  return (
    isRecord(v) &&
    Array.isArray(v.nodes) &&
    v.nodes.some(
      (n) => isRecord(n) && typeof n.type === "string" && /n8n-nodes-|@n8n\//.test(n.type),
    )
  );
}

export function isN8nWorkflowData(data: unknown): boolean {
  return Array.isArray(data)
    ? data.length > 0 && data.some(looksLikeWorkflow)
    : looksLikeWorkflow(data);
}

function readConnections(raw: unknown): Record<string, Record<string, string[]>> {
  // No prototype: node names come from the file, and "__proto__" or "constructor" must stay
  // ordinary keys (a plain object let one export pollute Object.prototype for later scans).
  const out: Record<string, Record<string, string[]>> = Object.create(null);
  if (!isRecord(raw)) return out;
  for (const [source, byType] of Object.entries(raw)) {
    if (!isRecord(byType)) continue;
    for (const [type, outputs] of Object.entries(byType)) {
      if (!Array.isArray(outputs)) continue;
      const targets: string[] = [];
      for (const output of outputs) {
        if (!Array.isArray(output)) continue;
        for (const c of output) if (isRecord(c) && typeof c.node === "string") targets.push(c.node);
      }
      (out[source] ??= Object.create(null) as Record<string, string[]>)[type] = targets;
    }
  }
  return out;
}

function readMainOutputs(raw: unknown): Record<string, string[][]> {
  const out: Record<string, string[][]> = Object.create(null);
  if (!isRecord(raw)) return out;
  for (const [source, byType] of Object.entries(raw)) {
    if (!isRecord(byType) || !Array.isArray(byType.main)) continue;
    out[source] = byType.main.map((output) =>
      Array.isArray(output)
        ? output
            .filter((c) => isRecord(c) && typeof c.node === "string")
            .map((c) => String((c as Record<string, unknown>).node))
        : [],
    );
  }
  return out;
}

export function n8nWorkflowsOf(doc: ParsedDocument): N8nWorkflow[] {
  if (doc.source.kind !== "n8n-workflow") return [];
  const list: { value: unknown; path: PathSegment[] }[] = Array.isArray(doc.data)
    ? doc.data.map((value, i) => ({ value, path: [i] }))
    : [{ value: doc.data, path: [] }];
  const workflows: N8nWorkflow[] = [];
  for (const { value, path } of list) {
    if (!looksLikeWorkflow(value)) continue;
    const wf: N8nWorkflow = {
      name:
        typeof (value as Record<string, unknown>).name === "string"
          ? String((value as Record<string, unknown>).name)
          : "(unnamed workflow)",
      doc,
      path,
      nodes: [],
      connections: readConnections((value as Record<string, unknown>).connections),
      mainOutputs: readMainOutputs((value as Record<string, unknown>).connections),
    };
    value.nodes.forEach((n, i) => {
      if (!isRecord(n) || typeof n.type !== "string") return;
      wf.nodes.push({
        name: typeof n.name === "string" ? n.name : `node ${i}`,
        type: n.type,
        parameters: isRecord(n.parameters) ? n.parameters : {},
        disabled: n.disabled === true,
        typeVersion: typeof n.typeVersion === "number" ? n.typeVersion : undefined,
        onError:
          typeof n.onError === "string"
            ? n.onError
            : n.continueOnFail === true // older exports
              ? "continueRegularOutput"
              : undefined,
        credentialTypes: isRecord(n.credentials) ? Object.keys(n.credentials) : [],
        path: [...path, "nodes", i],
        workflow: wf,
      });
    });
    workflows.push(wf);
  }
  return workflows;
}

export function activeNodes(wf: N8nWorkflow): N8nNode[] {
  return wf.nodes.filter((n) => !n.disabled);
}

interface ToolIndex {
  hosts: N8nNode[];
  toolsOf: Map<string, N8nNode[]>;
}
const toolIndexCache = new WeakMap<N8nWorkflow, ToolIndex>();
/**
 * "ai_tool" edges, indexed once per workflow (edges point tool -> host). Rules ask for the tools of
 * every node; rescanning all connections each time made a 98 KB export with 300 agents take 9 s.
 */
function toolIndex(wf: N8nWorkflow): ToolIndex {
  let idx = toolIndexCache.get(wf);
  if (idx) return idx;
  const active = new Map(activeNodes(wf).map((n) => [n.name, n]));
  const toolsOf = new Map<string, N8nNode[]>();
  for (const [source, byType] of Object.entries(wf.connections)) {
    const tool = active.get(source);
    if (!tool) continue;
    for (const host of new Set(byType.ai_tool ?? [])) {
      const list = toolsOf.get(host) ?? [];
      if (!list.includes(tool)) list.push(tool);
      toolsOf.set(host, list);
    }
  }
  const hosts = [...active.values()].filter((n) => toolsOf.has(n.name));
  idx = { hosts, toolsOf };
  toolIndexCache.set(wf, idx);
  return idx;
}

/** Nodes that receive "ai_tool" connections: AI agents, LLM nodes with tools, MCP Server Triggers. */
export function toolHosts(wf: N8nWorkflow): N8nNode[] {
  return toolIndex(wf).hosts;
}

/** Tool nodes attached to an AI agent via "ai_tool" connections (edges point tool -> agent). */
export function agentTools(wf: N8nWorkflow, agent: N8nNode): N8nNode[] {
  // Keep the workflow's node order, as before.
  const tools = new Set(toolIndex(wf).toolsOf.get(agent.name) ?? []);
  return activeNodes(wf).filter((n) => tools.has(n));
}

/** Is this node connected to an agent, LLM or MCP trigger as a tool? */
export function isToolOfAny(wf: N8nWorkflow, node: N8nNode): boolean {
  const idx = toolIndex(wf);
  return idx.hosts.some((h) => idx.toolsOf.get(h.name)!.includes(node));
}

/** Nodes that start an execution (webhooks, schedules, app and chat triggers). */
export function triggerNodes(wf: N8nWorkflow): N8nNode[] {
  return activeNodes(wf).filter((n) => /trigger|webhook/i.test(n.type));
}

/**
 * Triggers whose input does not come from outside: started by a person in the editor, by a clock,
 * by an error in another workflow or by an n8n instance event. Everything else (webhooks, forms,
 * chat, email, app triggers, calls from other workflows) can carry outside input.
 */
const INTERNAL_TRIGGER_RE =
  /\.(manualTrigger|scheduleTrigger|cron|interval|errorTrigger|n8nTrigger|start)$/i;

/**
 * True when every trigger that can start `node` is internal (manual, schedule, error, instance).
 * False when an outside-fed trigger reaches it, or when no trigger reaches it at all (a fragment
 * pasted out of a larger workflow: its input is unknown).
 */
export function onlyInternalStarts(wf: N8nWorkflow, node: N8nNode): boolean {
  const up = upstreamOf(wf, node.name);
  const triggers = triggerNodes(wf).filter((t) => up.has(t.name) || t.name === node.name);
  const manualStarts = activeNodes(wf).filter(
    (t) => INTERNAL_TRIGGER_RE.test(t.type) && up.has(t.name),
  );
  const starts = [...new Set([...triggers, ...manualStarts])];
  return starts.length > 0 && starts.every((t) => INTERNAL_TRIGGER_RE.test(t.type));
}

/** A human-approval step: Send-and-Wait (Slack, Gmail, Telegram, …) or a human-in-the-loop tool. */
export function isApprovalNode(n: N8nNode): boolean {
  return /sendAndWait|humanInTheLoop|Hitl|approval/i.test(
    `${n.type} ${String(n.parameters.operation ?? "")}`,
  );
}

/**
 * Node names reachable from `starts` over "main" edges without entering `blocked`. A disabled node
 * is walked through (n8n passes its input straight on) but is not itself in the result.
 */
export function reachableMain(
  wf: N8nWorkflow,
  starts: string[],
  blocked: Set<string> = new Set(),
): Set<string> {
  const disabled = new Set(wf.nodes.filter((n) => n.disabled).map((n) => n.name));
  const active = new Set(wf.nodes.map((n) => n.name));
  const seen = new Set<string>();
  const stack = starts.filter((s) => active.has(s) && !blocked.has(s));
  while (stack.length) {
    const x = stack.pop()!;
    if (seen.has(x)) continue;
    seen.add(x);
    for (const y of wf.connections[x]?.main ?? [])
      if (active.has(y) && !blocked.has(y) && !seen.has(y)) stack.push(y);
  }
  for (const d of disabled) seen.delete(d);
  return seen;
}

/**
 * Main targets of a node without its error output: with onError "continueErrorOutput", n8n sends
 * failed items to the last output, which carries no result of the node itself.
 */
export function successTargets(wf: N8nWorkflow, node: N8nNode | undefined, name: string): string[] {
  const outs = wf.mainOutputs[name];
  if (!outs) return wf.connections[name]?.main ?? [];
  const keep =
    node?.onError === "continueErrorOutput" && outs.length > 1 ? outs.length - 1 : outs.length;
  return outs.slice(0, keep).flat();
}

/** Node names that can reach `target` over main edges (its upstream). */
export function upstreamOf(wf: N8nWorkflow, target: string): Set<string> {
  const reverse = new Map<string, string[]>();
  for (const [src, byType] of Object.entries(wf.connections))
    for (const t of byType.main ?? []) reverse.set(t, [...(reverse.get(t) ?? []), src]);
  const seen = new Set<string>();
  const stack = [...(reverse.get(target) ?? [])];
  while (stack.length) {
    const x = stack.pop()!;
    if (seen.has(x)) continue;
    seen.add(x);
    stack.push(...(reverse.get(x) ?? []));
  }
  return seen;
}

/** Visit every string leaf of a value with its path. */
export function walkStrings(
  value: unknown,
  path: PathSegment[],
  visit: (s: string, path: PathSegment[], key: string) => void,
  key = "",
) {
  if (typeof value === "string") visit(value, path, key);
  else if (Array.isArray(value)) value.forEach((v, i) => walkStrings(v, [...path, i], visit, key));
  else if (isRecord(value))
    for (const [k, v] of Object.entries(value)) walkStrings(v, [...path, k], visit, k);
}

export const N8N_TYPES = {
  executeCommand: /^n8n-nodes-base\.executeCommand(Tool)?$/,
  ssh: /^n8n-nodes-base\.ssh(Tool)?$/,
  code: /^(n8n-nodes-base\.(code|function|functionItem)|@n8n\/n8n-nodes-langchain\.(toolCode|code))$/,
  webhook: /^n8n-nodes-base\.webhook$/,
  chatTrigger: /^@n8n\/n8n-nodes-langchain\.chatTrigger$/,
  mcpTrigger: /^@n8n\/n8n-nodes-langchain\.mcpTrigger$/,
  formTrigger: /^n8n-nodes-base\.formTrigger$/,
  agent: /^@n8n\/n8n-nodes-langchain\.agent(Tool)?$/,
  // The built-in MCP Client Tool and the community n8n-nodes-mcp one (same toolName parameter).
  mcpClient: /^(@n8n\/n8n-nodes-langchain|n8n-nodes-mcp)\.mcpClientTool$/,
  httpRequest: /^(n8n-nodes-base\.httpRequest(Tool)?|@n8n\/n8n-nodes-langchain\.toolHttpRequest)$/,
};
