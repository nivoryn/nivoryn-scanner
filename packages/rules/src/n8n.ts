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
  const out: Record<string, Record<string, string[]>> = {};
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
      (out[source] ??= {})[type] = targets;
    }
  }
  return out;
}

function readMainOutputs(raw: unknown): Record<string, string[][]> {
  const out: Record<string, string[][]> = {};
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

/** Nodes that receive "ai_tool" connections: AI agents, LLM nodes with tools, MCP Server Triggers. */
export function toolHosts(wf: N8nWorkflow): N8nNode[] {
  const targets = new Set(Object.values(wf.connections).flatMap((byType) => byType.ai_tool ?? []));
  return activeNodes(wf).filter((n) => targets.has(n.name));
}

/** Tool nodes attached to an AI agent via "ai_tool" connections (edges point tool -> agent). */
export function agentTools(wf: N8nWorkflow, agent: N8nNode): N8nNode[] {
  const names = Object.entries(wf.connections)
    .filter(([, byType]) => (byType.ai_tool ?? []).includes(agent.name))
    .map(([source]) => source);
  return activeNodes(wf).filter((n) => names.includes(n.name));
}

/** Nodes that start an execution (webhooks, schedules, app and chat triggers). */
export function triggerNodes(wf: N8nWorkflow): N8nNode[] {
  return activeNodes(wf).filter((n) => /trigger|webhook/i.test(n.type));
}

/** A human-approval step: Send-and-Wait (Slack, Gmail, Telegram, …) or a human-in-the-loop tool. */
export function isApprovalNode(n: N8nNode): boolean {
  return /sendAndWait|humanInTheLoop|Hitl|approval/i.test(
    `${n.type} ${String(n.parameters.operation ?? "")}`,
  );
}

/** Node names reachable from `starts` over "main" edges without entering `blocked`. */
export function reachableMain(
  wf: N8nWorkflow,
  starts: string[],
  blocked: Set<string> = new Set(),
): Set<string> {
  const active = new Set(activeNodes(wf).map((n) => n.name));
  const seen = new Set<string>();
  const stack = starts.filter((s) => active.has(s) && !blocked.has(s));
  while (stack.length) {
    const x = stack.pop()!;
    if (seen.has(x)) continue;
    seen.add(x);
    for (const y of wf.connections[x]?.main ?? [])
      if (active.has(y) && !blocked.has(y) && !seen.has(y)) stack.push(y);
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
  executeCommand: /^n8n-nodes-base\.executeCommand$/,
  ssh: /^n8n-nodes-base\.ssh$/,
  code: /^(n8n-nodes-base\.(code|function|functionItem)|@n8n\/n8n-nodes-langchain\.(toolCode|code))$/,
  webhook: /^n8n-nodes-base\.webhook$/,
  chatTrigger: /^@n8n\/n8n-nodes-langchain\.chatTrigger$/,
  formTrigger: /^n8n-nodes-base\.formTrigger$/,
  agent: /^@n8n\/n8n-nodes-langchain\.agent(Tool)?$/,
  mcpClient: /^@n8n\/n8n-nodes-langchain\.mcpClientTool$/,
  httpRequest: /^(n8n-nodes-base\.httpRequest(Tool)?|@n8n\/n8n-nodes-langchain\.toolHttpRequest)$/,
};
