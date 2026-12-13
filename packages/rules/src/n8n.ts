import { isRecord, textOf, type ParsedDocument, type PathSegment } from "./model";
import { N8N_OPS } from "./n8n-ops.generated";

/**
 * Normalised view of exported n8n workflows. Supports a single workflow object
 * ({ name, nodes, connections }), arrays of workflows (`n8n export:workflow --all`) and the
 * n8n API / backup shape that wraps them in "data" ({ data: [workflow, ...] } or { data: workflow }).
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
  /** The workflow's id in its n8n instance (the export's "id"), when it has one. */
  id?: string;
  /**
   * Set for a workflow written inline in another workflow's node (Execute Workflow or a workflow
   * tool with Source "Define Below": the workflowJson parameter). Its nodes all point at that
   * parameter, since a path cannot go inside a JSON text.
   */
  embeddedIn?: N8nNode;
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

/**
 * The workflows of a file with their paths: the file itself, the items of a top-level array, or
 * the content of a top-level "data" key (the n8n REST API answers { data: [...] } and backups keep
 * that shape). Anything that does not look like a workflow is left out.
 */
function workflowCandidates(data: unknown): { value: unknown; path: PathSegment[] }[] {
  if (Array.isArray(data)) return data.map((value, i) => ({ value, path: [i] }));
  if (isRecord(data) && !looksLikeWorkflow(data) && Object.hasOwn(data, "data")) {
    const inner = data.data;
    if (Array.isArray(inner)) return inner.map((value, i) => ({ value, path: ["data", i] }));
    return [{ value: inner, path: ["data"] }];
  }
  return [{ value: data, path: [] }];
}

export function isN8nWorkflowData(data: unknown): boolean {
  return workflowCandidates(data).some(({ value }) => looksLikeWorkflow(value));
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
            .map((c) => (c as Record<string, unknown>).node as string)
        : [],
    );
  }
  return out;
}

export function n8nWorkflowsOf(doc: ParsedDocument): N8nWorkflow[] {
  if (doc.source.kind !== "n8n-workflow") return [];
  const workflows: N8nWorkflow[] = [];
  for (const { value, path } of workflowCandidates(doc.data)) {
    const wf = workflowFromValue(value, doc, path);
    if (wf) workflows.push(wf);
  }
  return workflows;
}

/**
 * One workflow from its exported value, or undefined when the value does not look like one.
 * `embeddedIn`: the node whose workflowJson parameter holds the value; every node then gets that
 * parameter's path (`at`).
 */
export function workflowFromValue(
  value: unknown,
  doc: ParsedDocument,
  path: PathSegment[],
  embeddedIn?: { node: N8nNode; at: PathSegment[] },
): N8nWorkflow | undefined {
  if (!looksLikeWorkflow(value)) return undefined;
  const raw = value as Record<string, unknown>;
  const id =
    typeof raw.id === "string" && raw.id !== ""
      ? raw.id
      : typeof raw.id === "number" && Number.isFinite(raw.id)
        ? String(raw.id)
        : undefined;
  const wf: N8nWorkflow = {
    name: typeof raw.name === "string" ? raw.name : "(unnamed workflow)",
    ...(id !== undefined ? { id } : {}),
    ...(embeddedIn ? { embeddedIn: embeddedIn.node } : {}),
    doc,
    path,
    nodes: [],
    connections: readConnections(raw.connections),
    mainOutputs: readMainOutputs(raw.connections),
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
      path: embeddedIn ? embeddedIn.at : [...path, "nodes", i],
      workflow: wf,
    });
  });
  return wf;
}

export function activeNodes(wf: N8nWorkflow): N8nNode[] {
  return wf.nodes.filter((n) => !n.disabled);
}

interface ToolIndex {
  hosts: N8nNode[];
  toolsOf: Map<string, N8nNode[]>;
  /** Every node attached as a tool to one of `hosts`. */
  tools: Set<N8nNode>;
  /** toolsOf in the workflow's node order, filled on first use. */
  ordered: Map<string, N8nNode[]>;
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
  // Connection keys are distinct names, so each tool node is added to a host's list once.
  for (const [source, byType] of Object.entries(wf.connections)) {
    const tool = active.get(source);
    if (!tool) continue;
    for (const host of new Set(byType.ai_tool ?? [])) {
      const list = toolsOf.get(host);
      if (list) list.push(tool);
      else toolsOf.set(host, [tool]);
    }
  }
  const hosts = [...active.values()].filter((n) => toolsOf.has(n.name));
  const tools = new Set(hosts.flatMap((h) => toolsOf.get(h.name)!));
  idx = { hosts, toolsOf, tools, ordered: new Map() };
  toolIndexCache.set(wf, idx);
  return idx;
}

/** Nodes that receive "ai_tool" connections: AI agents, LLM nodes with tools, MCP Server Triggers. */
export function toolHosts(wf: N8nWorkflow): N8nNode[] {
  return toolIndex(wf).hosts;
}

/** Tool nodes attached to an AI agent via "ai_tool" connections (edges point tool -> agent). */
export function agentTools(wf: N8nWorkflow, agent: N8nNode): N8nNode[] {
  const idx = toolIndex(wf);
  let list = idx.ordered.get(agent.name);
  if (!list) {
    // In the workflow's node order, as before (it filtered all active nodes on every call).
    const order = nodeOrder(wf);
    list = [...(idx.toolsOf.get(agent.name) ?? [])].sort((a, b) => order.get(a)! - order.get(b)!);
    idx.ordered.set(agent.name, list);
  }
  return [...list];
}

/** Is this node connected to an agent, LLM or MCP trigger as a tool? */
export function isToolOfAny(wf: N8nWorkflow, node: N8nNode): boolean {
  return toolIndex(wf).tools.has(node);
}

/**
 * Per-workflow indexes for the graph walks, built once. The walks used to rebuild them on every
 * call, which made plain 50-200 KB workflows take seconds to minutes (audit R5).
 */
interface GraphIndex {
  /** Names of all nodes, disabled ones included: the main walks only step onto these. */
  names: Set<string>;
  /** Names of disabled nodes: walked through, never in a result. */
  disabled: Set<string>;
  /** Main edges reversed (target -> sources), for every source key in connections. */
  reverse: Map<string, string[]>;
  order: Map<N8nNode, number>;
  starts?: StartIndex;
  /** Strongly connected component of every name over main edges, filled on first use. */
  scc?: Map<string, number>;
}
const graphCache = new WeakMap<N8nWorkflow, GraphIndex>();
function graph(wf: N8nWorkflow): GraphIndex {
  let g = graphCache.get(wf);
  if (g) return g;
  const reverse = new Map<string, string[]>();
  for (const [src, byType] of Object.entries(wf.connections))
    for (const t of byType.main ?? []) {
      const list = reverse.get(t);
      if (list) list.push(src);
      else reverse.set(t, [src]);
    }
  g = {
    names: new Set(wf.nodes.map((n) => n.name)),
    disabled: new Set(wf.nodes.filter((n) => n.disabled).map((n) => n.name)),
    reverse,
    order: new Map(wf.nodes.map((n, i) => [n, i])),
  };
  graphCache.set(wf, g);
  return g;
}
/** Position of each node in the workflow's node list. */
export const nodeOrder = (wf: N8nWorkflow): ReadonlyMap<N8nNode, number> => graph(wf).order;

/**
 * Strongly connected components of the main graph (every name in connections, as upstreamOf walks
 * it), numbered by an iterative Tarjan walk. Two names share a number exactly when each reaches the
 * other.
 */
function sccIndex(wf: N8nWorkflow): Map<string, number> {
  const g = graph(wf);
  if (g.scc) return g.scc;
  const next = (x: string) => wf.connections[x]?.main ?? [];
  const comp = new Map<string, number>();
  const index = new Map<string, number>();
  const low = new Map<string, number>();
  const stack: string[] = [];
  const onStack = new Set<string>();
  let counter = 0;
  let comps = 0;
  const roots = new Set<string>([...wf.nodes.map((n) => n.name), ...Object.keys(wf.connections)]);
  for (const root of roots) {
    if (index.has(root)) continue;
    const work: { v: string; succ: string[]; i: number }[] = [];
    const open = (v: string) => {
      index.set(v, counter);
      low.set(v, counter++);
      stack.push(v);
      onStack.add(v);
      work.push({ v, succ: next(v), i: 0 });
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
      if (low.get(top.v) === index.get(top.v)) {
        let x: string;
        do {
          x = stack.pop()!;
          onStack.delete(x);
          comp.set(x, comps);
        } while (x !== top.v);
        comps++;
      }
    }
  }
  g.scc = comp;
  return comp;
}

/**
 * The names of upstreamOf(wf, name) that a walk forward from `name`'s outputs can meet: those in a
 * cycle with it. (A name both downstream and upstream of `name` is in its strongly connected
 * component, and a walk that leaves the component never comes back to it.) The walks after an
 * approval used upstreamOf as their stop set; computing it per approval made them quadratic.
 */
export function cycleMates(wf: N8nWorkflow, name: string): { has(x: string): boolean } {
  const scc = sccIndex(wf);
  const own = scc.get(name);
  return { has: (x: string) => own !== undefined && scc.get(x) === own };
}

/** One step of a memoised walk: "stop" ends it, "hit" is a result, "pass" walks on. */
export type WalkStep = "stop" | "hit" | "pass" | "hitPass";
export interface WalkResult {
  /** The first `cap` results by `key`. */
  names: string[];
  /** There are more results than `names` holds. */
  more: boolean;
  /** `flag` holds for at least one result (all results, not only the listed ones). */
  flag: boolean;
}

/**
 * A walk whose steps do not depend on where it started, memoised per name: each name's results
 * are computed once (strongly connected components share theirs), so any number of walks over the
 * same graph costs O(cap x (names + edges)) together. Results are kept sorted by `key` and capped.
 */
export function memoWalk(spec: {
  step: (name: string) => WalkStep;
  next: (name: string) => string[];
  key: (name: string) => number;
  flag?: (name: string) => boolean;
  cap: number;
}): (starts: Iterable<string>) => WalkResult {
  const steps = new Map<string, WalkStep>();
  const stepOf = (x: string) => {
    let k = steps.get(x);
    if (k === undefined) steps.set(x, (k = spec.step(x)));
    return k;
  };
  const res = new Map<string, WalkResult>();
  const index = new Map<string, number>();
  const low = new Map<string, number>();
  const stack: string[] = [];
  const onStack = new Set<string>();
  let counter = 0;
  const merge = (own: string[], parts: WalkResult[], flag: boolean): WalkResult => {
    const all = new Set(own);
    let more = false;
    for (const p of parts) {
      for (const x of p.names) all.add(x);
      more ||= p.more;
      flag ||= p.flag;
    }
    const names = [...all].sort((a, b) => spec.key(a) - spec.key(b));
    if (names.length > spec.cap) more = true;
    return { names: names.slice(0, spec.cap), more, flag };
  };
  const compute = (root: string) => {
    if (res.has(root) || index.has(root)) return;
    const work: { v: string; succ: string[]; i: number }[] = [];
    const open = (v: string) => {
      index.set(v, counter);
      low.set(v, counter++);
      stack.push(v);
      onStack.add(v);
      const k = stepOf(v);
      work.push({ v, succ: k === "pass" || k === "hitPass" ? spec.next(v) : [], i: 0 });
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
        x = stack.pop()!;
        onStack.delete(x);
        members.push(x);
      } while (x !== top.v);
      const own: string[] = [];
      const parts: WalkResult[] = [];
      let flag = false;
      for (const m of members) {
        const k = stepOf(m);
        if (k === "hit" || k === "hitPass") {
          own.push(m);
          if (spec.flag?.(m)) flag = true;
        }
        if (k === "pass" || k === "hitPass")
          for (const w of spec.next(m)) {
            const r = res.get(w);
            if (r) parts.push(r);
          }
      }
      const r = merge(own, parts, flag);
      for (const m of members) res.set(m, r);
    }
  };
  return (starts) => {
    const parts: WalkResult[] = [];
    for (const s of new Set(starts)) {
      compute(s);
      parts.push(res.get(s)!);
    }
    return merge([], parts, false);
  };
}

/**
 * For each label i in order, every name reachableMain(wf, starts[i], blocked) meets gets label i,
 * but a name keeps only the first `cap` labels that reach it (then `overflow` holds it). Once a name
 * holds `cap` labels, so does everything after it, so a walk stops there: O(cap x (names + edges))
 * in all, where one reachableMain per label was quadratic. Disabled nodes are walked through and
 * hold labels like any name; callers look only at the names they ask about.
 */
export function reachLabels(
  wf: N8nWorkflow,
  starts: string[][],
  blocked: ReadonlySet<string>,
  cap: number,
): { labels: Map<string, number[]>; overflow: Set<string> } {
  const { names } = graph(wf);
  const enter = (x: string) => names.has(x) && !blocked.has(x);
  const labels = new Map<string, number[]>();
  const mark = new Map<string, number>();
  const overflow = new Set<string>();
  starts.forEach((from, i) => {
    const stack = from.filter(enter);
    while (stack.length) {
      const x = stack.pop()!;
      if (mark.get(x) === i) continue;
      mark.set(x, i);
      let list = labels.get(x);
      if (!list) labels.set(x, (list = []));
      if (list.length >= cap) {
        overflow.add(x);
        continue;
      }
      list.push(i);
      for (const y of wf.connections[x]?.main ?? [])
        if (enter(y) && mark.get(y) !== i) stack.push(y);
    }
  });
  // A name after one that has more than `cap` labels has more than `cap` too.
  const stack = [...overflow];
  while (stack.length) {
    const x = stack.pop()!;
    for (const y of wf.connections[x]?.main ?? [])
      if (enter(y) && !overflow.has(y)) {
        overflow.add(y);
        stack.push(y);
      }
  }
  return { labels, overflow };
}

/**
 * Start nodes whose type name has neither "trigger" nor "webhook": the Email Trigger (IMAP) and the
 * legacy Start, Cron and Interval nodes. (A structural test, "no incoming edge", also picks up the
 * first node of every unwired fragment: it changed 350 corpus workflows against 91 for this list.)
 */
const START_TYPE_RE = /^n8n-nodes-base\.(emailReadImap|start|cron|interval)$/;

/** Nodes that start an execution (webhooks, schedules, app, chat and email triggers). */
export function triggerNodes(wf: N8nWorkflow): N8nNode[] {
  return activeNodes(wf).filter(
    (n) => /trigger|webhook/i.test(n.type) || START_TYPE_RE.test(n.type),
  );
}

/**
 * Triggers whose input does not come from outside: started by a person in the editor, by a clock,
 * by an error in another workflow or by an n8n instance event. Everything else (webhooks, forms,
 * chat, email, app triggers, calls from other workflows) can carry outside input.
 */
export const INTERNAL_TRIGGER_RE =
  /\.(manualTrigger|scheduleTrigger|cron|interval|errorTrigger|n8nTrigger|start)$/i;

/**
 * True when every trigger that can start `node` is internal (manual, schedule, error, instance).
 * False when an outside-fed trigger reaches it, or when no trigger reaches it at all (a fragment
 * pasted out of a larger workflow: its input is unknown).
 */
export function onlyInternalStarts(wf: N8nWorkflow, node: N8nNode): boolean {
  // The starts that reach a node are its upstream triggers (and itself, if it is one) plus
  // internal-type nodes upstream of it. Precomputed for all nodes at once: one walk forward from
  // the internal starts and one from the outside-fed triggers (it was one upstream walk per node).
  const s = startIndex(wf);
  const outside = s.outsideReach.has(node.name) || s.outsideNamed.has(node.name);
  const internal = s.internalReach.has(node.name) || s.internalNamed.has(node.name);
  return internal && !outside;
}

/** True when a trigger that is not internal (webhook, form, chat, mail, sub-workflow call…) reaches `node`. */
export function outsideStartReaches(wf: N8nWorkflow, node: N8nNode): boolean {
  const s = startIndex(wf);
  return s.outsideReach.has(node.name) || s.outsideNamed.has(node.name);
}

interface StartIndex {
  /** Names downstream (one step or more, over any main edge) of an internal-type active node. */
  internalReach: Set<string>;
  /** Names downstream of an active trigger that is not internal. */
  outsideReach: Set<string>;
  /** Names of active internal triggers / outside-fed triggers themselves. */
  internalNamed: Set<string>;
  outsideNamed: Set<string>;
}
function startIndex(wf: N8nWorkflow): StartIndex {
  const g = graph(wf);
  if (g.starts) return g.starts;
  const internal = activeNodes(wf).filter((t) => INTERNAL_TRIGGER_RE.test(t.type));
  const outside = triggerNodes(wf).filter((t) => !INTERNAL_TRIGGER_RE.test(t.type));
  g.starts = {
    internalReach: downstreamOf(
      wf,
      internal.map((t) => t.name),
    ),
    outsideReach: downstreamOf(
      wf,
      outside.map((t) => t.name),
    ),
    internalNamed: new Set(
      triggerNodes(wf)
        .filter((t) => INTERNAL_TRIGGER_RE.test(t.type))
        .map((t) => t.name),
    ),
    outsideNamed: new Set(outside.map((t) => t.name)),
  };
  return g.starts;
}

/**
 * Node types that have a Send-and-Wait operation in n8n's own node descriptions (Gmail, Slack,
 * Telegram, Outlook, Teams, Discord, …). n8n reads only a node's declared parameters, so an
 * "operation": "sendAndWait" on any other node (an agent, an HTTP or Code tool) does nothing.
 */
const SEND_AND_WAIT_TYPES: ReadonlySet<string> = new Set(
  Object.entries(N8N_OPS)
    .filter(([, entries]) =>
      entries.some((e) => Object.keys(e.w).some((k) => k.endsWith(":sendAndWait"))),
    )
    .map(([type]) => type),
);

/** A human-approval step: Send-and-Wait (Slack, Gmail, Telegram, …) or a human-in-the-loop tool. */
export function isApprovalNode(n: N8nNode): boolean {
  if (/sendAndWait|humanInTheLoop|Hitl|approval/i.test(n.type)) return true;
  const base = n.type.endsWith("Tool") ? n.type.slice(0, -4) : n.type;
  return SEND_AND_WAIT_TYPES.has(base) && textOf(n.parameters.operation) === "sendAndWait";
}

/**
 * Node names reachable from `starts` over "main" edges without entering `blocked`. A disabled node
 * is walked through (n8n passes its input straight on) but is not itself in the result.
 */
export function reachableMain(
  wf: N8nWorkflow,
  starts: string[],
  blocked: ReadonlySet<string> = NOTHING,
): Set<string> {
  const { names, disabled } = graph(wf);
  const seen = new Set<string>();
  const stack = starts.filter((s) => names.has(s) && !blocked.has(s));
  while (stack.length) {
    const x = stack.pop()!;
    if (seen.has(x)) continue;
    seen.add(x);
    for (const y of wf.connections[x]?.main ?? [])
      if (names.has(y) && !blocked.has(y) && !seen.has(y)) stack.push(y);
  }
  if (disabled.size) for (const x of seen) if (disabled.has(x)) seen.delete(x);
  return seen;
}
const NOTHING: ReadonlySet<string> = new Set();

/**
 * Names that reach one of `targets` over main edges, walking only through nodes of the file (the
 * targets themselves included when they are nodes): the reverse of reachableMain without `blocked`.
 * reachableMain(wf, [x]) meets a target exactly when x is in this set.
 */
export function reachingMain(wf: N8nWorkflow, targets: Iterable<string>): Set<string> {
  const { names, reverse } = graph(wf);
  const seen = new Set<string>();
  const stack = [...targets].filter((t) => names.has(t));
  while (stack.length) {
    const x = stack.pop()!;
    if (seen.has(x)) continue;
    seen.add(x);
    for (const y of reverse.get(x) ?? []) if (names.has(y) && !seen.has(y)) stack.push(y);
  }
  return seen;
}

/**
 * Names one or more main edges after any of `sources`, over every edge in connections (names that
 * are not nodes included): the forward counterpart of upstreamOf. A name is in it exactly when one
 * of the sources is in upstreamOf(name).
 */
export function downstreamOf(wf: N8nWorkflow, sources: Iterable<string>): Set<string> {
  const seen = new Set<string>();
  const stack: string[] = [];
  for (const s of sources) stack.push(...(wf.connections[s]?.main ?? []));
  while (stack.length) {
    const x = stack.pop()!;
    if (seen.has(x)) continue;
    seen.add(x);
    for (const y of wf.connections[x]?.main ?? []) if (!seen.has(y)) stack.push(y);
  }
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

/** Names with a main edge into `name` (a source with several such edges is listed more than once). */
export function mainSources(wf: N8nWorkflow, name: string): readonly string[] {
  return graph(wf).reverse.get(name) ?? [];
}

/** Node names that can reach `target` over main edges (its upstream). */
export function upstreamOf(wf: N8nWorkflow, target: string): Set<string> {
  const { reverse } = graph(wf);
  const seen = new Set<string>();
  const stack = [...(reverse.get(target) ?? [])];
  while (stack.length) {
    const x = stack.pop()!;
    if (seen.has(x)) continue;
    seen.add(x);
    for (const y of reverse.get(x) ?? []) if (!seen.has(y)) stack.push(y);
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
  // AI Transform keeps the code it generated in jsCode and runs it like a Code node.
  code: /^(n8n-nodes-base\.(code|function|functionItem|aiTransform)|@n8n\/n8n-nodes-langchain\.(toolCode|code))$/,
  webhook: /^n8n-nodes-base\.webhook$/,
  chatTrigger: /^@n8n\/n8n-nodes-langchain\.chatTrigger$/,
  mcpTrigger: /^@n8n\/n8n-nodes-langchain\.mcpTrigger$/,
  formTrigger: /^n8n-nodes-base\.formTrigger$/,
  agent: /^@n8n\/n8n-nodes-langchain\.agent(Tool)?$/,
  // The built-in MCP Client Tool and the community n8n-nodes-mcp one (same toolName parameter).
  mcpClient: /^(@n8n\/n8n-nodes-langchain|n8n-nodes-mcp)\.mcpClientTool$/,
  httpRequest: /^(n8n-nodes-base\.httpRequest(Tool)?|@n8n\/n8n-nodes-langchain\.toolHttpRequest)$/,
};

/**
 * Data saved with a workflow export besides its nodes: "pinData" (pinned test output per node name,
 * often a captured webhook request with its headers) and "staticData" (state the workflow keeps
 * between runs, where Code nodes cache tokens). Only objects are returned, with their paths.
 */
export function savedDataOf(
  wf: N8nWorkflow,
): { key: "pinData" | "staticData"; value: Record<string, unknown>; path: PathSegment[] }[] {
  let raw: unknown = wf.doc.data;
  for (const seg of wf.path) raw = Array.isArray(raw) ? raw[seg as number] : undefined;
  if (!isRecord(raw)) return [];
  const out: {
    key: "pinData" | "staticData";
    value: Record<string, unknown>;
    path: PathSegment[];
  }[] = [];
  for (const key of ["pinData", "staticData"] as const) {
    const value = raw[key];
    if (isRecord(value)) out.push({ key, value, path: [...wf.path, key] });
  }
  return out;
}
