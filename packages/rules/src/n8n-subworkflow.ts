import { isRecord, type PathSegment } from "./model";
import {
  activeNodes,
  agentTools,
  isApprovalNode,
  mainSources,
  reachableMain,
  toolHosts,
  workflowFromValue,
  type N8nNode,
  type N8nWorkflow,
} from "./n8n";
import type { Effect } from "./tool-effect";

/**
 * Sub-workflows. An Execute Workflow node (n8n-nodes-base.executeWorkflow) or a workflow tool
 * (@n8n/n8n-nodes-langchain.toolWorkflow) runs another workflow. When that workflow is part of the
 * same scan (another file, another item of a multi-workflow export, or the node's own inline
 * workflowJson), what it does is carried to the node that calls it.
 *
 * How n8n picks the workflow (n8n-io/n8n, master, checked 8 Dec 2026):
 * - nodes-base/nodes/ExecuteWorkflow/ExecuteWorkflow/GenericFunctions.ts getWorkflowInfo and
 *   nodes-langchain/nodes/tools/ToolWorkflow/v2/utils/WorkflowToolService.ts getSubWorkflowInfo:
 *   source "database" (the default) reads workflowId, a plain string up to Execute Workflow 1 /
 *   Workflow Tool 1.1 and then a resource locator whose `value` is the id; source "parameter"
 *   ("Define Below") parses the workflowJson text; "localFile" and "url" were removed.
 * - The called workflow starts at its Execute Workflow Trigger (the legacy Start node in old
 *   exports): what is wired after it is what the call runs.
 */

/** Nodes that run another workflow. */
export const SUB_WORKFLOW_CALLER_RE =
  /^(n8n-nodes-base\.executeWorkflow(Tool)?|@n8n\/n8n-nodes-langchain\.toolWorkflow)$/;
/** Where a called workflow starts. */
const ENTRY_RE = /^n8n-nodes-base\.(executeWorkflowTrigger|start)$/;
/** Sub-workflow levels followed from a caller; a call deeper than this counts as "calls tools". */
export const MAX_SUB_WORKFLOW_DEPTH = 5;
/** Longest workflowJson text parsed (a sub-workflow export is a few hundred KB at most). */
const MAX_INLINE_CHARS = 5_000_000;

export const isSubWorkflowCaller = (n: N8nNode): boolean => SUB_WORKFLOW_CALLER_RE.test(n.type);

/** Worst first; "unknown" last. */
const RANK: Effect[] = [
  "destructive",
  "money",
  "sends",
  "runs code",
  "writes",
  "calls tools",
  "unknown",
];

/** A node a sub-workflow runs, and the callers between the first callee and it. */
export interface SubHit {
  node: N8nNode;
  effect: Effect;
  /** Caller nodes inside the called workflows, outermost first (empty: `node` is in the first callee). */
  via: N8nNode[];
  /** The node is an AI tool of an agent inside the sub-workflow. */
  asTool: boolean;
}

/** What a resolved call runs. */
export interface SubEffects {
  /** The most severe action (first in node order among equals); none: it only reads. */
  worst?: SubHit;
  /** The first Execute Command or SSH node it runs. */
  command?: SubHit;
  /** The workflows the call starts (a workflow id can be exported more than once). */
  callees: N8nWorkflow[];
}

interface Own {
  worst?: SubHit;
  command?: SubHit;
  calls: { node: N8nNode; asTool: boolean }[];
}

interface Level {
  worst?: SubHit;
  command?: SubHit;
}

export interface SubWorkflowClassifier {
  /** What a node of a called workflow does (null: only reads). */
  effect: (n: N8nNode, asTool: boolean) => Effect | null;
  /** Execute Command / SSH. */
  isCommand: (n: N8nNode) => boolean;
}

/** `$workflow.id`: the workflow calls itself. */
const SELF_RE = /^=\s*\{\{\s*\$workflow\.id\s*\}\}\s*$/;
/** The id in an n8n workflow URL (".../workflow/<id>" or "/workflow/<id>/..."). */
const URL_ID_RE = /\/workflows?\/([A-Za-z0-9_-]{1,64})(?:[/?#]|$)/;

/**
 * The workflow id a caller names: "self" for $workflow.id, undefined when it is chosen at run time,
 * missing or not an id at all.
 */
export function calledWorkflowId(n: N8nNode): string | "self" | undefined {
  let v: unknown = n.parameters.workflowId;
  let url = false;
  if (isRecord(v)) {
    url = v.mode === "url";
    v = v.value;
  }
  if (typeof v === "number" && Number.isFinite(v)) return String(v);
  if (typeof v !== "string") return undefined;
  const s = v.trim();
  if (s === "") return undefined;
  if (s.startsWith("=")) return SELF_RE.test(s) ? "self" : undefined;
  if (url || /^https?:\/\//i.test(s)) return URL_ID_RE.exec(s)?.[1];
  return s.length <= 200 ? s : undefined;
}

/** Text of a workflow-JSON parameter, or the object itself when a hand-written export has one. */
function inlineValue(n: N8nNode): unknown {
  const raw = n.parameters.workflowJson;
  if (isRecord(raw)) return raw;
  if (typeof raw !== "string" || raw.length > MAX_INLINE_CHARS) return undefined;
  let text = raw;
  if (text.startsWith("=")) {
    // An expression: only a fixed text (no {{ }}) is the same JSON at run time.
    if (text.includes("{{")) return undefined;
    text = text.slice(1);
  }
  try {
    return JSON.parse(text) as unknown;
  } catch {
    return undefined;
  }
}

/** At most this many input signatures per called workflow (or distinct inputs per id) are told apart. */
const MAX_SIGNATURES = 32;

/**
 * The fixed values a caller gives the sub-workflow's inputs (Workflow Inputs "Define below", and the
 * older Workflow Tool "fields"). Values the model ($fromAI) or the data fill in are left out.
 */
export function fixedInputs(n: N8nNode): Map<string, string> {
  const out = new Map<string, string>();
  const add = (k: unknown, v: unknown) => {
    if (typeof k !== "string" || k === "" || out.size >= 50) return;
    if (typeof v === "number" || typeof v === "boolean") out.set(k, String(v));
    else if (typeof v === "string") {
      if (!v.startsWith("=")) out.set(k, v);
      else if (!v.includes("{{")) out.set(k, v.slice(1));
    }
  };
  const wi = n.parameters.workflowInputs;
  if (isRecord(wi) && isRecord(wi.value))
    for (const k of Object.keys(wi.value).slice(0, 50)) add(k, wi.value[k]);
  const f = n.parameters.fields;
  if (isRecord(f) && Array.isArray(f.values))
    for (const x of f.values.slice(0, 50))
      if (isRecord(x)) add(x.name, x.stringValue ?? x.numberValue ?? x.booleanValue);
  return out;
}

type Operand = { lit: string } | { field: string };
interface Cond {
  left: Operand;
  right: Operand;
  negate: boolean;
  number: boolean;
}
interface Rule {
  conds: (Cond | undefined)[];
  or: boolean;
  lower: boolean;
}
interface Decision {
  rules: Rule[];
  /** Switch: output for "no rule matched" (undefined: none); IF: -1 (output 1 when false). */
  fallback: number | undefined;
  isIf: boolean;
}

const JSON_FIELD_RE =
  /^\{\{\s*\$json\s*(?:\.\s*([A-Za-z_$][\w$]{0,99})|\[\s*(['"])([^'"\n]{1,100})\2\s*\])\s*\}\}$/;
const NODE_FIELD_RE =
  /^\{\{\s*\$\(\s*(['"])([^'"\n]{1,200})\1\s*\)\s*\.\s*(?:first\(\)|last\(\)|item|all\(\)\s*\[\s*0\s*\])\s*\.\s*json\s*(?:\.\s*([A-Za-z_$][\w$]{0,99})|\[\s*(['"])([^'"\n]{1,100})\4\s*\])\s*\}\}$/;

/**
 * A side of a condition: a fixed value, or an input of the sub-workflow ($json.x right after the
 * trigger, or $('<trigger>').first().json.x anywhere). Anything else cannot be decided.
 */
/** What $json.<field> is at a decision: an input, a fixed value, or undefined (not known). */
type JsonField = (field: string) => Operand | undefined;
/** What $('<node>').first().json.<field> is. */
type NodeField = (node: string, field: string) => Operand | undefined;

function operand(v: unknown, json: JsonField, node: NodeField): Operand | undefined {
  if (typeof v === "number" || typeof v === "boolean") return { lit: String(v) };
  if (typeof v !== "string") return undefined;
  if (!v.startsWith("=")) return { lit: v };
  const s = v.slice(1).trim();
  if (!s.includes("{{")) return { lit: s };
  if (s.length > 400) return undefined;
  const j = JSON_FIELD_RE.exec(s);
  if (j) return json((j[1] ?? j[3])!);
  const m = NODE_FIELD_RE.exec(s);
  return m ? node(m[2]!, (m[3] ?? m[5])!) : undefined;
}

function readRule(c: unknown, json: JsonField, node: NodeField): Rule | undefined {
  if (!isRecord(c) || !Array.isArray(c.conditions)) return undefined;
  const options = isRecord(c.options) ? c.options : {};
  return {
    or: c.combinator === "or",
    lower: options.caseSensitive === false,
    conds: c.conditions.slice(0, 50).map((x): Cond | undefined => {
      if (!isRecord(x) || !isRecord(x.operator)) return undefined;
      const type = x.operator.type ?? "string";
      const op = x.operator.operation;
      if ((type !== "string" && type !== "number") || (op !== "equals" && op !== "notEquals"))
        return undefined;
      const left = operand(x.leftValue, json, node);
      const right = operand(x.rightValue, json, node);
      if (!left || !right) return undefined;
      return { left, right, negate: op === "notEquals", number: type === "number" };
    }),
  };
}

/** Switch (version 3, Rules mode) and IF (version 2) nodes whose conditions compare inputs with fixed values. */
function readDecision(n: N8nNode, json: JsonField, node: NodeField): Decision | undefined {
  const p = n.parameters;
  if (/^n8n-nodes-base\.if$/.test(n.type) && (n.typeVersion ?? 1) >= 2) {
    const r = readRule(p.conditions, json, node);
    return r ? { rules: [r], fallback: -1, isIf: true } : undefined;
  }
  if (!/^n8n-nodes-base\.switch$/.test(n.type) || (n.typeVersion ?? 1) < 3) return undefined;
  if ((p.mode ?? "rules") !== "rules" || !isRecord(p.rules) || !Array.isArray(p.rules.values))
    return undefined;
  const options = isRecord(p.options) ? p.options : {};
  if (options.allMatchingOutputs === true) return undefined;
  const rules: Rule[] = [];
  for (const v of p.rules.values.slice(0, 100)) {
    const r = isRecord(v) ? readRule(v.conditions, json, node) : undefined;
    rules.push(r ?? { conds: [undefined], or: false, lower: false });
  }
  const fb = options.fallbackOutput;
  const fallback =
    fb === "extra" ? rules.length : typeof fb === "number" && fb >= 0 ? fb : undefined;
  return { rules, fallback, isIf: false };
}

type Tri = boolean | undefined;
function evalRule(r: Rule, inputs: ReadonlyMap<string, string>): Tri {
  let unknown = false;
  for (const c of r.conds) {
    let v: Tri = undefined;
    const val = (o: Operand | undefined) =>
      o === undefined ? undefined : "lit" in o ? o.lit : inputs.get(o.field);
    const a = c ? val(c.left) : undefined;
    const b = c ? val(c.right) : undefined;
    if (c && a !== undefined && b !== undefined) {
      const eq = c.number
        ? Number(a) === Number(b)
        : r.lower
          ? a.toLowerCase() === b.toLowerCase()
          : a === b;
      v = eq !== c.negate;
    }
    if (v === undefined) unknown = true;
    else if (r.or && v) return true;
    else if (!r.or && !v) return false;
  }
  return unknown ? undefined : !r.or;
}

/** The outputs a decision can take for these inputs; undefined: any. */
function taken(d: Decision, inputs: ReadonlyMap<string, string>): number[] | undefined {
  if (d.isIf) {
    const v = evalRule(d.rules[0]!, inputs);
    return v === undefined ? undefined : [v ? 0 : 1];
  }
  const out: number[] = [];
  for (let i = 0; i < d.rules.length; i++) {
    const v = evalRule(d.rules[i]!, inputs);
    if (v === false) continue;
    out.push(i);
    if (v === true) return out; // the first matching rule wins
  }
  if (d.fallback !== undefined) out.push(d.fallback);
  return out;
}

/** Set nodes followed back from a decision to the trigger. */
const MAX_SET_STEPS = 10;
const SET_TYPE_RE = /^n8n-nodes-base\.set$/;
/** Nodes that hand their input items on unchanged. */
const PASS_TYPE_RE = /^n8n-nodes-base\.(noOp|executionData)$/;

/** The single main source of a node, or undefined. */
function singleSource(wf: N8nWorkflow, at: string): string | undefined {
  const sources = new Set(mainSources(wf, at));
  return sources.size === 1 ? [...sources][0] : undefined;
}

/**
 * <field> of the items node `from` puts out: followed back over single main sources through Set
 * nodes (version 3.3+ assignments, or raw JSON), pass-through and disabled nodes to an entry.
 */
function fieldOutOf(
  wf: N8nWorkflow,
  from: string,
  field: string,
  entries: ReadonlySet<string>,
  byName: ReadonlyMap<string, N8nNode>,
): Operand | undefined {
  let s: string | undefined = from;
  let f = field;
  for (let step = 0; step <= MAX_SET_STEPS && s !== undefined; step++) {
    if (entries.has(s)) return { field: f };
    const n = byName.get(s);
    if (!n) return undefined;
    const next = singleSource(wf, s);
    if (n.disabled || PASS_TYPE_RE.test(n.type)) {
      s = next;
      continue;
    }
    if (!SET_TYPE_RE.test(n.type)) return undefined;
    if (n.parameters.mode === "raw") {
      const o = rawJsonField(n.parameters.jsonOutput, f);
      if (!o || "lit" in o) return o;
      f = o.field;
      s = next;
      continue;
    }
    if ((n.typeVersion ?? 1) < 3.3) return undefined;
    const a = isRecord(n.parameters.assignments) ? n.parameters.assignments.assignments : undefined;
    const set = Array.isArray(a) ? a.find((x) => isRecord(x) && x.name === f) : undefined;
    if (!isRecord(set)) {
      if (n.parameters.includeOtherFields === true && n.parameters.include === undefined) {
        s = next;
        continue;
      }
      return undefined;
    }
    const o = operand(
      set.value,
      (g) => ({ field: `\u0000${g}` }),
      (name, g) => (entries.has(name) ? { field: g } : undefined),
    );
    if (!o || "lit" in o) return o;
    if (!o.field.startsWith("\u0000")) return o; // $('<trigger>').first().json.x
    f = o.field.slice(1);
    s = next;
  }
  return undefined;
}

const RAW_VALUE_RE =
  /\s*:\s*"(?:\{\{\s*\$json\.([A-Za-z_$][\w$]{0,99})\s*\}\}|([^"{}\\\n]{0,200}))"/y;
/**
 * A key of a Set node's raw JSON output ("JSON" mode) given as "{{ $json.<other> }}" (that input
 * goes on as <other>) or as a fixed string. The key must appear once.
 */
function rawJsonField(json: unknown, field: string): Operand | undefined {
  if (typeof json !== "string" || json.length > 100_000) return undefined;
  const key = JSON.stringify(field);
  const at = json.indexOf(key);
  if (at < 0 || json.indexOf(key, at + 1) >= 0) return undefined;
  RAW_VALUE_RE.lastIndex = at + key.length;
  const m = RAW_VALUE_RE.exec(json);
  if (!m) return undefined;
  return m[1] !== undefined ? { field: m[1] } : { lit: m[2]! };
}

/** The decisions of a workflow and the inputs they read, found once per workflow. */
interface Routing {
  entries: string[];
  decisions: Map<string, Decision>;
  fields: string[];
}
function routingOf(wf: N8nWorkflow): Routing | null {
  const active = activeNodes(wf);
  const entries = active.filter((n) => ENTRY_RE.test(n.type)).map((n) => n.name);
  if (!entries.length) return null;
  const entrySet = new Set(entries);
  const byName = new Map<string, N8nNode>();
  for (const n of wf.nodes) if (!byName.has(n.name)) byName.set(n.name, n);
  const decisions = new Map<string, Decision>();
  const fields = new Set<string>();
  for (const n of active) {
    if (decisions.has(n.name) || !/^n8n-nodes-base\.(if|switch)$/.test(n.type)) continue;
    const d = readDecision(
      n,
      (f) => {
        const s = singleSource(wf, n.name);
        return s === undefined ? undefined : fieldOutOf(wf, s, f, entrySet, byName);
      },
      (name, f) => fieldOutOf(wf, name, f, entrySet, byName),
    );
    if (!d) continue;
    decisions.set(n.name, d);
    for (const r of d.rules)
      for (const c of r.conds)
        for (const o of c ? [c.left, c.right] : []) if ("field" in o) fields.add(o.field);
  }
  return { entries, decisions, fields: [...fields].sort() };
}

/**
 * Names reachable from the entries over main edges, as reachableMain walks them, except that a
 * decision whose outcome the inputs fix only continues on the outputs it can take.
 */
function routedReach(
  wf: N8nWorkflow,
  r: Routing,
  blocked: ReadonlySet<string>,
  inputs: ReadonlyMap<string, string>,
): Set<string> {
  if (!r.decisions.size) return reachableMain(wf, r.entries, blocked);
  const names = new Set(wf.nodes.map((n) => n.name));
  const disabled = new Set(wf.nodes.filter((n) => n.disabled).map((n) => n.name));
  const seen = new Set<string>();
  const stack = r.entries.filter((s) => names.has(s) && !blocked.has(s));
  while (stack.length) {
    const x = stack.pop()!;
    if (seen.has(x)) continue;
    seen.add(x);
    const d = disabled.has(x) ? undefined : r.decisions.get(x);
    const outs = d ? taken(d, inputs) : undefined;
    const next = outs
      ? outs.flatMap((i) => wf.mainOutputs[x]?.[i] ?? [])
      : (wf.connections[x]?.main ?? []);
    for (const y of next) if (names.has(y) && !blocked.has(y) && !seen.has(y)) stack.push(y);
  }
  for (const x of disabled) seen.delete(x);
  return seen;
}

/**
 * Resolves the sub-workflow calls of one scan. What a workflow runs is summarised once per input
 * signature (the fixed values its decisions read, at most MAX_SIGNATURES per workflow) and per depth
 * left, so all calls of a scan together cost O(depth x signatures x (nodes + calls)), cycles
 * included: each step down uses one level less, so a cycle ends at the depth cap.
 */
export function subWorkflowResolver(workflows: N8nWorkflow[], classify: SubWorkflowClassifier) {
  let byId: Map<string, N8nWorkflow[]> | undefined;
  const ids = () => {
    if (byId) return byId;
    byId = new Map();
    for (const wf of workflows) {
      if (wf.id === undefined) continue;
      const list = byId.get(wf.id);
      if (list) list.push(wf);
      else byId.set(wf.id, [wf]);
    }
    return byId;
  };
  const inline = new Map<N8nNode, N8nWorkflow | null>();
  const routing = new Map<N8nWorkflow, Routing | null>();
  const own = new Map<N8nWorkflow, Map<string, Own>>();
  /** Per depth left: what a call runs, keyed by id and inputs (or by the node for inline / self). */
  const callLevels: Map<unknown, Level | null>[] = [];
  /** Distinct input keys seen per id. */
  const idKeys = new Map<string, Set<string>>();
  const wfLevels: Map<N8nWorkflow, Map<string, Level>>[] = [];
  const inputsOf = new Map<N8nNode, Map<string, string>>();
  const NO_INPUTS: ReadonlyMap<string, string> = new Map();

  const routingFor = (wf: N8nWorkflow): Routing | null => {
    let r = routing.get(wf);
    if (r === undefined) routing.set(wf, (r = routingOf(wf)));
    return r;
  };
  const fixed = (caller: N8nNode) => {
    let m = inputsOf.get(caller);
    if (!m) inputsOf.set(caller, (m = fixedInputs(caller)));
    return m;
  };
  /** The inputs a workflow's decisions read, and their signature ("" when none is fixed). */
  const signature = (wf: N8nWorkflow, inputs: ReadonlyMap<string, string>) => {
    const r = routingFor(wf)!;
    const used = new Map<string, string>();
    for (const f of r.fields) {
      const v = inputs.get(f);
      if (v !== undefined) used.set(f, v);
    }
    let sig = used.size ? JSON.stringify([...used]) : "";
    const seen = own.get(wf);
    if (sig && seen && !seen.has(sig) && seen.size >= MAX_SIGNATURES) sig = "";
    return { sig, used: sig ? used : NO_INPUTS };
  };

  const ownOf = (wf: N8nWorkflow, sig: string, inputs: ReadonlyMap<string, string>): Own => {
    let bySig = own.get(wf);
    if (!bySig) own.set(wf, (bySig = new Map()));
    const known = bySig.get(sig);
    if (known) return known;
    const r = routingFor(wf)!;
    const active = activeNodes(wf);
    // An approval in the called workflow reviews what comes after it.
    const approvals = new Set(active.filter(isApprovalNode).map((n) => n.name));
    const reach = routedReach(wf, r, approvals, inputs);
    const hosts = new Set(toolHosts(wf).filter((h) => !isApprovalNode(h)));
    const res: Own = { calls: [] };
    const consider = (n: N8nNode, asTool: boolean) => {
      if (isSubWorkflowCaller(n)) {
        res.calls.push({ node: n, asTool });
        return;
      }
      if (classify.isCommand(n) && !res.command)
        res.command = { node: n, effect: "runs code", via: [], asTool };
      const e = classify.effect(n, asTool);
      if (e !== null) res.worst = worse(res.worst, { node: n, effect: e, via: [], asTool });
    };
    const seen = new Set<string>();
    for (const n of active) {
      if (!reach.has(n.name) || seen.has(n.name) || ENTRY_RE.test(n.type)) continue;
      seen.add(n.name);
      consider(n, false);
      if (hosts.has(n)) for (const t of agentTools(wf, n)) consider(t, true);
    }
    bySig.set(sig, res);
    return res;
  };

  const inlineOf = (caller: N8nNode): N8nWorkflow | undefined => {
    let wf = inline.get(caller);
    if (wf === undefined) {
      const at: PathSegment[] = caller.workflow.embeddedIn
        ? caller.path
        : [...caller.path, "parameters", "workflowJson"];
      wf =
        workflowFromValue(inlineValue(caller), caller.workflow.doc, caller.workflow.path, {
          node: caller,
          at,
        }) ?? null;
      inline.set(caller, wf);
    }
    return wf ?? undefined;
  };

  /** Startable workflows per id named by a caller, computed once per id. */
  const byIdTargets = new Map<string, N8nWorkflow[] | null>();
  const startable = (list: N8nWorkflow[]) => {
    const ok = list.filter((wf) => routingFor(wf) !== null);
    return ok.length ? ok : null;
  };
  /** The workflows a call starts, or undefined when they are not in the scan (or cannot start). */
  const targetsOf = (caller: N8nNode): N8nWorkflow[] | undefined => {
    const source = caller.parameters.source ?? "database";
    if (source === "parameter") {
      const wf = inlineOf(caller);
      return (wf && startable([wf])) ?? undefined;
    }
    if (source !== "database") return undefined;
    const id = calledWorkflowId(caller);
    if (id === undefined) return undefined;
    if (id === "self")
      return caller.workflow.embeddedIn ? undefined : (startable([caller.workflow]) ?? undefined);
    let list = byIdTargets.get(id);
    if (list === undefined) byIdTargets.set(id, (list = startable(ids().get(id) ?? [])));
    return list ?? undefined;
  };

  const levelOf = (wf: N8nWorkflow, inputs: ReadonlyMap<string, string>, left: number): Level => {
    const { sig, used } = signature(wf, inputs);
    const memo = (wfLevels[left] ??= new Map());
    let bySig = memo.get(wf);
    if (!bySig) memo.set(wf, (bySig = new Map()));
    const known = bySig.get(sig);
    if (known) return known;
    const o = ownOf(wf, sig, used);
    const res: Level = { worst: o.worst, command: o.command };
    for (const { node: c, asTool } of o.calls) {
      const sub = left > 0 ? callLevel(c, left - 1) : undefined;
      if (!sub) {
        // Not followed (unknown, or past the depth cap): it runs another workflow.
        res.worst = worse(res.worst, { node: c, effect: "calls tools", via: [], asTool });
        continue;
      }
      if (sub.worst) res.worst = worse(res.worst, { ...sub.worst, via: [c, ...sub.worst.via] });
      if (sub.command && !res.command)
        res.command = { ...sub.command, via: [c, ...sub.command.via] };
    }
    bySig.set(sig, res);
    return res;
  };

  /** What the call runs with `left` more levels to follow inside it; undefined: unresolved. */
  const callLevel = (caller: N8nNode, left: number): Level | undefined => {
    const source = caller.parameters.source ?? "database";
    const id = source === "database" ? calledWorkflowId(caller) : undefined;
    let inputs: ReadonlyMap<string, string> = fixed(caller);
    let key: unknown = caller;
    if (id !== undefined && id !== "self") {
      // One summary per id and inputs; past MAX_SIGNATURES distinct inputs, one for the rest.
      let k = inputs.size ? JSON.stringify([...inputs].sort()) : "";
      let keys = idKeys.get(id);
      if (!keys) idKeys.set(id, (keys = new Set()));
      if (k && !keys.has(k)) {
        if (keys.size >= MAX_SIGNATURES) k = "";
        else keys.add(k);
      }
      if (!k) inputs = NO_INPUTS;
      key = `${id}\u0000${k}`;
    }
    const memo = (callLevels[left] ??= new Map());
    const known = memo.get(key);
    if (known !== undefined) return known ?? undefined;
    const targets = targetsOf(caller);
    let res: Level | null = null;
    if (targets) {
      res = {};
      for (const wf of targets) {
        const l = levelOf(wf, inputs, left);
        res.worst = worse(res.worst, l.worst);
        res.command ??= l.command;
      }
    }
    memo.set(key, res);
    return res ?? undefined;
  };

  return {
    /** What a caller node runs, or undefined when its sub-workflow is not resolved. */
    effects(caller: N8nNode): SubEffects | undefined {
      if (!isSubWorkflowCaller(caller)) return undefined;
      const targets = targetsOf(caller);
      if (!targets) return undefined;
      const l = callLevel(caller, MAX_SUB_WORKFLOW_DEPTH - 1)!;
      return { ...l, callees: targets };
    },
  };
}

export type SubWorkflowResolver = ReturnType<typeof subWorkflowResolver>;

function worse(a: SubHit | undefined, b: SubHit | undefined): SubHit | undefined {
  if (!a) return b;
  if (!b) return a;
  return RANK.indexOf(b.effect) < RANK.indexOf(a.effect) ? b : a;
}

/** Where a workflow is, for a reader: its file, or the node it is written inline in. */
export function workflowPlace(wf: N8nWorkflow, from?: N8nNode): string {
  if (from && from.workflow === wf) return "the same workflow, from its Execute Workflow Trigger";
  return wf.embeddedIn ? `written inline in "${wf.embeddedIn.name}"` : wf.doc.source.displayPath;
}

/**
 * The chain from a caller to a node of a sub-workflow, for titles and details:
 * "Run on server" -> sub-workflow "Server ops" (ops.json) -> "Execute Command".
 */
export function chainText(caller: N8nNode, hit: SubHit): string {
  const steps = [caller, ...hit.via];
  const parts = [`"${caller.name}"`];
  for (let i = 1; i <= steps.length; i++) {
    const next = i < steps.length ? steps[i]! : hit.node;
    const wf = next.workflow;
    parts.push(`sub-workflow "${wf.name}" (${workflowPlace(wf, steps[i - 1])})`, `"${next.name}"`);
  }
  return parts.join(" → ");
}
