import { N8N_OPS } from "./n8n-ops.generated";
import type { N8nNode } from "./n8n";

/** What an operation does outside the workflow. */
export type Impact = "destructive" | "money" | "sends" | "writes";
const TIER: Record<string, Impact> = { d: "destructive", m: "money", s: "sends", w: "writes" };

/**
 * Classify a node's configured operation using n8n's own node descriptions (N8N_OPS):
 * - an Impact when the operation changes something outside the workflow,
 * - null when it only reads,
 * - undefined when the node type is not in the table (community node, code, HTTP, ...).
 * Exported workflows omit parameters equal to their default, so missing resource/operation values
 * are resolved from the defaults of the node's typeVersion.
 */
export function operationImpact(n: N8nNode): Impact | null | undefined {
  let entries = N8N_OPS[n.type];
  if (!entries && n.type.endsWith("Tool")) entries = N8N_OPS[n.type.slice(0, -4)];
  if (!entries || entries.length === 0) return undefined;
  const e =
    (n.typeVersion !== undefined && entries.find((x) => x.v.includes(n.typeVersion!))) ||
    entries[entries.length - 1]!;
  const p = n.parameters;
  const resource = typeof p.resource === "string" ? p.resource : (e.r ?? "");
  const op =
    typeof p.operation === "string" ? p.operation : (e.d[resource] ?? e.d[""] ?? undefined);
  if (op === undefined) return undefined;
  if (op.startsWith("=")) return undefined; // operation chosen by an expression at runtime
  let tier = e.w[`${resource}:${op}`] ?? e.w[`:${op}`];
  // Resource left at its default but the operation belongs to another resource (hand-written or
  // older exports): take the most severe tier any resource gives this operation.
  if (!tier && typeof p.resource !== "string") {
    const rank = "wsmd";
    for (const [k, t] of Object.entries(e.w))
      if (k.endsWith(`:${op}`) && (!tier || rank.indexOf(t) > rank.indexOf(tier))) tier = t;
  }
  return tier ? TIER[tier] : null;
}
