import { describe, expect, it } from "vitest";
import type { RawFinding } from "../src/rule";
import { N8N_RULE_FUNCTIONS, n8nDoc } from "./audit-n8n-helpers";

/**
 * Repair pass (audit R3/R5, verifier's hostile graph shapes): the walks inside the per-approval,
 * per-AI-node and per-trigger loops ran once per loop item, so these shapes still took 8-27 s at
 * 0.5-2 MB (and 772 MB of memory for the interleaved one). Every rule must now handle them in well
 * under the budget, and give the same findings a small instance gives.
 */

type N = { name: string; type: string; parameters?: unknown; disabled?: boolean };
function build(nodes: N[], edges: [string, string, number?][]) {
  const c: Record<string, { main: { node: string }[][] }> = {};
  for (const [a, b, o = 0] of edges) {
    const m = (c[a] ??= { main: [] }).main;
    while (m.length <= o) m.push([]);
    m[o]!.push({ node: b });
  }
  return JSON.stringify({ name: "x", nodes, connections: c });
}
const hook: N = { name: "hook", type: "n8n-nodes-base.webhook" };
const gmail = (n: string): N => ({
  name: n,
  type: "n8n-nodes-base.gmail",
  parameters: { sendTo: "={{ $json.body.e }}", message: "x" },
});
const slackAsk = (name: string, parameters: Record<string, unknown> = {}, disabled = false): N => ({
  name,
  type: "n8n-nodes-base.slack",
  parameters: { operation: "sendAndWait", ...parameters },
  ...(disabled ? { disabled } : {}),
});

const double = { approvalOptions: { values: { approvalType: "double" } } };
/** webhook -> k approvals side by side, each -> c0 -> ... -> c(k-1) -> a send. */
function sharedChain(k: number, approval: (name: string) => N, wired = true): string {
  const ns: N[] = [hook];
  const es: [string, string][] = [];
  for (let i = 0; i < k; i++) {
    ns.push(approval(`a${i}`));
    es.push(["hook", `a${i}`]);
    if (wired) es.push([`a${i}`, "c0"]);
  }
  if (!wired) es.push(["hook", "c0"]);
  for (let i = 0; i < k; i++) {
    ns.push({ name: `c${i}`, type: "n8n-nodes-base.set" });
    es.push([`c${i}`, i + 1 < k ? `c${i + 1}` : "s"]);
  }
  ns.push(gmail("s"));
  return build(ns, es);
}

const SHAPES: Record<string, (k: number) => string> = {
  /** webhook -> k Approve/Decline approvals in a row -> a send (each answer is unchecked). */
  doubleChain: (k) => {
    const ns: N[] = [hook];
    const es: [string, string][] = [];
    let prev = "hook";
    for (let i = 0; i < k; i++) {
      ns.push(slackAsk(`a${i}`, double));
      es.push([prev, `a${i}`]);
      prev = `a${i}`;
    }
    ns.push(gmail("s"));
    es.push([prev, "s"]);
    return build(ns, es);
  },
  /** (c): k Approve/Decline approvals side by side into one long chain before the send. */
  doubleShared: (k) => sharedChain(k, (n) => slackAsk(n, double)),
  /** (f): k Approve/Decline approvals that lead nowhere, beside one long chain to the send. */
  besideShared: (k) => sharedChain(k, (n) => slackAsk(n, double), false),
  /** (e): k approvals that continue on error, side by side into one long chain. */
  errorShared: (k) =>
    sharedChain(k, (n) => ({ ...slackAsk(n), onError: "continueRegularOutput" }) as N),
  /** webhook -> l0 -> s0 -> l1 -> s1 -> ...: every AI node reaches every later sender. */
  interleave: (k) => {
    const ns: N[] = [hook];
    const es: [string, string][] = [];
    let prev = "hook";
    for (let i = 0; i < k; i++) {
      ns.push({ name: `l${i}`, type: "n8n-nodes-base.openAi" }, gmail(`s${i}`));
      es.push([prev, `l${i}`], [`l${i}`, `s${i}`]);
      prev = `s${i}`;
    }
    return build(ns, es);
  },
  /** k webhooks -> a chain of k Set nodes -> one SQL node. */
  trigSql: (k) => {
    const ns: N[] = [];
    const es: [string, string][] = [];
    for (let i = 0; i < k; i++) {
      ns.push({ name: `w${i}`, type: "n8n-nodes-base.webhook" });
      es.push([`w${i}`, "c0"]);
    }
    for (let i = 0; i < k; i++) {
      ns.push({ name: `c${i}`, type: "n8n-nodes-base.set" });
      es.push([`c${i}`, i + 1 < k ? `c${i + 1}` : "q"]);
    }
    ns.push({
      name: "q",
      type: "n8n-nodes-base.postgres",
      parameters: { query: "=SELECT 1 WHERE a = '{{ $json.body.a }}'" },
    });
    return build(ns, es);
  },
  /** k webhooks -> a chain of k Set nodes -> an HTTP node whose host is read from the first one. */
  trigHttp: (k) => {
    const ns: N[] = [];
    const es: [string, string][] = [];
    for (let i = 0; i < k; i++) {
      ns.push({ name: `w${i}`, type: "n8n-nodes-base.webhook" });
      es.push([`w${i}`, "c0"]);
    }
    for (let i = 0; i < k; i++) {
      ns.push({
        name: `c${i}`,
        type: "n8n-nodes-base.set",
        parameters: { assignments: { assignments: [{ name: "u", value: "={{ $json.body.u }}" }] } },
      });
      es.push([`c${i}`, i + 1 < k ? `c${i + 1}` : "h"]);
    }
    ns.push({
      name: "h",
      type: "n8n-nodes-base.httpRequest",
      parameters: { url: "={{ $('c0').item.json.u }}/x" },
    });
    return build(ns, es);
  },
  /** webhook -> k disabled approvals in a row -> a send. */
  offChain: (k) => {
    const ns: N[] = [hook];
    const es: [string, string][] = [];
    let prev = "hook";
    for (let i = 0; i < k; i++) {
      ns.push(slackAsk(`a${i}`, {}, true));
      es.push([prev, `a${i}`]);
      prev = `a${i}`;
    }
    ns.push(gmail("s"));
    es.push([prev, "s"]);
    return build(ns, es);
  },
  /** webhook -> (approval with a time limit -> Set) x k -> a send. */
  timeoutChain: (k) => {
    const ns: N[] = [hook];
    const es: [string, string][] = [];
    let prev = "hook";
    for (let i = 0; i < k; i++) {
      ns.push(slackAsk(`a${i}`, { options: { limitWaitTime: { values: { resumeAmount: 1 } } } }), {
        name: `f${i}`,
        type: "n8n-nodes-base.set",
      });
      es.push([prev, `a${i}`], [`a${i}`, `f${i}`]);
      prev = `f${i}`;
    }
    ns.push(gmail("s"));
    es.push([prev, "s"]);
    return build(ns, es);
  },
  /** k Approve/Decline approvals in a row, each guarding a send, and a schedule reaching every send. */
  c09: (k) => {
    const ns: N[] = [hook, { name: "sch", type: "n8n-nodes-base.scheduleTrigger" }];
    const es: [string, string][] = [];
    let prev = "hook";
    for (let i = 0; i < k; i++) {
      ns.push(
        slackAsk(`a${i}`, { approvalOptions: { values: { approvalType: "double" } } }),
        {
          name: `i${i}`,
          type: "n8n-nodes-base.if",
          parameters: {
            conditions: {
              conditions: [
                {
                  leftValue: "={{ $json.data.approved }}",
                  operator: { operation: "true", singleValue: true },
                },
              ],
            },
          },
        },
        gmail(`s${i}`),
      );
      es.push([prev, `a${i}`], [`a${i}`, `i${i}`], [`i${i}`, `s${i}`], ["sch", `s${i}`]);
      prev = `s${i}`;
    }
    return build(ns, es);
  },
  /** webhook -> k approvals side by side -> one chain of k Set nodes -> a send. */
  approvalsShared: (k) => {
    const ns: N[] = [hook];
    const es: [string, string][] = [];
    for (let i = 0; i < k; i++) {
      ns.push(slackAsk(`a${i}`));
      es.push(["hook", `a${i}`], [`a${i}`, "c0"]);
    }
    for (let i = 0; i < k; i++) {
      ns.push({ name: `c${i}`, type: "n8n-nodes-base.set" });
      es.push([`c${i}`, i + 1 < k ? `c${i + 1}` : "s"]);
    }
    ns.push(gmail("s"));
    return build(ns, es);
  },
};

/**
 * The rules alone. The line number of each finding's evidence is looked up by counting newlines
 * from the start of the file (lineAt in model.ts, outside this lane): with one finding per approval
 * or sender that is quadratic by itself, so it is left out here (the document has no syntax tree)
 * and reported to the lead.
 */
function runAll(text: string): { ms: number; findings: RawFinding[]; slowest: string } {
  const doc = { ...n8nDoc(text), tree: undefined };
  const findings: RawFinding[] = [];
  let ms = 0;
  let slowest = "";
  let worst = -1;
  for (const [name, rule] of Object.entries(N8N_RULE_FUNCTIONS)) {
    const t = performance.now();
    findings.push(...rule([doc]));
    const d = performance.now() - t;
    ms += d;
    if (d > worst) [worst, slowest] = [d, `${name} ${d.toFixed(0)} ms`];
  }
  return { ms, findings, slowest };
}

/** Sizes at which the old code took 8-27 s; the budget leaves room for a slow, busy machine. */
const SIZES: Record<string, number> = {
  interleave: 3000,
  trigSql: 4000,
  trigHttp: 4000,
  offChain: 4000,
  timeoutChain: 4000,
  c09: 3000,
  approvalsShared: 3000,
  doubleChain: 4000,
  doubleShared: 3000,
  besideShared: 3000,
  errorShared: 3000,
};
const BUDGET_MS = 3000;

describe("hostile graph shapes run in time that grows with the input", () => {
  for (const [shape, k] of Object.entries(SIZES))
    it(`${shape} (k = ${k})`, () => {
      const text = SHAPES[shape]!(k);
      const { ms, findings, slowest } = runAll(text);
      expect(ms, `${(text.length / 1024).toFixed(0)} KB, slowest: ${slowest}`).toBeLessThan(
        BUDGET_MS,
      );
      // Output stays proportional to the input as well.
      expect(JSON.stringify(findings).length).toBeLessThan(16 * text.length);
    });
});

describe("the same shapes give the expected findings", () => {
  const byRule = (shape: string, k: number, rule: string) =>
    N8N_RULE_FUNCTIONS[rule]!([n8nDoc(SHAPES[shape]!(k))]).map((f) => f.title);

  it("interleave: one finding per sender, naming the AI nodes before it", () => {
    const t = byRule("interleave", 3, "n8nUntrustedFlows");
    expect(t).toEqual([
      '"s0" sends text that AI node "l0" writes from outside input ("hook") to a recipient set at run time, with no human review',
      '"s1" sends text that 2 AI nodes write from outside input ("hook") to a recipient set at run time, with no human review',
      '"s2" sends text that 3 AI nodes write from outside input ("hook") to a recipient set at run time, with no human review',
    ]);
  });

  it("interleave beyond the cap: the count says 'more than'", () => {
    const t = byRule("interleave", 60, "n8nUntrustedFlows");
    expect(t).toHaveLength(60);
    expect(t[59]).toBe(
      '"s59" sends text that more than 50 AI nodes write from outside input ("hook") to a recipient set at run time, with no human review',
    );
    expect(t[49]).toMatch(/that 50 AI nodes write/);
  });

  it("trigSql / trigHttp: the sink is reported once, with the first trigger", () => {
    expect(byRule("trigSql", 5, "n8nUntrustedFlows")).toEqual([
      'Database node "q" pastes outside input ("w0") into its SQL query',
    ]);
    expect(byRule("trigHttp", 5, "n8nUntrustedFlows")).toEqual([
      'HTTP Request "h" calls a host taken from outside input ("w0")',
    ]);
  });

  it("offChain: every disabled approval in the row is reported", () => {
    const t = byRule("offChain", 3, "n8nApprovalGaps");
    expect(t).toEqual([
      'Approval "a0" is disabled: "s" runs without it',
      'Approval "a1" is disabled: "s" runs without it',
      'Approval "a2" is disabled: "s" runs without it',
    ]);
  });

  it("timeoutChain: only the last approval lets the send run on a timeout", () => {
    expect(byRule("timeoutChain", 3, "n8nApprovalGaps")).toEqual([
      'Approval "a2" lets "s" run when the approval times out',
    ]);
  });

  it("doubleChain: each approval's answer is unchecked before the send", () => {
    expect(byRule("doubleChain", 3, "n8nApprovalGaps")).toEqual([
      'Approval "a0" is not checked before "s" runs',
      'Approval "a1" is not checked before "s" runs',
      'Approval "a2" is not checked before "s" runs',
    ]);
  });

  it("doubleShared / besideShared / errorShared: one finding per approval", () => {
    expect(byRule("doubleShared", 3, "n8nApprovalGaps")).toEqual([
      'Approval "a0" is not checked before "s" runs',
      'Approval "a1" is not checked before "s" runs',
      'Approval "a2" is not checked before "s" runs',
    ]);
    expect(byRule("besideShared", 3, "n8nApprovalGaps")).toEqual([
      '"s" runs beside approval "a0" without waiting for the answer',
      '"s" runs beside approval "a1" without waiting for the answer',
      '"s" runs beside approval "a2" without waiting for the answer',
    ]);
    expect(byRule("errorShared", 3, "n8nApprovalGaps")).toEqual([
      'Approval "a0" lets "s" run when the approval message fails',
      'Approval "a1" lets "s" run when the approval message fails',
      'Approval "a2" lets "s" run when the approval message fails',
    ]);
  });

  it("c09: the schedule bypasses every approval: it is wired straight to each send", () => {
    // "sch" -> s0 -> a1 reaches the later approvals too, but "sch" -> s1 is a direct edge with no
    // IF, Switch or Filter on it, so nothing splits there: every scheduled item sends unapproved
    // (recall 13 Dec 2026). A trigger that splits around an approval through a decision node is
    // still left alone.
    expect(byRule("c09", 3, "n8nApprovalGaps")).toEqual([
      '"s0" also runs from trigger "sch" without approval "a0"',
      '"s1" also runs from trigger "sch" without approval "a1"',
      '"s2" also runs from trigger "sch" without approval "a2"',
    ]);
  });
});
