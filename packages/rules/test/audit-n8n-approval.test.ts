import { describe, expect, it } from "vitest";
import { readFileSync } from "node:fs";
import { join } from "node:path";
import { n8nAgentSideEffects, n8nApprovalGaps } from "../src/rules/n8n";
import { isApprovalNode, n8nWorkflowsOf, triggerNodes } from "../src/n8n";
import { n8nDoc } from "./audit-n8n-helpers";

/**
 * Audit scanner-evasion: NIV-018 approval gaps that were missed.
 * - C09: a second trigger reaches the very action the approval guards, with no approval on the way.
 * - C11: an Approve-only approval with Limit Wait Time: on timeout n8n resumes the run with the
 *   waiting node disabled (its input passes straight on), so the next node runs unapproved.
 * - C28: the Email Trigger (IMAP) was not a trigger (its type has neither "trigger" nor "webhook").
 * - E10 (probe 10): a disabled approval passes items straight through.
 * - E11 (probe 11): an inert "operation": "sendAndWait" / "approval" made any node an approval.
 */

const FIXTURES = join(__dirname, "../../../tests/fixtures/audit/n8n");
const fixture = (rel: string) => n8nDoc(readFileSync(join(FIXTURES, rel), "utf8"));

type Node = {
  name: string;
  type: string;
  parameters?: Record<string, unknown>;
  disabled?: boolean;
};
/** A workflow from nodes and "a>b" or "a>b@1" (output 1) main edges. */
function wf(nodes: Node[], edges: string[], extra: Record<string, unknown> = {}) {
  const connections: Record<string, { main: { node: string }[][] }> = {};
  for (const e of edges) {
    const [from, rest] = e.split(">") as [string, string];
    const [to, out] = rest.split("@") as [string, string | undefined];
    const outputs = (connections[from] ??= { main: [] }).main;
    const i = out === undefined ? 0 : Number(out);
    while (outputs.length <= i) outputs.push([]);
    outputs[i]!.push({ node: to });
  }
  return n8nDoc(JSON.stringify({ name: "t", nodes, connections, ...extra }));
}

const hook: Node = {
  name: "Incoming request",
  type: "n8n-nodes-base.webhook",
  parameters: { authentication: "headerAuth" },
};
const agent: Node = { name: "Support agent", type: "@n8n/n8n-nodes-langchain.agent" };
const ask = (extra: Record<string, unknown> = {}, node: Partial<Node> = {}): Node => ({
  name: "Ask manager",
  type: "n8n-nodes-base.gmail",
  parameters: { operation: "sendAndWait", sendTo: "manager@acme.example", ...extra },
  ...node,
});
const double = { approvalOptions: { values: { approvalType: "double" } } };
const timeout = {
  options: {
    limitWaitTime: {
      values: { limitType: "afterTimeInterval", resumeAmount: 2, resumeUnit: "hours" },
    },
  },
};
const send: Node = {
  name: "Send reply",
  type: "n8n-nodes-base.gmail",
  parameters: { sendTo: "={{ $('Incoming request').item.json.body.email }}", message: "hi" },
};
const ifApproved: Node = {
  name: "Approved?",
  type: "n8n-nodes-base.if",
  parameters: {
    conditions: {
      conditions: [
        {
          leftValue: "={{ $json.data.approved }}",
          operator: { type: "boolean", operation: "true", singleValue: true },
        },
      ],
    },
  },
};
const titles = (doc: ReturnType<typeof wf>) => n8nApprovalGaps([doc]).map((f) => f.title);

describe("C09: the guarded action is also reached from a trigger without the approval", () => {
  const schedule: Node = { name: "Hourly resend", type: "n8n-nodes-base.scheduleTrigger" };
  const drafts: Node = {
    name: "Get unsent drafts",
    type: "n8n-nodes-base.postgres",
    parameters: { operation: "select" },
  };
  const base = [hook, agent, ask(double), ifApproved, send];
  const approvedRoute = [
    "Incoming request>Support agent",
    "Support agent>Ask manager",
    "Ask manager>Approved?",
    "Approved?>Send reply",
  ];

  it("reports the same Send node reached by a schedule route with no approval", () => {
    const f = n8nApprovalGaps([
      wf(
        [...base, schedule, drafts],
        [...approvedRoute, "Hourly resend>Get unsent drafts", "Get unsent drafts>Send reply"],
      ),
    ]);
    expect(f.map((x) => [x.title, x.severity])).toEqual([
      [
        '"Send reply" also runs from trigger "Hourly resend" without approval "Ask manager"',
        "HIGH",
      ],
    ]);
  });

  it("also when the second trigger's route is long and goes through other nodes", () => {
    const form: Node = { name: "Resend form", type: "n8n-nodes-base.formTrigger" };
    const fmt: Node = { name: "Format", type: "n8n-nodes-base.set" };
    expect(
      titles(
        wf(
          [...base, form, fmt, drafts],
          [
            ...approvedRoute,
            "Resend form>Format",
            "Format>Get unsent drafts",
            "Get unsent drafts>Send reply",
          ],
        ),
      ),
    ).toEqual(['"Send reply" also runs from trigger "Resend form" without approval "Ask manager"']);
  });

  it("negative: the approval's own trigger choosing a route around it (IF 'needs review?')", () => {
    const needs: Node = {
      name: "Needs review?",
      type: "n8n-nodes-base.if",
      parameters: { conditions: { conditions: [{ leftValue: "={{ $json.risk }}" }] } },
    };
    expect(
      titles(
        wf(
          [...base, needs],
          [
            "Incoming request>Support agent",
            "Support agent>Needs review?",
            "Needs review?>Ask manager",
            "Needs review?>Send reply@1",
            "Ask manager>Approved?",
            "Approved?>Send reply",
          ],
        ),
      ),
    ).toEqual([]);
  });

  it("negative: a second trigger that joins the approved route at a Merge", () => {
    const merge: Node = { name: "Merge", type: "n8n-nodes-base.merge" };
    expect(
      titles(
        wf(
          [...base, schedule, drafts, merge],
          [
            "Incoming request>Support agent",
            "Support agent>Ask manager",
            "Ask manager>Approved?",
            "Approved?>Merge",
            "Hourly resend>Get unsent drafts",
            "Get unsent drafts>Merge",
            "Merge>Send reply",
          ],
        ),
      ),
    ).toEqual([]);
  });

  it("negative: another trigger reaching a different action (an alert, a digest) stays quiet", () => {
    const digest: Node = {
      name: "Post digest",
      type: "n8n-nodes-base.slack",
      parameters: { select: "channel", text: "digest" },
    };
    expect(
      titles(wf([...base, schedule, digest], [...approvedRoute, "Hourly resend>Post digest"])),
    ).toEqual([]);
  });

  it("negative: the second route also passes an approval", () => {
    const ask2 = ask(double, { name: "Ask again" });
    expect(
      titles(
        wf(
          [...base, schedule, drafts, ask2, { ...ifApproved, name: "Approved 2?" }],
          [
            ...approvedRoute,
            "Hourly resend>Get unsent drafts",
            "Get unsent drafts>Ask again",
            "Ask again>Approved 2?",
            "Approved 2?>Send reply",
          ],
        ),
      ),
    ).toEqual([]);
  });

  it("negative: a node on the Decline output, or a row write, is not the guarded action", () => {
    const log: Node = {
      name: "Log",
      type: "n8n-nodes-base.googleSheets",
      parameters: { operation: "append" },
    };
    const sorry: Node = { ...send, name: "Tell declined" };
    expect(
      titles(
        wf(
          [...base, log, sorry, schedule],
          [
            ...approvedRoute,
            "Approved?>Tell declined@1",
            "Send reply>Log",
            "Hourly resend>Tell declined",
            "Hourly resend>Log",
          ],
        ),
      ),
    ).toEqual([]);
  });

  it("stays linear on many triggers that all reach the guarded node", () => {
    const n = 3000;
    const nodes: Node[] = [...base];
    const edges = [...approvedRoute];
    for (let i = 0; i < n; i++) {
      nodes.push({ name: `t${i}`, type: "n8n-nodes-base.scheduleTrigger" });
      nodes.push({ name: `x${i}`, type: "n8n-nodes-base.set" });
      edges.push(`t${i}>x${i}`, `x${i}>Send reply`);
    }
    const t = performance.now();
    const f = n8nApprovalGaps([wf(nodes, edges)]);
    expect(performance.now() - t).toBeLessThan(5000);
    expect(f).toHaveLength(1); // one finding per guarded node, whatever the number of routes
  });
});

describe("C11: an Approve-only approval with a time limit", () => {
  it("reports the action that runs when the approval times out", () => {
    const f = n8nApprovalGaps([
      wf(
        [hook, agent, ask(timeout), send],
        ["Incoming request>Support agent", "Support agent>Ask manager", "Ask manager>Send reply"],
      ),
    ]);
    expect(f.map((x) => [x.title, x.severity])).toEqual([
      ['Approval "Ask manager" lets "Send reply" run when the approval times out', "HIGH"],
    ]);
  });

  it("walks past a row that records the request and a chat reply to find the send", () => {
    const record: Node = {
      name: "Record request",
      type: "n8n-nodes-base.googleSheets",
      parameters: { operation: "append" },
    };
    const chat: Node = {
      name: "Tell chat user",
      type: "@n8n/n8n-nodes-langchain.chat",
      parameters: { message: "working on it" },
    };
    expect(
      titles(
        wf(
          [hook, ask(timeout), record, chat, send],
          [
            "Incoming request>Ask manager",
            "Ask manager>Record request",
            "Record request>Tell chat user",
            "Tell chat user>Send reply",
          ],
        ),
      ),
    ).toEqual(['Approval "Ask manager" lets "Send reply" run when the approval times out']);
  });

  it("negative: only a row write or a chat reply after the time-limited approval", () => {
    const record: Node = {
      name: "Record request",
      type: "n8n-nodes-base.googleSheets",
      parameters: { operation: "append" },
    };
    const chat: Node = { name: "Tell chat user", type: "@n8n/n8n-nodes-langchain.chat" };
    expect(
      titles(
        wf(
          [hook, ask(timeout), record, chat],
          [
            "Incoming request>Ask manager",
            "Ask manager>Record request",
            "Ask manager>Tell chat user",
          ],
        ),
      ),
    ).toEqual([]);
  });

  it("negative: no Limit Wait Time option means the run waits for Approve: no finding", () => {
    expect(
      titles(
        wf(
          [hook, agent, ask({ options: {} }), send],
          ["Incoming request>Support agent", "Support agent>Ask manager", "Ask manager>Send reply"],
        ),
      ),
    ).toEqual([]);
  });

  it("negative: an IF on data.approved before the action (a timed-out item takes its false branch)", () => {
    expect(
      titles(
        wf(
          [hook, agent, ask(timeout), ifApproved, send],
          [
            "Incoming request>Support agent",
            "Support agent>Ask manager",
            "Ask manager>Approved?",
            "Approved?>Send reply",
          ],
        ),
      ),
    ).toEqual([]);
  });

  it("negative: an Approve/Decline approval with a time limit and a check", () => {
    expect(
      titles(
        wf(
          [hook, agent, ask({ ...double, ...timeout }), ifApproved, send],
          [
            "Incoming request>Support agent",
            "Support agent>Ask manager",
            "Ask manager>Approved?",
            "Approved?>Send reply",
          ],
        ),
      ),
    ).toEqual([]);
  });

  it("an Approve/Decline approval with a time limit and no check keeps only (c)'s finding", () => {
    expect(
      titles(
        wf(
          [hook, agent, ask({ ...double, ...timeout }), send],
          ["Incoming request>Support agent", "Support agent>Ask manager", "Ask manager>Send reply"],
        ),
      ),
    ).toEqual(['Approval "Ask manager" is not checked before "Send reply" runs']);
  });
});

describe("C28: the Email Trigger (IMAP) and the legacy start nodes are triggers", () => {
  const imap: Node = { name: "Email Trigger (IMAP)", type: "n8n-nodes-base.emailReadImap" };
  const reply: Node = {
    name: "Reply to customer",
    type: "n8n-nodes-base.gmail",
    parameters: { operation: "reply", messageId: "={{ $json.messageId }}" },
  };

  it("an IMAP-only workflow whose approval answer is never checked is reported", () => {
    expect(
      titles(
        wf(
          [imap, agent, ask(double), reply],
          [
            "Email Trigger (IMAP)>Support agent",
            "Support agent>Ask manager",
            "Ask manager>Reply to customer",
          ],
        ),
      ),
    ).toEqual(['Approval "Ask manager" is not checked before "Reply to customer" runs']);
  });

  it("triggerNodes lists emailReadImap, start, cron and interval", () => {
    const doc = wf(
      [
        imap,
        { name: "Start", type: "n8n-nodes-base.start" },
        { name: "Cron", type: "n8n-nodes-base.cron" },
        { name: "Interval", type: "n8n-nodes-base.interval" },
        { name: "Hook", type: "n8n-nodes-base.webhook" },
      ],
      [],
    );
    expect(triggerNodes(n8nWorkflowsOf(doc)[0]!).map((n) => n.name)).toEqual([
      "Email Trigger (IMAP)",
      "Start",
      "Cron",
      "Interval",
      "Hook",
    ]);
  });

  it("negative: the first node of an unwired fragment, and lookalike types, are not triggers", () => {
    const doc = wf(
      [
        { name: "Set", type: "n8n-nodes-base.set" },
        { name: "Mail", type: "n8n-nodes-base.emailReadImapExtra" },
        { name: "Read", type: "n8n-nodes-base.rssFeedRead" },
        { name: "Send", type: "n8n-nodes-base.emailSend" },
      ],
      ["Set>Send", "Read>Send"],
    );
    expect(triggerNodes(n8nWorkflowsOf(doc)[0]!)).toEqual([]);
  });

  it("negative: an IMAP workflow whose answer is checked stays quiet", () => {
    expect(
      titles(
        wf(
          [imap, agent, ask(double), ifApproved, reply],
          [
            "Email Trigger (IMAP)>Support agent",
            "Support agent>Ask manager",
            "Ask manager>Approved?",
            "Approved?>Reply to customer",
          ],
        ),
      ),
    ).toEqual([]);
  });
});

describe("E10: a disabled approval passes items straight through", () => {
  it("the probe fixture: the reply is sent with no approval", () => {
    const f = n8nApprovalGaps([fixture("disabled-approval/workflows/support.json")]);
    expect(f.map((x) => [x.title, x.severity])).toEqual([
      ['Approval "Ask manager" is disabled: "Send reply" runs without it', "HIGH"],
    ]);
    expect(f[0]!.evidence[0]!.pointer).toBe("/nodes/3/disabled");
  });

  it("several actions after it are named in one finding; a write alone is MEDIUM", () => {
    // A POST to an API: a write whose target NIVORYN cannot see. (A built-in node's row append
    // is the run's own record and is not an action to gate: precision-n8n-round2.)
    const sheet: Node = {
      name: "Log row",
      type: "n8n-nodes-base.httpRequest",
      parameters: { method: "POST", url: "https://crm.acme.example/api/notes" },
    };
    const f = n8nApprovalGaps([
      wf(
        [hook, ask(double, { disabled: true }), sheet],
        ["Incoming request>Ask manager", "Ask manager>Log row"],
      ),
    ]);
    expect(f.map((x) => [x.title, x.severity])).toEqual([
      ['Approval "Ask manager" is disabled: "Log row" runs without it', "MEDIUM"],
    ]);
    const two = n8nApprovalGaps([
      wf(
        [hook, ask(double, { disabled: true }), sheet, send],
        ["Incoming request>Ask manager", "Ask manager>Log row", "Ask manager>Send reply"],
      ),
    ]);
    expect(two.map((x) => [x.title, x.severity])).toEqual([
      ['Approval "Ask manager" is disabled: "Log row" and 1 more actions run without it', "HIGH"],
    ]);
  });

  it("negative: an IF on data.approved after the disabled approval stops the action", () => {
    expect(
      titles(
        wf(
          [hook, ask(double, { disabled: true }), ifApproved, send],
          ["Incoming request>Ask manager", "Ask manager>Approved?", "Approved?>Send reply"],
        ),
      ),
    ).toEqual([]);
  });

  it("negative: a disabled approval no trigger reaches, or a disabled free-text question", () => {
    expect(
      titles(wf([hook, ask(double, { disabled: true }), send], ["Ask manager>Send reply"])),
    ).toEqual([]);
    expect(
      titles(
        wf(
          [hook, ask({ responseType: "freeText" }, { disabled: true }), send],
          ["Incoming request>Ask manager", "Ask manager>Send reply"],
        ),
      ),
    ).toEqual([]);
  });

  it("negative: a disabled approval followed by nothing that acts", () => {
    const fmt: Node = { name: "Format", type: "n8n-nodes-base.set" };
    expect(
      titles(
        wf(
          [hook, ask(double, { disabled: true }), fmt],
          ["Incoming request>Ask manager", "Ask manager>Format"],
        ),
      ),
    ).toEqual([]);
  });
});

describe("E11: only node types with a Send-and-Wait operation are approvals", () => {
  const control = () =>
    n8nAgentSideEffects([fixture("junk-operation/workflows/agent-operation.json")]).length;
  it("an agent with an inert operation: sendAndWait still has its three tool findings", () => {
    const f = n8nAgentSideEffects([fixture("junk-operation/workflows/agent-operation.json")]);
    expect(f.map((x) => x.severity).sort()).toEqual(["HIGH", "HIGH", "MEDIUM"]);
    expect(control()).toBe(3);
  });

  it("HTTP and Code tools with an inert operation: approval keep their findings and titles", () => {
    const doc = fixture("junk-operation/workflows/tool-operation.json");
    const titles17 = n8nAgentSideEffects([doc]).map((x) => x.title);
    expect(titles17).toContain(
      'AI agent "Support agent" can call "Refund API" (httpRequestTool: POST), which writes data, without a human approval step',
    );
    expect(titles17.some((t) => t.includes('"Run script" (toolCode'))).toBe(true);
    expect(n8nApprovalGaps([doc])).toEqual([]);
  });

  const node = (type: string, operation: unknown) =>
    n8nWorkflowsOf(wf([{ name: "n", type, parameters: { operation } }], []))[0]!.nodes[0]!;
  // Regression guard: base 581f7f2 already recognised these. The negative test below is the one
  // that checks this lane's change (an approval-looking operation on a node that cannot wait).
  it("regression guard: isApprovalNode: send-and-wait types, their tool variants and HITL types", () => {
    for (const t of [
      "n8n-nodes-base.gmail",
      "n8n-nodes-base.slack",
      "n8n-nodes-base.telegram",
      "n8n-nodes-base.microsoftOutlook",
      "n8n-nodes-base.microsoftTeams",
      "n8n-nodes-base.discord",
      "n8n-nodes-base.emailSend",
      "n8n-nodes-base.googleChat",
      "n8n-nodes-base.whatsApp",
      "@n8n/n8n-nodes-langchain.chat",
      "n8n-nodes-base.gmailTool",
    ])
      expect(isApprovalNode(node(t, "sendAndWait")), t).toBe(true);
    expect(isApprovalNode(node("n8n-nodes-base.slackHitlTool", undefined))).toBe(true);
    expect(isApprovalNode(node("@n8n/n8n-nodes-langchain.toolHumanInTheLoop", undefined))).toBe(
      true,
    );
  });

  it("negative: agents, HTTP, Code and other nodes with an approval-looking operation", () => {
    for (const [t, op] of [
      ["@n8n/n8n-nodes-langchain.agent", "sendAndWait"],
      ["n8n-nodes-base.httpRequestTool", "approval"],
      ["n8n-nodes-base.httpRequest", "sendAndWait"],
      ["@n8n/n8n-nodes-langchain.toolCode", "approval"],
      ["n8n-nodes-base.code", "sendAndWait"],
      ["n8n-nodes-base.executeCommand", "sendAndWait"],
      ["n8n-nodes-base.gmail", "send"],
      ["n8n-nodes-base.gmail", "approval"],
    ])
      expect(isApprovalNode(node(t!, op)), `${t} ${op}`).toBe(false);
  });
});
