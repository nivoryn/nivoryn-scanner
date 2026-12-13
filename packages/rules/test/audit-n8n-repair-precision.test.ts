import { describe, expect, it } from "vitest";
import {
  n8nAgentSideEffects,
  n8nApprovalGaps,
  n8nUnauthenticatedTriggers,
  n8nUntrustedFlows,
} from "../src/rules/n8n";
import { n8nDoc } from "./audit-n8n-helpers";

/**
 * Repair pass after the independent verification of the n8n lane: spellings that still evaded a
 * detection, and look-alikes that were reported although n8n does not do what the finding says.
 * Each input is the verifier's fixture (lanes/verify/n8n/var/<name>), written inline.
 */

type Node = {
  name: string;
  type: string;
  parameters?: Record<string, unknown>;
  disabled?: boolean;
};
/** A workflow from nodes and "a>b" or "a>b@1" (output 1) main edges, "t~a" for an ai_tool edge. */
function wf(nodes: Node[], edges: string[]) {
  const connections: Record<string, Record<string, { node: string }[][]>> = {};
  for (const e of edges) {
    const tool = e.includes("~");
    const [from, rest] = e.split(tool ? "~" : ">") as [string, string];
    const [to, out] = rest.split("@") as [string, string | undefined];
    const outputs = ((connections[from] ??= {})[tool ? "ai_tool" : "main"] ??= []);
    const i = out === undefined ? 0 : Number(out);
    while (outputs.length <= i) outputs.push([]);
    outputs[i]!.push({ node: to });
  }
  return n8nDoc(JSON.stringify({ name: "v", nodes, connections }));
}

const hook: Node = { name: "Hook", type: "n8n-nodes-base.webhook", parameters: { path: "x" } };
const signedHook: Node = { ...hook, parameters: { authentication: "headerAuth" } };
const ask = (extra: Partial<Node> = {}): Node => ({
  name: "Ask",
  type: "n8n-nodes-base.slack",
  parameters: {
    operation: "sendAndWait",
    message: "ok?",
    approvalOptions: { values: { approvalType: "double" } },
  },
  ...extra,
});
const approvedIf = (extra: Partial<Node> = {}): Node => ({
  name: "Approved?",
  type: "n8n-nodes-base.if",
  parameters: {
    conditions: {
      conditions: [
        {
          leftValue: "={{ $json.data.approved }}",
          rightValue: "",
          operator: { type: "boolean", operation: "true", singleValue: true },
        },
      ],
    },
  },
  ...extra,
});
const send: Node = {
  name: "Send",
  type: "n8n-nodes-base.gmail",
  parameters: { sendTo: "={{ $json.email }}", message: "hi" },
};
const titles = (fs: { title: string }[]) => fs.map((f) => f.title);

describe("C09: a trigger that a person starts in the editor is not a way around the approval", () => {
  const guarded = ["Hook>Ask", "Ask>Approved?", "Approved?>Send"];

  it("a Manual Trigger wired to the guarded send is not reported (var/c09-l1-manual)", () => {
    const test: Node = { name: "Test", type: "n8n-nodes-base.manualTrigger" };
    expect(
      titles(
        n8nApprovalGaps([
          wf([signedHook, ask(), approvedIf(), send, test], [...guarded, "Test>Send"]),
        ]),
      ),
    ).toEqual([]);
  });

  it("negative: neither is the legacy Start node", () => {
    const start: Node = { name: "Start", type: "n8n-nodes-base.start" };
    expect(
      titles(
        n8nApprovalGaps([
          wf([signedHook, ask(), approvedIf(), send, start], [...guarded, "Start>Send"]),
        ]),
      ),
    ).toEqual([]);
  });

  it("a schedule that also reaches a different approval still bypasses this one (var/c09-v6)", () => {
    const nodes = [
      signedHook,
      ask(),
      approvedIf(),
      send,
      { name: "Sched", type: "n8n-nodes-base.scheduleTrigger" },
      { name: "Fetch", type: "n8n-nodes-base.postgres", parameters: { operation: "select" } },
      ask({ name: "Ask2" }),
      { name: "Log", type: "n8n-nodes-base.slack", parameters: { text: "x" } },
    ];
    expect(
      titles(
        n8nApprovalGaps([
          wf(nodes, [...guarded, "Sched>Fetch", "Fetch>Send", "Fetch>Ask2", "Ask2>Log"]),
        ]),
      ),
    ).toContain('"Send" also runs from trigger "Sched" without approval "Ask"');
  });

  it("negative: a trigger that reaches this very approval and splits around it on purpose", () => {
    const needs: Node = {
      name: "Needs review?",
      type: "n8n-nodes-base.if",
      parameters: { conditions: { conditions: [{ leftValue: "={{ $json.risk }}" }] } },
    };
    const sched: Node = { name: "Sched", type: "n8n-nodes-base.scheduleTrigger" };
    expect(
      titles(
        n8nApprovalGaps([
          wf(
            [signedHook, ask(), approvedIf(), send, needs, sched],
            [
              "Hook>Ask",
              "Ask>Approved?",
              "Approved?>Send",
              "Sched>Needs review?",
              "Needs review?>Ask",
              "Needs review?>Send@1",
            ],
          ),
        ]),
      ),
    ).toEqual([]);
  });
});

describe("E10: a disabled node passes its input to its first output only", () => {
  // n8n's handleDisabledNode returns { data: [inputData.main[0]] }.
  const offAsk = ask({ disabled: true });
  const offIf = approvedIf({ disabled: true });

  it("negative: a disabled IF with the send on its false output (var/e10-l1)", () => {
    expect(
      titles(
        n8nApprovalGaps([
          wf([signedHook, offAsk, offIf, send], ["Hook>Ask", "Ask>Approved?", "Approved?>Send@1"]),
        ]),
      ),
    ).toEqual([]);
  });

  it("the same with the send on the disabled IF's first output is reported", () => {
    expect(
      titles(
        n8nApprovalGaps([
          wf([signedHook, offAsk, offIf, send], ["Hook>Ask", "Ask>Approved?", "Approved?>Send"]),
        ]),
      ),
    ).toEqual(['Approval "Ask" is disabled: "Send" runs without it']);
  });

  it("negative: only the first output of the disabled approval itself is followed", () => {
    expect(
      titles(n8nApprovalGaps([wf([signedHook, offAsk, send], ["Hook>Ask", "Ask>Send@1"])])),
    ).toEqual([]);
  });
});

describe("E08: a replace whose pattern is a single-quoted string does not escape quotes", () => {
  const query = (q: string) =>
    wf(
      [
        hook,
        {
          name: "Q",
          type: "n8n-nodes-base.postgres",
          parameters: { operation: "executeQuery", query: q },
        },
      ],
      ["Hook>Q"],
    );
  const sqlTitle = 'Database node "Q" pastes outside input ("Hook") into its SQL query';

  it.each([
    ["var/e08-v8", "=SELECT * FROM t WHERE n = '{{ $json.body.name.replace('-', '') }}'"],
    ["var/e08-v9", "=SELECT * FROM t WHERE n = '{{ $json.body.name.trim().replace(' ', '_') }}'"],
    ["double quotes", '=SELECT * FROM t WHERE n = \'{{ $json.body.name.replace("x", "y") }}\''],
    [
      "a regex without a quote",
      "=SELECT * FROM t WHERE n = '{{ $json.body.name.replace(/ /g, '') }}'",
    ],
  ])("%s is reported", (_label, q) => {
    expect(n8nUntrustedFlows([query(q)]).map((f) => [f.title, f.severity])).toEqual([
      [sqlTitle, "HIGH"],
    ]);
  });

  it.each([
    ["regex", `=SELECT 1 WHERE n = '{{ $json.body.name.replace(/'/g, "''") }}'`],
    ["regex class", `=SELECT 1 WHERE n = '{{ $json.body.name.replace(/['"]/g, '') }}'`],
    ["double-quoted quote", `=SELECT 1 WHERE n = '{{ $json.body.name.replaceAll("'", "''") }}'`],
    ["escaped single quote", `=SELECT 1 WHERE n = '{{ $json.body.name.replaceAll('\\'', "''") }}'`],
    ["template literal", "=SELECT 1 WHERE n = '{{ $json.body.name.replaceAll(`'`, `''`) }}'"],
  ])("negative: a replace of the quote character (%s)", (_label, q) => {
    expect(n8nUntrustedFlows([query(q)])).toEqual([]);
  });
});

describe("E08: reads of an Edit Fields node by bracket or by the legacy $node", () => {
  const set = (value: string): Node => ({
    name: "Edit Fields",
    type: "n8n-nodes-base.set",
    parameters: {
      assignments: { assignments: [{ id: "1", name: "target", value, type: "string" }] },
    },
  });
  const flow = (url: string, value = "={{ $json.body.site }}") =>
    wf(
      [hook, set(value), { name: "Req", type: "n8n-nodes-base.httpRequest", parameters: { url } }],
      ["Hook>Edit Fields", "Edit Fields>Req"],
    );
  const httpTitle = 'HTTP Request "Req" calls a host taken from outside input ("Hook")';

  it.each([
    ["var/e08-v2", "={{ $('Edit Fields').item.json['target'] }}/api"],
    ["var/e08-v3", '={{ $node["Edit Fields"].json.target }}/api'],
    ["legacy with a bracket", "={{ $node['Edit Fields'].json[\"target\"] }}/api"],
    ["first() with a bracket", '={{ $("Edit Fields").first().json[ "target" ] }}/api'],
  ])("%s is reported", (_label, url) => {
    expect(titles(n8nUntrustedFlows([flow(url)]))).toEqual([httpTitle]);
  });

  it("negative: the field has a fixed value in the Edit Fields node", () => {
    expect(
      n8nUntrustedFlows([
        flow("={{ $('Edit Fields').item.json['target'] }}/api", "https://api.example.test"),
      ]),
    ).toEqual([]);
    expect(
      n8nUntrustedFlows([
        flow('={{ $node["Edit Fields"].json.target }}/api', "https://api.example.test"),
      ]),
    ).toEqual([]);
  });

  it("negative: a different field than the one taken from the input", () => {
    expect(n8nUntrustedFlows([flow("={{ $('Edit Fields').item.json['other'] }}/api")])).toEqual([]);
  });

  it("negative: the bracket read is in the path, not the host", () => {
    expect(
      n8nUntrustedFlows([
        flow("=https://api.example.test/{{ $('Edit Fields').item.json['target'] }}"),
      ]),
    ).toEqual([]);
  });
});

describe("E08: an expression right after the host that starts with a quoted path", () => {
  const flow = (url: string) =>
    wf(
      [hook, { name: "Req", type: "n8n-nodes-base.httpRequest", parameters: { url } }],
      ["Hook>Req"],
    );
  const httpTitle = 'HTTP Request "Req" calls a host taken from outside input ("Hook")';

  it.each([
    ["var/e08-l3", "=https://api.example.test{{ '/' + $json.body.id }}"],
    ["a query", '=https://api.example.test{{ "?q=" + $json.body.q }}'],
    ["a fragment", "=https://api.example.test{{ `#${$json.body.id}` }}"],
  ])("negative: %s only sets the path", (_label, url) => {
    expect(n8nUntrustedFlows([flow(url)])).toEqual([]);
  });

  it.each([
    ["host glued to the expression", "=https://api.{{ $json.body.domain }}"],
    ["a quoted word before the path", "=https://api.example{{ '.' + $json.body.tld + '/' }}"],
    ["the whole URL", "={{ $json.body.url }}"],
  ])("%s is still reported", (_label, url) => {
    expect(titles(n8nUntrustedFlows([flow(url)]))).toEqual([httpTitle]);
  });
});

describe("n12: a GET whose last path segment is a read noun after a verb-like word", () => {
  const tool = (url: string) =>
    wf(
      [
        hook,
        { name: "Agent", type: "@n8n/n8n-nodes-langchain.agent" },
        {
          name: "T",
          type: "n8n-nodes-base.httpRequestTool",
          parameters: { method: "GET", url, toolDescription: "x" },
        },
      ],
      ["Hook>Agent", "T~Agent"],
    );

  it.each([
    ["var/n12-l1", "https://api.acme.example/v1/runStatus"],
    ["var/n12-l2", "https://api.acme.example/v1/postCount"],
    ["var/n12-l3", "https://api.acme.example/v1/cancelReasons"],
    ["snake case", "https://api.acme.example/v1/send_limits"],
    ["results", "https://api.acme.example/v1/runResults"],
  ])("negative: %s only reads", (_label, url) => {
    expect(n8nAgentSideEffects([tool(url)])).toEqual([]);
  });

  it.each([
    ["sendMessage", "https://api.telegram.org/botFAKE/sendMessage", "HIGH"],
    ["delete_item", "https://api.acme.example/v1/delete_item", "HIGH"],
    ["runWorkflow", "https://api.acme.example/v1/runWorkflow", "HIGH"],
    ["cancelOrder", "https://api.acme.example/v1/cancelOrder", "MEDIUM"],
    ["updateStatus", "https://api.acme.example/v1/updateStatus", "MEDIUM"],
  ])("%s still acts", (_label, url, severity) => {
    expect(n8nAgentSideEffects([tool(url)]).map((f) => f.severity)).toEqual([severity]);
  });
});

describe("n05: Function( in a comment does not make the Code node powerful for NIV-016", () => {
  const code = (jsCode: string) =>
    wf([hook, { name: "C", type: "n8n-nodes-base.code", parameters: { jsCode } }], ["Hook>C"]);
  const severity = (jsCode: string) => n8nUnauthenticatedTriggers([code(jsCode)])[0]!.severity;

  // Round 5: a webhook whose route only runs local code (nothing that reaches out, no model, no
  // stored login) is INFO; the point here is that the comment does not make it HIGH.
  it("a comment that mentions Function( does not make the webhook finding HIGH (var/n05-l3)", () => {
    expect(severity("// Function(x) is not used here\nreturn [];")).toBe("INFO");
    expect(severity("/* require('child_' + 'process') */\nreturn [];")).toBe("INFO");
  });

  it("the same spellings in code still make it HIGH", () => {
    expect(severity("const f = Function('return 1');\nreturn [{ json: { v: f() } }];")).toBe(
      "HIGH",
    );
    expect(severity("const cp = require('child_' + 'process');\nreturn [];")).toBe("HIGH");
  });

  it("negative: a name ending in Function and a quoted word do not make it HIGH", () => {
    expect(severity("const x = myFunction(1);\nreturn [];")).toBe("INFO");
    expect(severity("const s = 'Function(';\nreturn [];")).toBe("INFO");
  });
});
