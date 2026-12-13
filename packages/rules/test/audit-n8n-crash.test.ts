import { describe, expect, it } from "vitest";
import { join } from "node:path";
import { scan } from "../../scanner/src/scan";
import { n8nDoc, runN8nRules } from "./audit-n8n-helpers";

/**
 * Audit R1 (scanner-robustness probe 01): values read from a workflow file are parsed into objects
 * with no prototype, and String(value) throws on them ("Cannot convert object to primitive value").
 * One 100-byte file stopped the whole scan. Every site the n8n rules turn a value into text must
 * treat an object or array as "not a string".
 */

const FIXTURES = join(__dirname, "../../../tests/fixtures/audit/n8n");

/**
 * A workflow that reaches every place where the n8n rules read a parameter as text: an agent with
 * tools (operation, method), a Send-and-Wait approval (responseType) checked by an IF (leftValue,
 * rightValue, operator.operation), and a webhook-driven HTTP request (url).
 */
function workflow(patch: (nodes: Record<string, Record<string, unknown>>) => void): string {
  const nodes: Record<string, Record<string, unknown>> = {
    Hook: { name: "Hook", type: "n8n-nodes-base.webhook", parameters: { path: "x" } },
    Agent: { name: "Agent", type: "@n8n/n8n-nodes-langchain.agent", parameters: {} },
    Http: {
      name: "Http",
      type: "n8n-nodes-base.httpRequestTool",
      parameters: { method: "POST", url: "https://api.example.test/items" },
    },
    Mail: {
      name: "Mail",
      type: "n8n-nodes-base.gmailTool",
      parameters: { operation: "send", sendTo: "={{ $fromAI('to') }}" },
    },
    Ask: {
      name: "Ask",
      type: "n8n-nodes-base.slack",
      parameters: {
        operation: "sendAndWait",
        responseType: "approval",
        approvalOptions: { values: { approvalType: "double" } },
      },
    },
    Check: {
      name: "Check",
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
    },
    Send: {
      name: "Send",
      type: "n8n-nodes-base.gmail",
      parameters: { operation: "send", sendTo: "={{ $json.email }}" },
    },
    Fetch: {
      name: "Fetch",
      type: "n8n-nodes-base.httpRequest",
      parameters: { url: "={{ $json.target }}" },
    },
  };
  patch(nodes);
  return JSON.stringify({
    name: "crash shapes",
    nodes: Object.values(nodes),
    connections: {
      Hook: { main: [[{ node: "Agent" }, { node: "Ask" }, { node: "Fetch" }]] },
      Http: { ai_tool: [[{ node: "Agent" }]] },
      Mail: { ai_tool: [[{ node: "Agent" }]] },
      Ask: { main: [[{ node: "Check" }]] },
      Check: { main: [[{ node: "Send" }], []] },
    },
  });
}

const condition = (n: Record<string, Record<string, unknown>>) =>
  (n.Check!.parameters as { conditions: { conditions: Record<string, unknown>[] } }).conditions
    .conditions[0] as Record<string, unknown>;
const params = (n: Record<string, Record<string, unknown>>, name: string) =>
  n[name]!.parameters as Record<string, unknown>;

const SITES: [string, (n: Record<string, Record<string, unknown>>, v: unknown) => void][] = [
  [
    "set node operation",
    (n, v) => (n.Set = { name: "Set", type: "n8n-nodes-base.set", parameters: { operation: v } }),
  ],
  ["approval operation", (n, v) => (params(n, "Ask").operation = v)],
  ["tool operation", (n, v) => (params(n, "Mail").operation = v)],
  ["tool method", (n, v) => (params(n, "Http").method = v)],
  [
    "tool requestMethod",
    (n, v) => {
      delete params(n, "Http").method;
      params(n, "Http").requestMethod = v;
    },
  ],
  ["approval responseType", (n, v) => (params(n, "Ask").responseType = v)],
  ["IF rightValue", (n, v) => (condition(n).rightValue = v)],
  [
    "IF operator.operation",
    (n, v) => ((condition(n).operator as Record<string, unknown>).operation = v),
  ],
  [
    "IF v1 operation",
    (n, v) => {
      params(n, "Check").conditions = {
        boolean: [{ value1: "={{ $json.approved }}", operation: v, value2: v }],
      };
    },
  ],
];
const BAD: [string, unknown][] = [
  ["{}", {}],
  ["[{}]", [{}]],
  ["{a:{}}", { a: {} }],
];
/**
 * Regression guards only: these did not throw before the fix either (checked against base 581f7f2
 * on 8 Dec 2026). An array of arrays turns into text without a prototype lookup, and the IF
 * leftValue and HTTP url are read with a type check there. They stay so a later change does not
 * start throwing on them.
 */
const GUARD_SITES: typeof SITES = [
  ...SITES,
  ["IF leftValue", (n, v) => (condition(n).leftValue = v)],
  ["HTTP url", (n, v) => (params(n, "Fetch").url = v)],
];

describe("values that are objects where the rules expect text", () => {
  it("the unchanged workflow parses and produces findings", () => {
    expect(runN8nRules([n8nDoc(workflow(() => {}))]).length).toBeGreaterThan(0);
  });

  for (const [site, set] of SITES)
    for (const [label, value] of BAD)
      it(`${site} = ${label} does not throw`, () => {
        const text = workflow((n) => set(n, structuredClone(value)));
        expect(() => runN8nRules([n8nDoc(text)])).not.toThrow();
      });

  it("the probe's 100-byte workflow does not throw", () => {
    const text =
      '{"nodes":[{"name":"a","type":"n8n-nodes-base.set","parameters":{"operation":{}}}],"connections":{}}';
    expect(runN8nRules([n8nDoc(text)])).toEqual([]);
  });

  it("a tool whose operation is an object is reported like one without an operation", () => {
    // The agent's other tools are still judged; the object is read as "no operation".
    const findings = runN8nRules([n8nDoc(workflow((n) => (params(n, "Http").method = {})))]);
    const titles = findings.map((f) => f.title);
    expect(titles).toContain(
      'AI agent "Agent" can call "Mail" (gmailTool: send), which sends or publishes outside the workflow, without a human approval step',
    );
    // method {} is not a write method: the HTTP tool is not reported as writing.
    expect(titles.some((t) => t.includes('"Http"'))).toBe(false);
  });

  it("an approval with responseType {} is not taken for an Approve/Decline approval", () => {
    const findings = runN8nRules([n8nDoc(workflow((n) => (params(n, "Ask").responseType = {})))]);
    expect(findings.some((f) => /Approval "Ask"|of "Ask"/.test(f.title))).toBe(false);
  });
});

describe("regression guards: shapes that did not throw before the fix either", () => {
  for (const [site, set] of GUARD_SITES)
    for (const [label, value] of site === "IF leftValue" || site === "HTTP url"
      ? [...BAD, ["[[]]", [[]]] as [string, unknown]]
      : [["[[]]", [[]]] as [string, unknown]])
      it(`${site} = ${label} does not throw`, () => {
        const text = workflow((n) => set(n, structuredClone(value)));
        expect(() => runN8nRules([n8nDoc(text)])).not.toThrow();
      });
});

describe("a whole scan with the probe's file", () => {
  it("completes and still reports the other file's findings", async () => {
    const result = await scan({
      path: join(FIXTURES, "null-proto-crash"),
      home: "/nonexistent-home",
    });
    expect(result.complete).toBe(true);
    expect(result.findings.some((f) => f.evidence.some((e) => e.file === ".mcp.json"))).toBe(true);
  });
});
