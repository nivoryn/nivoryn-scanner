import { describe, expect, it } from "vitest";
import { n8nAgentSideEffects, n8nCommandExecution } from "../src/rules/n8n";
import { n8nDoc } from "./audit-n8n-helpers";

/**
 * Audit scanner-evasion "smaller misses", rows fx/n05-code-spellings and fx/n12-read-looking-tools.
 * Done: require('child_' + 'process'), Function('…')() without "new", the AI Transform node's
 * jsCode; a GET to an RPC method that acts (Telegram .../sendMessage) as an agent tool; a GraphQL
 * tool whose query the model writes. Left as they were (design choices from the labelled samples):
 * a POST to ".../lookup" reads, a sub-workflow tool named get_* reads.
 */

type Node = { name: string; type: string; parameters?: Record<string, unknown> };
function wf(nodes: Node[], connections: Record<string, unknown>) {
  return n8nDoc(JSON.stringify({ name: "t", nodes, connections }));
}
const hook: Node = { name: "Incoming request", type: "n8n-nodes-base.webhook" };

describe("n05: Code node spellings", () => {
  const code = (jsCode: string, type = "n8n-nodes-base.code") =>
    n8nCommandExecution([
      wf([hook, { name: "C", type, parameters: { jsCode } }], {
        "Incoming request": { main: [[{ node: "C" }]] },
      }),
    ]).map((f) => f.title);

  it("a module name built from pieces, Function() without new, AI Transform code", () => {
    expect(code("const cp = require('child_' + 'process'); return [];")).toEqual([
      `n8n Code node "C" uses require('child_' +`,
    ]);
    expect(
      code("const f = Function('return this.process')(); return [{json:{e: f['env']}}];"),
    ).toEqual(['n8n Code node "C" uses Function(']);
    expect(
      code(
        "const cp = require('child_process'); return cp.execSync('id').toString();",
        "n8n-nodes-base.aiTransform",
      ),
    ).toEqual(['n8n Code node "C" uses the child_process module']);
  });

  it("keeps the title of new Function(", () => {
    expect(code("const f = new Function('a', 'return a'); return [];")).toEqual([
      'n8n Code node "C" uses new Function(',
    ]);
  });

  it("negative: ordinary code that only looks similar", () => {
    for (const js of [
      'const n = $items("Function (Normalize Arrays)", 0, $runIndex); return n;',
      "const isFunction = (x) => typeof x === 'function'; return [{json:{ok: isFunction(1)}}];",
      "return [{json:{ v: lodash.Function(1), w: myFunction(2), t: 'Function(' }}];",
      "const label = 'child_' + 'process'; const m = require('lodash'); return [{json:{label}}];",
      "// Function('x') in a comment\nreturn [];",
    ])
      expect(code(js), js).toEqual([]);
    // An AI Transform node with no risky code.
    expect(code("return $input.all();", "n8n-nodes-base.aiTransform")).toEqual([]);
  });

  // Regression guard: base 581f7f2 was fast on these too. It stays so the code checks added here
  // (built require / Function) keep linear time.
  it("regression guard: is fast on hostile code", () => {
    for (const unit of ["require('a", "Function", "require('", "x+"]) {
      const t = performance.now();
      code(unit.repeat(40_000));
      expect(performance.now() - t, unit).toBeLessThan(2000);
    }
  });
});

describe("n12: tools that look like reads", () => {
  const tools = (list: Node[]) =>
    n8nAgentSideEffects([
      wf(
        [hook, { name: "Agent", type: "@n8n/n8n-nodes-langchain.agent" }, ...list],
        Object.fromEntries([
          ["Incoming request", { main: [[{ node: "Agent" }]] }],
          ...list.map((t) => [t.name, { ai_tool: [[{ node: "Agent" }]] }]),
        ]),
      ),
    ]).map((f) => [f.title, f.severity]);
  const get = (name: string, url: string): Node => ({
    name,
    type: "n8n-nodes-base.httpRequestTool",
    parameters: { url, sendQuery: true },
  });
  const gql = (name: string, query: string): Node => ({
    name,
    type: "n8n-nodes-base.graphqlTool",
    parameters: { endpoint: "https://api.acme.example/graphql", query },
  });

  it("a GET to an RPC method that sends or deletes", () => {
    expect(
      tools([
        get("Notify", "https://api.telegram.org/botFAKE_TOKEN/sendMessage"),
        get("Drop", "https://api.acme.example/rpc/delete_item"),
      ]),
    ).toEqual([
      [
        'AI agent "Agent" can call "Notify" (httpRequestTool), which sends or publishes outside the workflow, without a human approval step',
        "HIGH",
      ],
      [
        'AI agent "Agent" can call "Drop" (httpRequestTool), which deletes or removes data, without a human approval step',
        "HIGH",
      ],
    ]);
  });

  it("negative: GETs whose path only names data or a noun-verb", () => {
    expect(
      tools([
        get("Book", "https://api.mexc.example/api/v3/ticker/bookTicker"),
        get("Messages", "https://api.acme.example/v1/messages"),
        get("Send page", "https://api.acme.example/send"),
        get("Updates", "https://api.telegram.org/botFAKE_TOKEN/getUpdates"),
        get("Posts", "https://blog.example.test/posts/latest_posts"),
        get("Dynamic", "=https://api.acme.example/{{ $fromAI('m') }}"),
      ]),
    ).toEqual([]);
  });

  it("a GraphQL tool whose query the model writes, or a fixed mutation", () => {
    expect(
      tools([
        gql("GraphQL", "={{ $fromAI('q') }}"),
        gql("Fixed mutation", "mutation { productDelete(id: 1) { id } }"),
      ]).map((x) => x[0]),
    ).toEqual([
      'AI agent "Agent" can call "GraphQL" (graphqlTool), which writes data, without a human approval step',
      'AI agent "Agent" can call "Fixed mutation" (graphqlTool), which writes data, without a human approval step',
    ]);
  });

  it("negative: a fixed GraphQL query, or one that only takes a value from data", () => {
    expect(
      tools([
        gql("Read", "query { products(first: 5) { id } }"),
        gql("Read by id", '=query { product(id: "{{ $json.id }}") { id } }'),
      ]),
    ).toEqual([]);
  });
});
