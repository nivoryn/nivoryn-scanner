import { describe, expect, it } from "vitest";
import type { ParsedDocument } from "../src";
import { n8nWorkflowsOf, reachableMain, type N8nNode, type N8nWorkflow } from "../src/n8n";
import {
  calledWorkflowId,
  MAX_SUB_WORKFLOW_DEPTH,
  subWorkflowResolver,
} from "../src/n8n-subworkflow";
import {
  n8nAgentSideEffects,
  n8nCommandExecution,
  n8nUnauthenticatedTriggers,
} from "../src/rules/n8n";
import { n8nDoc, runN8nRules } from "./audit-n8n-helpers";

/**
 * Sub-workflow resolution: id shapes, recursion (chains, cycles, self-calls), and hostile scans
 * (10,000 workflows calling each other, one id exported 10,000 times, deep inline workflowJson).
 * Summaries are memoised per workflow and depth, so every shape here is linear.
 */

type N = { name: string; type: string; parameters?: unknown; disabled?: boolean };
const TRIGGER: N = { name: "start", type: "n8n-nodes-base.executeWorkflowTrigger" };
const HOOK: N = { name: "hook", type: "n8n-nodes-base.webhook" };
const cmd = (name = "cmd"): N => ({
  name,
  type: "n8n-nodes-base.executeCommand",
  parameters: { command: "ls" },
});
const call = (name: string, workflowId: unknown, extra: Record<string, unknown> = {}): N => ({
  name,
  type: "n8n-nodes-base.executeWorkflow",
  parameters: { workflowId, ...extra },
});
function wfJson(id: string | undefined, nodes: N[], chain: string[]): Record<string, unknown> {
  const connections: Record<string, unknown> = {};
  for (let i = 0; i + 1 < chain.length; i++)
    connections[chain[i]!] = { main: [[{ node: chain[i + 1]!, type: "main", index: 0 }]] };
  return { ...(id !== undefined ? { id } : {}), name: `wf ${id ?? "inline"}`, nodes, connections };
}
const doc = (value: unknown, path = "workflows/all.json") => n8nDoc(JSON.stringify(value), path);
const workflowsOf = (docs: ParsedDocument[]) => docs.flatMap(n8nWorkflowsOf);
const classifier = {
  effect: (n: N8nNode) => (/executeCommand/.test(n.type) ? ("runs code" as const) : null),
  isCommand: (n: N8nNode) => /executeCommand/.test(n.type),
};
const caller = (wfs: N8nWorkflow[], wf = 0, name = "call") =>
  wfs[wf]!.nodes.find((n) => n.name === name)!;
const timed = <T>(f: () => T): [T, number] => {
  const t = performance.now();
  const r = f();
  return [r, performance.now() - t];
};

/** webhook -> call(w1); w_i: trigger -> call(w_{i+1}); the last one runs a command. */
function chain(k: number): ParsedDocument {
  const list = [wfJson("w0", [HOOK, call("call", "w1")], ["hook", "call"])];
  for (let i = 1; i < k; i++)
    list.push(wfJson(`w${i}`, [TRIGGER, call("call", `w${i + 1}`)], ["start", "call"]));
  list.push(wfJson(`w${k}`, [TRIGGER, cmd()], ["start", "cmd"]));
  return doc(list);
}

describe("workflow id shapes", () => {
  const id = (workflowId: unknown) =>
    calledWorkflowId({ parameters: { workflowId } } as unknown as N8nNode);
  it("reads plain ids, numbers, resource locators and URLs", () => {
    expect(id("abc123")).toBe("abc123");
    expect(id(" abc123 ")).toBe("abc123");
    expect(id(42)).toBe("42");
    expect(id({ __rl: true, value: "abc123", mode: "list", cachedResultName: "x" })).toBe("abc123");
    expect(id({ __rl: true, value: "abc123", mode: "id" })).toBe("abc123");
    expect(id({ __rl: true, value: "https://n8n.example.com/workflow/abc123", mode: "url" })).toBe(
      "abc123",
    );
    expect(id("https://n8n.example.com/workflow/abc123/executions")).toBe("abc123");
    expect(id("={{ $workflow.id }}")).toBe("self");
  });
  it("gives up on expressions and junk", () => {
    for (const v of [
      undefined,
      null,
      "",
      "   ",
      "={{ $json.id }}",
      "=abc",
      [],
      ["abc"],
      {},
      { __rl: true },
      { __rl: true, value: { nested: "abc" } },
      { __rl: true, value: "https://n8n.example.com/home", mode: "url" },
      Object.create(null),
      Number.NaN,
      Infinity,
      true,
      "x".repeat(10_000),
    ])
      expect(id(v), JSON.stringify(v) ?? String(v)).toBeUndefined();
    const bare = Object.assign(Object.create(null) as Record<string, unknown>, {
      __rl: true,
      value: "abc123",
    });
    expect(id(bare)).toBe("abc123");
  });
});

describe("recursion", () => {
  it("follows up to the depth cap, then counts the call as one that runs another workflow", () => {
    for (let k = 1; k <= MAX_SUB_WORKFLOW_DEPTH + 2; k++) {
      const wfs = workflowsOf([chain(k)]);
      const r = subWorkflowResolver(wfs, classifier).effects(caller(wfs))!;
      expect(r.callees.map((w) => w.id)).toEqual(["w1"]);
      if (k <= MAX_SUB_WORKFLOW_DEPTH) {
        expect(r.command?.node.name, `chain of ${k}`).toBe("cmd");
        expect(r.command!.via.length).toBe(k - 1);
        expect(r.worst?.effect).toBe("runs code");
      } else {
        expect(r.command, `chain of ${k}`).toBeUndefined();
        expect(r.worst?.effect).toBe("calls tools");
      }
    }
  });

  it("handles cycles and self-calls", () => {
    // a -> b -> a, b runs a command; c calls itself twice over (by id and by $workflow.id).
    const docs = [
      doc(wfJson("a", [TRIGGER, call("call", "b")], ["start", "call"]), "a.json"),
      doc(
        wfJson(
          "b",
          [TRIGGER, call("call", { __rl: true, value: "a" }), cmd()],
          ["start", "call", "cmd"],
        ),
        "b.json",
      ),
      doc(
        wfJson(
          "c",
          [TRIGGER, call("call", "c"), call("again", "={{ $workflow.id }}")],
          ["start", "call", "again"],
        ),
        "c.json",
      ),
    ];
    const wfs = workflowsOf(docs);
    const sub = subWorkflowResolver(wfs, classifier);
    expect(sub.effects(caller(wfs, 0))!.command?.node.name).toBe("cmd");
    expect(sub.effects(caller(wfs, 1))!.command?.node.name).toBe("cmd");
    const self = sub.effects(caller(wfs, 2))!;
    expect(self.callees[0]!.id).toBe("c");
    expect(self.command).toBeUndefined();
    expect(sub.effects(caller(wfs, 2, "again"))!.callees[0]!.id).toBe("c");
    expect(() => runN8nRules(docs)).not.toThrow();
  });

  it("a called workflow without an Execute Workflow Trigger is not resolved", () => {
    const wfs = workflowsOf([
      doc([wfJson("a", [HOOK, call("call", "b")], ["hook", "call"]), wfJson("b", [cmd()], [])]),
    ]);
    expect(subWorkflowResolver(wfs, classifier).effects(caller(wfs))).toBeUndefined();
  });

  it("reads inline workflows, nested, and stops at the depth cap", () => {
    let inner: Record<string, unknown> = wfJson(undefined, [TRIGGER, cmd()], ["start", "cmd"]);
    for (let i = 0; i < 9; i++)
      inner = wfJson(
        undefined,
        [
          TRIGGER,
          call("call", undefined, { source: "parameter", workflowJson: JSON.stringify(inner) }),
        ],
        ["start", "call"],
      );
    const top = wfJson(
      "top",
      [HOOK, call("call", undefined, { source: "parameter", workflowJson: JSON.stringify(inner) })],
      ["hook", "call"],
    );
    const text = JSON.stringify(top);
    const docs = [n8nDoc(text)];
    const [, ms] = timed(() => runN8nRules(docs));
    expect(ms).toBeLessThan(30_000); // a hang check: the work is linear (see hostile scans)
    const wfs = workflowsOf(docs);
    const r = subWorkflowResolver(wfs, classifier).effects(caller(wfs))!;
    expect(r.command).toBeUndefined();
    expect(r.worst?.effect).toBe("calls tools");
    // Every evidence path of an inline node is the top caller's parameter.
    expect(r.worst!.node.path).toEqual(["nodes", 1, "parameters", "workflowJson"]);
  });

  it("ignores inline JSON that does not parse or is an expression", () => {
    for (const workflowJson of ["{", "={{ $json.wf }}", 12, null, "[]", '{"nodes": 3}'])
      for (const source of ["parameter", "localFile", "url", 7]) {
        const wfs = workflowsOf([
          doc(wfJson("a", [HOOK, call("call", "a", { source, workflowJson })], ["hook", "call"])),
        ]);
        expect(subWorkflowResolver(wfs, classifier).effects(caller(wfs))).toBeUndefined();
      }
  });
});

/** Naive reference: is a command reachable within `depth` sub-workflow levels? */
function naiveCommand(wfs: N8nWorkflow[], wf: N8nWorkflow, depth: number): boolean {
  const entries = wf.nodes.filter((n) => !n.disabled && /executeWorkflowTrigger$/.test(n.type));
  if (!entries.length) return false;
  const reach = reachableMain(
    wf,
    entries.map((n) => n.name),
  );
  const seen = new Set<string>();
  for (const n of wf.nodes) {
    if (n.disabled || !reach.has(n.name) || seen.has(n.name)) continue;
    seen.add(n.name);
    if (/executeCommand/.test(n.type)) return true;
    if (/executeWorkflow$/.test(n.type) && depth > 0) {
      const id = calledWorkflowId(n);
      const targets = wfs.filter((w) => w.id === id || (id === "self" && w === wf));
      if (targets.some((t) => naiveCommand(wfs, t, depth - 1))) return true;
    }
  }
  return false;
}

describe("fuzz: memoised summaries agree with a naive depth-limited walk", () => {
  it("on random call graphs with cycles, duplicate ids, disabled nodes and junk ids", () => {
    let seed = 7;
    const rnd = (n: number) => {
      seed = (seed * 1103515245 + 12345) & 0x7fffffff;
      return seed % n;
    };
    for (let round = 0; round < 150; round++) {
      const k = 2 + rnd(8);
      const ids = Array.from({ length: k }, (_, i) => `id${rnd(k + 1) === 0 ? 0 : i}`);
      const list = ids.map((id) => {
        const nodes: N[] = [rnd(5) ? TRIGGER : { ...TRIGGER, disabled: true }];
        const names = ["start"];
        const m = 1 + rnd(4);
        for (let j = 0; j < m; j++) {
          const r = rnd(10);
          const name = `n${rnd(m + 1)}`; // duplicate names now and then
          names.push(name);
          if (r < 5)
            nodes.push(
              call(
                name,
                [
                  `id${rnd(k)}`,
                  { __rl: true, value: `id${rnd(k)}`, mode: "list" },
                  "={{ $workflow.id }}",
                  "={{ $json.x }}",
                  [1],
                  { __proto__: null },
                ][rnd(6)],
              ),
            );
          else if (r < 7) nodes.push({ ...cmd(name), disabled: rnd(3) === 0 });
          else nodes.push({ name, type: "n8n-nodes-base.set" });
        }
        return wfJson(id, nodes, rnd(4) ? names : names.slice(0, 1 + rnd(names.length)));
      });
      const docs = [doc(list)];
      const wfs = workflowsOf(docs);
      const sub = subWorkflowResolver(wfs, classifier);
      for (const wf of wfs)
        for (const n of wf.nodes) {
          if (n.disabled || !/executeWorkflow$/.test(n.type)) continue;
          const r = sub.effects(n);
          const id = calledWorkflowId(n);
          const targets = wfs.filter((w) => (id === "self" ? w === wf : w.id === id));
          const expected = targets.some((t) => naiveCommand(wfs, t, MAX_SUB_WORKFLOW_DEPTH - 1));
          expect(r?.command !== undefined, `round ${round}`).toBe(expected);
        }
      expect(() => runN8nRules(docs)).not.toThrow();
    }
  });
});

/**
 * A sub-workflow that several tools share routes on an input ("operation") that each tool fixes:
 * only the branch that input takes counts for that tool (corpus: "List Workflows" was reported as
 * deleting data because a sibling branch deletes).
 */
describe("routing on fixed inputs", () => {
  const equals = (left: unknown, right: unknown, type = "string", operation = "equals") => ({
    leftValue: left,
    rightValue: right,
    operator: { type, operation },
  });
  const rule = (conds: unknown[], extra: Record<string, unknown> = {}) => ({
    conditions: {
      combinator: "and",
      conditions: conds,
      options: { caseSensitive: true },
      ...extra,
    },
  });
  const sw = (name: string, rules: unknown[], options: Record<string, unknown> = {}): N =>
    ({
      name,
      type: "n8n-nodes-base.switch",
      typeVersion: 3.2,
      parameters: { rules: { values: rules }, options },
    }) as N;
  const del = (name: string): N => ({
    name,
    type: "n8n-nodes-base.httpRequest",
    parameters: { method: "DELETE", url: "https://api.example.com/x" },
  });
  const get = (name: string): N => ({
    name,
    type: "n8n-nodes-base.httpRequest",
    parameters: { url: "https://api.example.com/x" },
  });
  /** trigger -> [between] -> route; route output i -> branches[i]. Caller `call` passes `inputs`. */
  function routed(route: N, branches: N[], inputs: Record<string, unknown>, between: N[] = []) {
    const nodes = [TRIGGER, ...between, route, ...branches];
    const connections: Record<string, unknown> = {};
    const chainNames = ["start", ...between.map((b) => b.name), route.name];
    for (let i = 0; i + 1 < chainNames.length; i++)
      connections[chainNames[i]!] = {
        main: [[{ node: chainNames[i + 1]!, type: "main", index: 0 }]],
      };
    connections[route.name] = {
      main: branches.map((b) => [{ node: b.name, type: "main", index: 0 }]),
    };
    const sub = { id: "sub", name: "sub", nodes, connections };
    const top = wfJson(
      "top",
      [
        HOOK,
        call(
          "call",
          { __rl: true, value: "sub", mode: "list" },
          {
            workflowInputs: { mappingMode: "defineBelow", value: inputs },
          },
        ),
      ],
      ["hook", "call"],
    );
    const wfs = workflowsOf([doc([top, sub])]);
    const fx = subWorkflowResolver(wfs, {
      effect: (n) =>
        /httpRequest/.test(n.type) && n.parameters.method === "DELETE" ? "destructive" : null,
      isCommand: () => false,
    }).effects(caller(wfs))!;
    return fx.worst?.node.name;
  }
  const opRules = [
    rule([equals("={{ $json.operation }}", "read")]),
    rule([equals("={{ $json.operation }}", "delete")]),
  ];

  it("takes only the branch a fixed input selects", () => {
    const route = sw("route", opRules);
    expect(routed(route, [get("r"), del("d")], { operation: "read" })).toBeUndefined();
    expect(routed(route, [get("r"), del("d")], { operation: "delete" })).toBe("d");
    // Chosen by the model, or not given: every branch.
    expect(routed(route, [get("r"), del("d")], { operation: "={{ $fromAI('op') }}" })).toBe("d");
    expect(routed(route, [get("r"), del("d")], {})).toBe("d");
    // "=read" without {{ }} is the fixed text "read".
    expect(routed(route, [get("r"), del("d")], { operation: "=read" })).toBeUndefined();
  });

  it("reads the trigger by name anywhere, and $json through Set nodes", () => {
    const byName = sw("route", [
      rule([equals("={{ $('start').first().json.operation }}", "read")]),
      rule([equals("={{ $('start').item.json.operation }}", "delete")]),
    ]);
    const shaping: N = { name: "shape", type: "n8n-nodes-base.set" };
    expect(routed(byName, [get("r"), del("d")], { operation: "read" }, [shaping])).toBeUndefined();
    const assign = (name: string, value: unknown) =>
      ({
        name: "copy",
        type: "n8n-nodes-base.set",
        typeVersion: 3.4,
        parameters: { assignments: { assignments: [{ name, value, type: "string" }] } },
      }) as N;
    const route = sw("route", opRules);
    expect(
      routed(route, [get("r"), del("d")], { op: "read" }, [assign("operation", "={{ $json.op }}")]),
    ).toBeUndefined();
    expect(
      routed(route, [get("r"), del("d")], { operation: "delete" }, [assign("operation", "read")]),
    ).toBeUndefined();
    // A Set node that drops the field (no "include other fields"): not known.
    expect(routed(route, [get("r"), del("d")], { operation: "read" }, [assign("other", "x")])).toBe(
      "d",
    );
    // A shaping node of another kind in between: not known.
    expect(routed(route, [get("r"), del("d")], { operation: "read" }, [shaping])).toBe("d");
    const raw = {
      name: "raw",
      type: "n8n-nodes-base.set",
      typeVersion: 3.4,
      parameters: {
        mode: "raw",
        jsonOutput: '={\n  "operation": "{{ $json.operation }}",\n  "x": 1\n}',
      },
    } as N;
    expect(routed(route, [get("r"), del("d")], { operation: "read" }, [raw])).toBeUndefined();
    // Nodes that hand items on unchanged, and disabled nodes of any kind.
    const pass: N = { name: "pass", type: "n8n-nodes-base.executionData" };
    const noop: N = { name: "noop", type: "n8n-nodes-base.noOp" };
    const off: N = { name: "off", type: "n8n-nodes-base.code", disabled: true };
    expect(
      routed(route, [get("r"), del("d")], { operation: "read" }, [pass, noop, off]),
    ).toBeUndefined();
    // $('<Set node>').first().json.x: that node's output, followed back to the trigger.
    const config = { ...assign("operation", "={{ $json.op }}"), name: "Configuration" } as N;
    const bySet = sw("route", [
      rule([equals("={{ $('Configuration').first().json.operation }}", "read")]),
      rule([equals("={{ $('Configuration').first().json.operation }}", "delete")]),
    ]);
    expect(routed(bySet, [get("r"), del("d")], { op: "read" }, [config, shaping])).toBeUndefined();
    expect(routed(bySet, [get("r"), del("d")], { op: "delete" }, [config, shaping])).toBe("d");
    // A named node that is not a Set node, or does not exist: not known.
    const byOther = sw("route", [
      rule([equals("={{ $('shape').first().json.operation }}", "read")]),
      rule([equals("={{ $('missing').first().json.operation }}", "delete")]),
    ]);
    expect(routed(byOther, [get("r"), del("d")], { operation: "read" }, [shaping])).toBe("d");
  });

  it("follows Switch semantics: first match, fallback, case, numbers, or / and, IF", () => {
    // The first matching rule wins, even if a later one matches too.
    const twice = sw("route", [
      rule([equals("={{ $json.operation }}", "read")]),
      rule([equals("x", "x")]),
    ]);
    expect(routed(twice, [get("r"), del("d")], { operation: "read" })).toBeUndefined();
    expect(routed(twice, [get("r"), del("d")], { operation: "other" })).toBe("d");
    // Fallback output "extra" is the output after the rules.
    const fb = sw("route", opRules, { fallbackOutput: "extra" });
    expect(routed(fb, [get("r"), get("d2"), del("f")], { operation: "nope" })).toBe("f");
    expect(
      routed(sw("route", opRules), [get("r"), get("d2"), del("f")], { operation: "nope" }),
    ).toBeUndefined();
    // All matching outputs: not decided.
    const allOut = sw("route", opRules, { allMatchingOutputs: true });
    expect(routed(allOut, [get("r"), del("d")], { operation: "read" })).toBe("d");
    // Case-insensitive rule.
    const ci = sw("route", [
      rule([equals("={{ $json.operation }}", "read")], { options: { caseSensitive: false } }),
      rule([equals("={{ $json.operation }}", "delete")]),
    ]);
    expect(routed(ci, [get("r"), del("d")], { operation: "READ" })).toBeUndefined();
    // Numbers, notEquals, or.
    const num = sw("route", [
      rule([equals("={{ $json.n }}", 1, "number")]),
      rule([equals("={{ $json.n }}", "1", "number", "notEquals")]),
    ]);
    expect(routed(num, [get("r"), del("d")], { n: "1.0" })).toBeUndefined();
    const or = sw("route", [
      {
        conditions: {
          combinator: "or",
          conditions: [equals("={{ $json.operation }}", "list"), equals("={{ $json.other }}", "x")],
        },
      },
      rule([equals("={{ $json.operation }}", "delete")]),
    ]);
    expect(routed(or, [get("r"), del("d")], { operation: "list" })).toBeUndefined();
    expect(routed(or, [get("r"), del("d")], { operation: "delete" })).toBe("d");
    const ifNode = {
      name: "route",
      type: "n8n-nodes-base.if",
      typeVersion: 2.2,
      parameters: rule([equals("={{ $json.operation }}", "read")]),
    } as N;
    expect(routed(ifNode, [get("r"), del("d")], { operation: "read" })).toBeUndefined();
    expect(routed(ifNode, [get("r"), del("d")], { operation: "write" })).toBe("d");
    // Junk rule shapes: every branch, no crash.
    for (const junk of [
      null,
      3,
      [],
      { conditions: null },
      { conditions: { conditions: [null, {}] } },
    ])
      expect(routed(sw("route", [junk, junk]), [get("r"), del("d")], { operation: "read" })).toBe(
        "d",
      );
  });

  it("stays linear with many distinct inputs into one routed workflow", () => {
    const rules = Array.from({ length: 100 }, (_, i) =>
      rule([equals("={{ $json.operation }}", `op${i}`)]),
    );
    const branches = Array.from({ length: 100 }, (_, i) => (i % 2 ? del(`b${i}`) : get(`b${i}`)));
    const subNodes = [TRIGGER, sw("route", rules), ...branches];
    const sub = {
      id: "sub",
      name: "sub",
      nodes: subNodes,
      connections: {
        start: { main: [[{ node: "route", type: "main", index: 0 }]] },
        route: { main: branches.map((b) => [{ node: b.name, type: "main", index: 0 }]) },
      },
    };
    const callers: N[] = [HOOK];
    for (let i = 0; i < 10_000; i++)
      callers.push(
        call(`c${i}`, "sub", {
          workflowInputs: { value: { operation: `op${i % 200}`, extra: `v${i}` } },
        }),
      );
    const top = wfJson("top", callers, ["hook"]);
    const docs = [doc([top, sub])];
    const wfs = workflowsOf(docs);
    const resolver = subWorkflowResolver(wfs, {
      effect: (n) =>
        /httpRequest/.test(n.type) && n.parameters.method === "DELETE" ? "destructive" : null,
      isCommand: () => false,
    });
    const [results, ms] = timed(() =>
      wfs[0]!.nodes.slice(1).map((c) => resolver.effects(c)?.worst?.node.name),
    );
    expect(ms).toBeLessThan(30_000); // a hang check: the work is linear (see hostile scans)
    // Past the cap of distinct inputs a call counts every branch: a superset, never a missed delete.
    results.forEach((r, i) => {
      const op = i % 200;
      if (op < 100 && op % 2 === 1) expect(r, `caller ${i}`).toBeDefined();
    });
    expect(results.slice(0, 3)).toEqual([undefined, "b1", undefined]);
    expect(() => runN8nRules(docs)).not.toThrow();
  });
});

/**
 * Hostile scans. The resolver (a fresh one, asked about every call) is timed, fastest of three runs,
 * at n and at n / 4: linear work grows about 4 times, quadratic work 16 times. The ratio holds on a
 * loaded machine where an absolute budget does not; the absolute budget only catches a hang. The
 * rules then run once at n for their findings.
 */
const SUB_RULES = (docs: ParsedDocument[]) => [
  ...n8nCommandExecution(docs),
  ...n8nAgentSideEffects(docs),
  ...n8nUnauthenticatedTriggers(docs),
];
function fastest(docs: ParsedDocument[]): number {
  const wfs = workflowsOf(docs);
  const callers = wfs.flatMap((w) => w.nodes.filter((n) => /executeWorkflow$/.test(n.type)));
  let best = Infinity;
  for (let i = 0; i < 3; i++) {
    const r = subWorkflowResolver(wfs, classifier);
    best = Math.min(best, timed(() => callers.forEach((c) => r.effects(c)))[1]);
  }
  return best;
}
function linear(make: (n: number) => ParsedDocument[], n = 10_000): ParsedDocument[] {
  const small = fastest(make(n / 4));
  const bigDocs = make(n);
  const big = fastest(bigDocs);
  expect(big, `n=${n}: ${big.toFixed(0)} ms, n/4: ${small.toFixed(0)} ms`).toBeLessThan(
    Math.max(10 * small, 100),
  );
  expect(big).toBeLessThan(30_000);
  return bigDocs;
}

describe("hostile scans", () => {
  it("10,000 workflows calling each other in a chain", () => {
    const docs = linear((n) => [chain(n)]);
    // Past the depth cap: no escalation at the top caller; the command's own finding stays.
    expect(SUB_RULES(docs).filter((f) => /through sub-workflow/.test(f.title))).toEqual([]);
  });

  it("10,000 workflows in one cycle, each with a webhook and a command", () => {
    const make = (n: number) => {
      const list = Array.from({ length: n }, (_, i) =>
        wfJson(`w${i}`, [HOOK, TRIGGER, call("call", `w${(i + 1) % n}`), cmd()], ["hook", "call"]),
      );
      for (const w of list)
        (w.connections as Record<string, unknown>).start = {
          main: [[{ node: "cmd", type: "main", index: 0 }]],
        };
      return [doc(list)];
    };
    const docs = linear(make);
    expect(
      n8nCommandExecution(docs).filter((f) => /through sub-workflow call/.test(f.title)).length,
    ).toBe(10_000);
  });

  it("one id exported 10,000 times, each calling that id", () => {
    const make = (n: number) => {
      const list = Array.from({ length: n }, () =>
        wfJson(
          "same",
          [HOOK, TRIGGER, call("call", "same"), call("call2", "same")],
          ["start", "call", "call2"],
        ),
      );
      for (const w of list)
        (w.connections as Record<string, unknown>).hook = {
          main: [[{ node: "call", type: "main", index: 0 }]],
        };
      return [doc(list)];
    };
    const docs = linear(make);
    expect(() => SUB_RULES(docs)).not.toThrow();
  });

  it("one workflow with 10,000 calls into a 10,000-node sub-workflow", () => {
    const make = (n: number) => {
      const nodes: N[] = [HOOK];
      const names = ["hook"];
      for (let i = 0; i < n; i++) {
        nodes.push(call(`c${i}`, i % 2 ? "big" : { __rl: true, value: "big", mode: "id" }));
        names.push(`c${i}`);
      }
      const big: N[] = [TRIGGER];
      const bigNames = ["start"];
      for (let i = 0; i < n; i++) {
        big.push({ name: `s${i}`, type: "n8n-nodes-base.set" });
        bigNames.push(`s${i}`);
      }
      big.push(cmd());
      bigNames.push("cmd");
      return [doc([wfJson("top", nodes, names), wfJson("big", big, bigNames)])];
    };
    const docs = linear(make);
    expect(
      n8nCommandExecution(docs).filter((f) => /through sub-workflow call/.test(f.title)).length,
    ).toBe(10_000);
  });
});
