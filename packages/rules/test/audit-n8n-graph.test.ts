import { describe, expect, it } from "vitest";
import {
  activeNodes,
  agentTools,
  isToolOfAny,
  n8nWorkflowsOf,
  onlyInternalStarts,
  reachableMain,
  triggerNodes,
  upstreamOf,
  type N8nNode,
  type N8nWorkflow,
} from "../src/n8n";
import { n8nDoc, runN8nRules } from "./audit-n8n-helpers";

/**
 * Audit R5 (scanner-robustness probe 05): graph walks that were repeated for every node made plain
 * 50-200 KB workflows take 5-46 s with no findings at all. The walks now share per-workflow indexes.
 * The old functions are kept here, unchanged, and compared with the new ones on a few hundred small
 * random graphs (duplicate names, disabled nodes, names that only exist in connections, cycles,
 * tool edges); then the probe's shapes are timed with a generous budget.
 */

// ---- the old implementations, as they were at 581f7f2 ------------------------------------------
const INTERNAL_TRIGGER_RE =
  /\.(manualTrigger|scheduleTrigger|cron|interval|errorTrigger|n8nTrigger|start)$/i;

function oldToolIndex(wf: N8nWorkflow) {
  const active = new Map(activeNodes(wf).map((n) => [n.name, n]));
  const toolsOf = new Map<string, N8nNode[]>();
  for (const [source, byType] of Object.entries(wf.connections)) {
    const tool = active.get(source);
    if (!tool) continue;
    for (const host of new Set(byType.ai_tool ?? [])) {
      const list = toolsOf.get(host) ?? [];
      if (!list.includes(tool)) list.push(tool);
      toolsOf.set(host, list);
    }
  }
  const hosts = [...active.values()].filter((n) => toolsOf.has(n.name));
  return { hosts, toolsOf };
}
function oldAgentTools(wf: N8nWorkflow, agent: N8nNode): N8nNode[] {
  const tools = new Set(oldToolIndex(wf).toolsOf.get(agent.name) ?? []);
  return activeNodes(wf).filter((n) => tools.has(n));
}
function oldIsToolOfAny(wf: N8nWorkflow, node: N8nNode): boolean {
  const idx = oldToolIndex(wf);
  return idx.hosts.some((h) => idx.toolsOf.get(h.name)!.includes(node));
}
function oldReachableMain(
  wf: N8nWorkflow,
  starts: string[],
  blocked: Set<string> = new Set(),
): Set<string> {
  const disabled = new Set(wf.nodes.filter((n) => n.disabled).map((n) => n.name));
  const active = new Set(wf.nodes.map((n) => n.name));
  const seen = new Set<string>();
  const stack = starts.filter((s) => active.has(s) && !blocked.has(s));
  while (stack.length) {
    const x = stack.pop()!;
    if (seen.has(x)) continue;
    seen.add(x);
    for (const y of wf.connections[x]?.main ?? [])
      if (active.has(y) && !blocked.has(y) && !seen.has(y)) stack.push(y);
  }
  for (const d of disabled) seen.delete(d);
  return seen;
}
function oldUpstreamOf(wf: N8nWorkflow, target: string): Set<string> {
  const reverse = new Map<string, string[]>();
  for (const [src, byType] of Object.entries(wf.connections))
    for (const t of byType.main ?? []) reverse.set(t, [...(reverse.get(t) ?? []), src]);
  const seen = new Set<string>();
  const stack = [...(reverse.get(target) ?? [])];
  while (stack.length) {
    const x = stack.pop()!;
    if (seen.has(x)) continue;
    seen.add(x);
    stack.push(...(reverse.get(x) ?? []));
  }
  return seen;
}
function oldOnlyInternalStarts(wf: N8nWorkflow, node: N8nNode): boolean {
  const up = oldUpstreamOf(wf, node.name);
  const triggers = triggerNodes(wf).filter((t) => up.has(t.name) || t.name === node.name);
  const manualStarts = activeNodes(wf).filter(
    (t) => INTERNAL_TRIGGER_RE.test(t.type) && up.has(t.name),
  );
  const starts = [...new Set([...triggers, ...manualStarts])];
  return starts.length > 0 && starts.every((t) => INTERNAL_TRIGGER_RE.test(t.type));
}

// ---- random graphs --------------------------------------------------------------------------------
function rng(seed: number) {
  let a = seed >>> 0;
  return () => {
    a = (a + 0x6d2b79f5) >>> 0;
    let t = a;
    t = Math.imul(t ^ (t >>> 15), t | 1);
    t ^= t + Math.imul(t ^ (t >>> 7), t | 61);
    return ((t ^ (t >>> 14)) >>> 0) / 4294967296;
  };
}
const TYPES = [
  "n8n-nodes-base.webhook",
  "n8n-nodes-base.manualTrigger",
  "n8n-nodes-base.scheduleTrigger",
  "n8n-nodes-base.start",
  "n8n-nodes-base.cron",
  "n8n-nodes-base.gmailTrigger",
  "@n8n/n8n-nodes-langchain.chatTrigger",
  "@n8n/n8n-nodes-langchain.agent",
  "@n8n/n8n-nodes-langchain.mcpTrigger",
  "n8n-nodes-base.executeCommand",
  "n8n-nodes-base.code",
  "n8n-nodes-base.noOp",
  "n8n-nodes-base.set",
  "n8n-nodes-base.httpRequestTool",
  "n8n-nodes-base.gmail",
];
const NAMES = ["a", "b", "c", "d", "e", "f", "g", "h", "i", "j", "__proto__", "constructor"];

function randomWorkflow(seed: number): N8nWorkflow {
  const rand = rng(seed);
  const pick = <T>(xs: T[]): T => xs[Math.floor(rand() * xs.length)]!;
  const count = 1 + Math.floor(rand() * 10);
  const nodes = Array.from({ length: count }, () => ({
    name: pick(NAMES),
    type: pick(TYPES),
    ...(rand() < 0.15 ? { disabled: true } : {}),
  }));
  // Names that only appear in connections ("ghost" nodes) are part of the pool too.
  // No prototype: "__proto__" is one of the names and must stay an ordinary key here too.
  const connections: Record<string, Record<string, { node: string }[][]>> = Object.create(null);
  const edges = Math.floor(rand() * count * 2.5);
  for (let i = 0; i < edges; i++) {
    const from = pick(NAMES);
    const type = rand() < 0.75 ? "main" : "ai_tool";
    const outputs = (connections[from] ??= Object.create(null))[type] ?? [];
    const index = Math.floor(rand() * 3);
    while (outputs.length <= index) outputs.push([]);
    outputs[index]!.push({ node: pick(NAMES) });
    connections[from]![type] = outputs;
  }
  return n8nWorkflowsOf(n8nDoc(JSON.stringify({ name: "r", nodes, connections })))[0]!;
}

describe("graph walks give the same results as before", () => {
  it("on 400 random graphs", () => {
    let compared = 0;
    for (let seed = 1; seed <= 400; seed++) {
      const wf = randomWorkflow(seed);
      const rand = rng(seed * 7919);
      const someNames = () => NAMES.filter(() => rand() < 0.3);
      for (let k = 0; k < 6; k++) {
        const starts = someNames();
        const blocked = k % 2 ? new Set(someNames()) : undefined;
        expect([...reachableMain(wf, starts, blocked)].sort(), `seed ${seed}`).toEqual(
          [...oldReachableMain(wf, starts, blocked)].sort(),
        );
        // Asked twice (the second answer may come from a cache): still the same.
        expect([...reachableMain(wf, starts, blocked)].sort()).toEqual(
          [...oldReachableMain(wf, starts, blocked)].sort(),
        );
      }
      for (const name of NAMES)
        expect([...upstreamOf(wf, name)].sort(), `seed ${seed} ${name}`).toEqual(
          [...oldUpstreamOf(wf, name)].sort(),
        );
      for (const n of wf.nodes) {
        // Compared by position: the nodes themselves hold the whole parsed document.
        const at = (list: N8nNode[]) => list.map((x) => wf.nodes.indexOf(x));
        expect(at(agentTools(wf, n)), `seed ${seed} ${n.name}`).toEqual(at(oldAgentTools(wf, n)));
        expect(isToolOfAny(wf, n), `seed ${seed} ${n.name}`).toBe(oldIsToolOfAny(wf, n));
        expect(onlyInternalStarts(wf, n), `seed ${seed} ${n.name}`).toBe(
          oldOnlyInternalStarts(wf, n),
        );
        compared++;
      }
    }
    expect(compared).toBeGreaterThan(1500);
    expect(Object.prototype).not.toHaveProperty("main");
  });
});

// ---- the probe's shapes -----------------------------------------------------------------------------
const node = (name: string, type: string, parameters: Record<string, unknown> = {}) => ({
  name,
  type,
  parameters,
});
const main = (...targets: string[]) => ({ main: [targets.map((n) => ({ node: n }))] });
const wfText = (nodes: unknown[], connections: unknown) =>
  JSON.stringify({ name: "w", nodes, connections });

const SHAPES: Record<string, (n: number) => string> = {
  // n outside triggers -> chain of n LLM nodes -> n noOps (probe: 400 = 104 KB, 46 s)
  llmChain(n) {
    const nodes: unknown[] = [];
    const c: Record<string, unknown> = {};
    for (let i = 0; i < n; i++) {
      nodes.push(node(`g${i}`, "n8n-nodes-base.gmailTrigger"));
      c[`g${i}`] = main("l0");
    }
    for (let i = 0; i < n; i++) {
      nodes.push(node(`l${i}`, "@n8n/n8n-nodes-langchain.chainLlm"));
      c[`l${i}`] = main(i + 1 < n ? `l${i + 1}` : "r0");
    }
    for (let i = 0; i < n; i++) {
      nodes.push(node(`r${i}`, "n8n-nodes-base.noOp"));
      if (i + 1 < n) c[`r${i}`] = main(`r${i + 1}`);
    }
    return wfText(nodes, c);
  },
  // n authenticated webhooks -> chain of n noOps (probe: 1000 = 207 KB, 22 s)
  hooksChain(n) {
    const nodes: unknown[] = [];
    const c: Record<string, unknown> = {};
    for (let i = 0; i < n; i++) {
      nodes.push(node(`w${i}`, "n8n-nodes-base.webhook", { authentication: "headerAuth" }));
      c[`w${i}`] = main("c0");
    }
    for (let i = 0; i < n; i++) {
      nodes.push(node(`c${i}`, "n8n-nodes-base.noOp"));
      if (i + 1 < n) c[`c${i}`] = main(`c${i + 1}`);
    }
    return wfText(nodes, c);
  },
  // manual trigger -> chain of n Execute Command nodes (probe: 4000 = 493 KB, 12 s)
  execChain(n) {
    const nodes: unknown[] = [node("m", "n8n-nodes-base.manualTrigger")];
    const c: Record<string, unknown> = { m: main("e0") };
    for (let i = 0; i < n; i++) {
      nodes.push(node(`e${i}`, "n8n-nodes-base.executeCommand", { command: "ls" }));
      if (i + 1 < n) c[`e${i}`] = main(`e${i + 1}`);
    }
    return wfText(nodes, c);
  },
  // n webhooks -> chain of n HTTP requests whose host comes from the input (NIV-019 b per trigger)
  hooksHttpChain(n) {
    const nodes: unknown[] = [];
    const c: Record<string, unknown> = {};
    for (let i = 0; i < n; i++) {
      nodes.push(node(`w${i}`, "n8n-nodes-base.webhook", { authentication: "headerAuth" }));
      c[`w${i}`] = main("h0");
    }
    for (let i = 0; i < n; i++) {
      nodes.push(node(`h${i}`, "n8n-nodes-base.httpRequest", { url: "={{ $json.url }}" }));
      if (i + 1 < n) c[`h${i}`] = main(`h${i + 1}`);
    }
    return wfText(nodes, c);
  },
  // n agents, each with 3 tools, all started by one public chat (NIV-015/016/017 per node)
  agents(n) {
    const nodes: unknown[] = [
      node("chat", "@n8n/n8n-nodes-langchain.chatTrigger", { public: true }),
    ];
    const c: Record<string, unknown> = {
      chat: main(...Array.from({ length: n }, (_, i) => `a${i}`)),
    };
    for (let i = 0; i < n; i++) {
      nodes.push(node(`a${i}`, "@n8n/n8n-nodes-langchain.agent"));
      for (let j = 0; j < 3; j++) {
        nodes.push(node(`t${i}_${j}`, "n8n-nodes-base.executeCommandTool", { command: "ls" }));
        c[`t${i}_${j}`] = { ai_tool: [[{ node: `a${i}` }]] };
      }
    }
    return wfText(nodes, c);
  },
};

describe("the probe's graph shapes stay fast", () => {
  // Shapes with no or few findings: the time is the walks. Tens of seconds before (llmChain 400:
  // 46 s, hooksChain 1000: 22 s); the budget is generous so a busy machine does not fail it.
  const cases: [string, number][] = [
    ["llmChain", 400],
    ["hooksChain", 1000],
    ["hooksHttpChain", 600],
  ];
  for (const [shape, n] of cases)
    it(`${shape}(${n})`, () => {
      const text = SHAPES[shape]!(n);
      const doc = n8nDoc(text);
      const t = performance.now();
      const findings = runN8nRules([doc]);
      const ms = performance.now() - t;
      expect(ms, `${shape}(${n}) ${text.length} bytes, ${findings.length} findings`).toBeLessThan(
        5000,
      );
    });

  // Shapes with one finding per node spend most of their time placing evidence lines (model.ts,
  // outside these rules), so the walk itself is timed: one answer per node.
  it("execChain(4000): onlyInternalStarts for every node", () => {
    const wf = n8nWorkflowsOf(n8nDoc(SHAPES.execChain!(4000)))[0]!;
    const t = performance.now();
    expect(wf.nodes.filter((n) => onlyInternalStarts(wf, n))).toHaveLength(4001);
    expect(performance.now() - t).toBeLessThan(1000); // 16 million steps before
  });
  it("agents(1000): tools of every node and whether each node is a tool", () => {
    const wf = n8nWorkflowsOf(n8nDoc(SHAPES.agents!(1000)))[0]!;
    const t = performance.now();
    let tools = 0;
    for (const n of wf.nodes) tools += agentTools(wf, n).length + (isToolOfAny(wf, n) ? 1 : 0);
    expect(tools).toBe(6000);
    expect(performance.now() - t).toBeLessThan(1000);
  });
  it("execChain(4000) and agents(1000), all rules, finish", () => {
    for (const [shape, n] of [
      ["execChain", 4000],
      ["agents", 1000],
    ] as const) {
      const t = performance.now();
      runN8nRules([n8nDoc(SHAPES[shape]!(n))]);
      expect(performance.now() - t, shape).toBeLessThan(15000);
    }
  });

  it("the walks are linear: four times the nodes take far less than sixteen times as long", () => {
    const time = (n: number) => {
      const doc = n8nDoc(SHAPES.llmChain!(n));
      const runs = [0, 1, 2].map(() => {
        const t = performance.now();
        runN8nRules([doc]);
        return performance.now() - t;
      });
      return Math.min(...runs);
    };
    time(100); // warm up
    const small = Math.max(time(150), 5);
    expect(time(600) / small).toBeLessThan(16);
  });
});
