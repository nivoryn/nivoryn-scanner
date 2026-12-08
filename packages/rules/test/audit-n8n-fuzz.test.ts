import { describe, expect, it } from "vitest";
import { readdirSync, readFileSync, statSync } from "node:fs";
import { join, relative } from "node:path";
import { N8N_RULE_FUNCTIONS, n8nDoc } from "./audit-n8n-helpers";

/**
 * Audit R1 (scanner-robustness probe 01, tool fuzz-exh.mjs): single-point type mutation. Every n8n
 * workflow fixture is taken apart and one value at a time is replaced with a value of the wrong type
 * (object, array, number, boolean, null, an expression). Every parameter the n8n rules read is also
 * planted on every node with each wrong value. The rule functions themselves (not the engine) must
 * never throw. The cases are a fixed, seeded selection so a failure always reproduces.
 */

const ROOT = join(__dirname, "../../../tests/fixtures");

function workflowFixtures(): { path: string; data: unknown }[] {
  const out: { path: string; data: unknown }[] = [];
  const walk = (dir: string) => {
    for (const e of readdirSync(dir)) {
      const p = join(dir, e);
      if (statSync(p).isDirectory()) walk(p);
      else if (p.endsWith(".json") && /[/\\]workflows[/\\]/.test(p)) {
        try {
          out.push({ path: relative(ROOT, p), data: JSON.parse(readFileSync(p, "utf8")) });
        } catch {
          /* JSON with comments: not a seed */
        }
      }
    }
  };
  walk(ROOT);
  return out.sort((a, b) => a.path.localeCompare(b.path));
}

const WRONG: unknown[] = [
  null,
  0,
  -1,
  1e300,
  true,
  false,
  "",
  "x",
  "=",
  "={{ $json.x }}",
  "={{ $fromAI('to') }}",
  [],
  {},
  [{}],
  [[]],
  [null],
  { a: {} },
  ["a", {}],
  { toString: "x", valueOf: {} },
  { node: {} },
  { main: {} },
];

/** Every parameter name the n8n rules read, at the top of a node's parameters. */
const READ_KEYS = [
  "operation",
  "resource",
  "method",
  "requestMethod",
  "responseType",
  "authentication",
  "public",
  "url",
  "endpointUrl",
  "sseEndpoint",
  "query",
  "language",
  "jsCode",
  "pythonCode",
  "code",
  "functionCode",
  "toolName",
  "include",
  "includeTools",
  "workflowInputs",
  "name",
  "approvalOptions",
  "conditions",
  "options",
  "allowUnauthorizedCerts",
  "headerParameters",
  "sendTo",
  "toEmail",
  "chatId",
];
/** Node-level fields (beside parameters). */
const NODE_KEYS = [
  "name",
  "type",
  "parameters",
  "disabled",
  "typeVersion",
  "onError",
  "continueOnFail",
  "credentials",
];

/** Small deterministic PRNG (mulberry32): the same cases on every run. */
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

type Path = (string | number)[];
function allPaths(v: unknown, p: Path = [], out: Path[] = []): Path[] {
  out.push(p);
  if (v && typeof v === "object")
    for (const k of Object.keys(v))
      allPaths((v as Record<string, unknown>)[k], [...p, Array.isArray(v) ? Number(k) : k], out);
  return out;
}
function setAt(root: unknown, p: Path, value: unknown): unknown {
  if (p.length === 0) return value;
  let o = root as Record<string | number, unknown>;
  for (const seg of p.slice(0, -1)) o = o[seg] as Record<string | number, unknown>;
  o[p[p.length - 1]!] = value;
  return root;
}

interface Case {
  label: string;
  text: string;
}

function cases(): Case[] {
  const seeds = workflowFixtures();
  const out: Case[] = [];
  const rand = rng(20261207);
  const pick = <T>(xs: T[]): T => xs[Math.floor(rand() * xs.length)]!;
  // 1. Random single-point mutations of the fixtures.
  for (let i = 0; i < 2500; i++) {
    const seed = pick(seeds);
    const path = pick(allPaths(seed.data));
    const value = pick(WRONG);
    const text = JSON.stringify(setAt(structuredClone(seed.data), path, structuredClone(value)));
    if (text === undefined || (!text.startsWith("{") && !text.startsWith("["))) continue;
    out.push({ label: `${seed.path} @ /${path.join("/")} = ${JSON.stringify(value)}`, text });
  }
  // 2. Every read parameter and node field, on every node of every fixture, with each wrong value
  // (one value per node chosen in turn, so the count stays a few thousand).
  let turn = 0;
  for (const seed of seeds) {
    const nodesOf = (d: unknown): unknown[] =>
      Array.isArray(d) ? d.flatMap(nodesOf) : ((d as { nodes?: unknown[] })?.nodes ?? []);
    const count = nodesOf(seed.data).length;
    for (let n = 0; n < count; n++) {
      for (const key of [...READ_KEYS.map((k) => `parameters.${k}`), ...NODE_KEYS]) {
        const value = WRONG[turn++ % WRONG.length];
        const data = structuredClone(seed.data);
        const node = nodesOf(data)[n] as Record<string, unknown>;
        if (!node || typeof node !== "object") continue;
        if (key.startsWith("parameters.")) {
          if (!node.parameters || typeof node.parameters !== "object") node.parameters = {};
          (node.parameters as Record<string, unknown>)[key.slice(11)] = structuredClone(value);
        } else node[key] = structuredClone(value);
        out.push({
          label: `${seed.path} node ${n} ${key} = ${JSON.stringify(value)}`,
          text: JSON.stringify(data),
        });
      }
    }
  }
  return out;
}

describe("type-mutation fuzz of the n8n rules", () => {
  it("no rule function throws on a wrong-typed value anywhere", () => {
    const all = cases();
    expect(all.length).toBeGreaterThan(2000);
    const failures: string[] = [];
    const t0 = Date.now();
    for (const c of all) {
      const doc = n8nDoc(c.text);
      for (const [rule, f] of Object.entries(N8N_RULE_FUNCTIONS)) {
        try {
          f([doc]);
        } catch (e) {
          failures.push(`${rule}: ${(e as Error).message} <- ${c.label}`);
        }
      }
    }
    expect(failures.slice(0, 10)).toEqual([]);
    // A few seconds on a laptop; the bound only catches a runaway, not a slow machine.
    expect(Date.now() - t0).toBeLessThan(60_000);
  });
});
