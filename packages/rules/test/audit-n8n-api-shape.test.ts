import { describe, expect, it } from "vitest";
import { readFileSync } from "node:fs";
import { join } from "node:path";
import { isN8nWorkflowData, n8nWorkflowsOf } from "../src/n8n";
import { n8nCommandExecution } from "../src/rules/n8n";
import { n8nDoc } from "./audit-n8n-helpers";

/**
 * Audit scanner-evasion E04 (probe 04, the n8nWorkflowsOf part): the n8n REST API and backups wrap
 * workflows in "data" ({ data: [workflow, ...] }, or { data: workflow } for one). Such a file was
 * not read at all. The file-name skip list and nested folders of the same probe are the scanner's
 * discovery (not here).
 */

const FIXTURES = join(__dirname, "../../../tests/fixtures/audit/n8n");
const text = readFileSync(join(FIXTURES, "api-shape/workflows/all.json"), "utf8");
const workflow = (JSON.parse(text) as { data: unknown[] }).data[0];

describe("workflows wrapped in data", () => {
  it("the probe file { data: [workflow] } is evaluated, with pointers into data", () => {
    const doc = n8nDoc(text);
    expect(isN8nWorkflowData(doc.data)).toBe(true);
    const f = n8nCommandExecution([doc]);
    expect(f.map((x) => [x.title, x.severity])).toEqual([
      ['AI agent can run shell commands through n8n Execute Command node "Shell"', "CRITICAL"],
    ]);
    expect(f[0]!.evidence[0]!.pointer).toMatch(/^\/data\/0\/nodes\/\d+\/type$/);
  });

  it("{ data: workflow } and a bare array of workflows", () => {
    const one = n8nDoc(JSON.stringify({ data: workflow }));
    expect(n8nWorkflowsOf(one)).toHaveLength(1);
    expect(n8nCommandExecution([one])[0]!.evidence[0]!.pointer).toMatch(/^\/data\/nodes\//);
    const arr = n8nDoc(JSON.stringify([workflow, workflow]));
    expect(n8nWorkflowsOf(arr)).toHaveLength(2);
    expect(n8nCommandExecution([arr])).toHaveLength(2);
  });

  it("several workflows in data, with non-workflow items skipped", () => {
    const doc = n8nDoc(
      JSON.stringify({ data: [{ id: 1 }, workflow, "x", workflow], nextCursor: null }),
    );
    expect(n8nWorkflowsOf(doc).map((w) => w.path)).toEqual([
      ["data", 1],
      ["data", 3],
    ]);
  });

  it("negative: a data key that holds no workflow is not n8n data", () => {
    for (const v of [
      { data: [] },
      { data: [{ nodes: [{ type: "custom.node" }] }] },
      { data: { name: "x", nodes: "none" } },
      { data: null },
      { items: [workflow] },
    ])
      expect(isN8nWorkflowData(v), JSON.stringify(v)).toBe(false);
  });

  it("negative: a workflow that has its own data key is read as itself, not unwrapped", () => {
    const own = { ...(workflow as object), data: [workflow] };
    const doc = n8nDoc(JSON.stringify(own));
    expect(n8nWorkflowsOf(doc).map((w) => w.path)).toEqual([[]]);
  });
});
