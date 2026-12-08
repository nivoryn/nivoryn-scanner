import { describe, expect, it } from "vitest";
import { renderSarif } from "@nivoryn/report-engine";
import { BUILTIN_RULES } from "@nivoryn/rules";
import { findRule, runCli } from "../src/cli";

async function run(args: string[]) {
  let stdout = "";
  let stderr = "";
  const code = await runCli(args, { stdout: (s) => (stdout += s), stderr: (s) => (stderr += s) });
  return { code, stdout, stderr };
}

describe("nivoryn explain", () => {
  it.each(["NIV-010", "niv-010", "NIV-10", "niv10", "10", " 010 "])(
    "finds NIV-010 from %j",
    (id) => {
      expect(findRule(id)?.meta.id).toBe("NIV-010");
    },
  );

  it.each(["NIV-000", "NIV-999", "", "abc", "NIV-01a", "1e1", "-10"])("rejects %j", (id) => {
    expect(findRule(id)).toBeUndefined();
  });

  it("explains a rule with its labels", async () => {
    const r = await run(["explain", "NIV-011"]);
    expect(r.code).toBe(0);
    expect(r.stdout).toContain("NIV-011  Potentially exposed secrets");
    expect(r.stdout).toContain("How to fix it");
    expect(r.stdout).toContain("CWE-798 Use of Hard-coded Credentials");
    expect(r.stdout).toContain("LLM02:2026 Sensitive Information Disclosure");
    expect(r.stdout).toContain("https://getnivoryn.com/docs#NIV-011");
    for (const line of r.stdout.split("\n")) expect(line.length).toBeLessThanOrEqual(80);
  });

  it("explains every built-in rule", async () => {
    for (const rule of BUILTIN_RULES) {
      const r = await run(["explain", rule.meta.id]);
      expect(r.code, rule.meta.id).toBe(0);
      expect(r.stdout).toContain(rule.meta.name);
      for (const line of r.stdout.split("\n"))
        if (!line.startsWith("  http")) expect(line.length, rule.meta.id).toBeLessThanOrEqual(80);
    }
  });

  it("prints JSON with --json", async () => {
    const r = await run(["explain", "16", "--json"]);
    expect(r.code).toBe(0);
    const meta = JSON.parse(r.stdout) as { id: string; standards: { cwe: string[] } };
    expect(meta.id).toBe("NIV-016");
    expect(meta.standards.cwe).toContain("CWE-306");
  });

  it("fails with exit code 2 on an unknown rule and does not echo control characters", async () => {
    const r = await run(["explain", "NIV-\u001b[31m999"]);
    expect(r.code).toBe(2);
    expect(r.stdout).toBe("");
    expect(r.stderr).toContain("unknown rule");
    expect(r.stderr).not.toContain("\u001b");
  });

  it("rules --json includes the labels", async () => {
    const r = await run(["rules", "--json"]);
    const rules = JSON.parse(r.stdout) as { id: string; standards?: unknown }[];
    for (const meta of rules) expect(meta.standards, meta.id).toBeDefined();
  });
});

describe("SARIF CWE tags", () => {
  it("tags each rule the way GitHub code scanning reads CWE labels", () => {
    const scan = {
      schemaVersion: "1.0",
      tool: { name: "nivoryn" as const, version: "0.0.0" },
      assessmentId: "a",
      createdAt: "2026-12-08T00:00:00Z",
      project: { name: "p", root: "." },
      scope: { includeUserConfig: false, supportedSources: [] },
      complete: true,
      sources: [],
      findings: [],
      coverage: [],
      summary: {
        counts: { CRITICAL: 0, HIGH: 0, MEDIUM: 0, LOW: 0, INFO: 0 },
        total: 0,
        highestSeverity: null,
      },
      notChecked: [],
      limitations: [],
    };
    const sarif = JSON.parse(
      renderSarif(
        scan,
        BUILTIN_RULES.map((r) => r.meta),
      ),
    ) as {
      runs: { tool: { driver: { rules: { id: string; properties: { tags: string[] } }[] } } }[];
    };
    const rules = sarif.runs[0]!.tool.driver.rules;
    const tags = (id: string) => rules.find((r) => r.id === id)!.properties.tags;
    expect(tags("NIV-011")).toContain("external/cwe/cwe-798");
    expect(tags("NIV-015")).toContain("external/cwe/cwe-078");
    expect(tags("NIV-001")).toContain("external/owasp/llm03:2026");
    expect(tags("NIV-001")).toContain("security");
  });
});
