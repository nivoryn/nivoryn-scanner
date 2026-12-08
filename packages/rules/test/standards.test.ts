import { describe, expect, it } from "vitest";
import { findingSchema } from "@nivoryn/shared";
import {
  BUILTIN_RULES,
  CWE_TITLES,
  OWASP_TITLES,
  RULE_STANDARDS,
  runRules,
  type ParsedDocument,
} from "../src";

describe("CWE and OWASP labels", () => {
  it("every built-in rule has at least one CWE and one OWASP label", () => {
    for (const r of BUILTIN_RULES) {
      expect(r.meta.standards, r.meta.id).toBeDefined();
      expect(r.meta.standards!.cwe.length, r.meta.id).toBeGreaterThan(0);
      expect(r.meta.standards!.owasp.length, r.meta.id).toBeGreaterThan(0);
    }
  });

  it("the table has no entry for a rule that does not exist", () => {
    const ids = new Set(BUILTIN_RULES.map((r) => r.meta.id));
    for (const id of Object.keys(RULE_STANDARDS)) expect(ids.has(id), id).toBe(true);
  });

  it("every label is well formed and has a title", () => {
    for (const [id, s] of Object.entries(RULE_STANDARDS)) {
      for (const c of s.cwe) {
        expect(c, id).toMatch(/^CWE-\d{1,5}$/);
        expect(CWE_TITLES[c], `${id} ${c}`).toBeDefined();
      }
      for (const o of s.owasp) {
        expect(o, id).toMatch(/^(?:LLM(?:0[1-9]|10):2026|ASI0[1-7])$/);
        expect(OWASP_TITLES[o], `${id} ${o}`).toBeDefined();
      }
      expect(new Set(s.cwe).size).toBe(s.cwe.length);
      expect(new Set(s.owasp).size).toBe(s.owasp.length);
    }
  });

  it("findings carry their rule's labels and still match the report schema", () => {
    const text = JSON.stringify({ permissions: { allow: ["Bash(*)"] } });
    const doc: ParsedDocument = {
      source: {
        displayPath: ".claude/settings.json",
        kind: "claude-code-settings",
        label: "t",
        scope: "project",
      },
      data: JSON.parse(text) as unknown,
      text,
    };
    const { findings } = runRules({ documents: [doc], includeUserConfig: false });
    expect(findings.length).toBeGreaterThan(0);
    for (const f of findings) {
      if (f.ruleId === "NIV-000") continue;
      expect(f.standards, f.ruleId).toEqual(RULE_STANDARDS[f.ruleId]);
      expect(findingSchema.safeParse(f).success, f.ruleId).toBe(true);
    }
  });

  it("the report schema rejects a label that is not an ID", () => {
    const base = {
      id: "F-001",
      ruleId: "NIV-001",
      ruleName: "x",
      severity: "HIGH",
      title: "t",
      description: "d",
      risk: "r",
      remediation: "m",
      confidence: "high",
      method: "static",
      evidence: [],
      verification: "automated",
    };
    expect(findingSchema.safeParse(base).success).toBe(true);
    expect(
      findingSchema.safeParse({ ...base, standards: { cwe: ["CWE-78"], owasp: ["ASI02"] } })
        .success,
    ).toBe(true);
    for (const bad of [
      { cwe: ["<script>"], owasp: [] },
      { cwe: [], owasp: ["javascript:alert(1)"] },
      { cwe: ["CWE-78 extra"], owasp: [] },
    ])
      expect(findingSchema.safeParse({ ...base, standards: bad }).success).toBe(false);
  });
});
