import {
  redactText,
  scrubValues,
  SEVERITIES,
  SEVERITY_RANK,
  type Finding,
  type RuleCoverage,
  type ScanSummary,
  type Severity,
} from "@nivoryn/shared";
import type { RawFinding, Rule, RuleContext } from "./rule";
import { BUILTIN_RULES } from "./rules";

export interface EngineResult {
  findings: Finding[];
  coverage: RuleCoverage[];
}

/** Titles are one line and bounded: a rule may quote a multi-line permission rule of any length. */
const MAX_TITLE_CHARS = 200;
function oneLine(text: string): string {
  const flat = text.replace(/\s+/g, " ").trim();
  return flat.length > MAX_TITLE_CHARS ? `${flat.slice(0, MAX_TITLE_CHARS - 1)}…` : flat;
}

/** Run rules deterministically. Rules are pure functions of the parsed documents. */
export function runRules(ctx: RuleContext, rules: Rule[] = BUILTIN_RULES): EngineResult {
  const findings: Finding[] = [];
  const coverage: RuleCoverage[] = [];
  // Evaluate every rule first: a value one rule identifies as a credential is removed from the
  // output of all rules, whatever they quote (command lines, permission rules, hook commands).
  const evaluated = rules.map((rule) => {
    const applicable = ctx.documents.filter((d) => rule.meta.appliesTo.includes(d.source.kind));
    const raw: RawFinding[] = applicable.length
      ? rule.evaluate({ ...ctx, documents: applicable })
      : [];
    return { rule, applicable, raw };
  });
  const secrets = [
    ...new Set(evaluated.flatMap((e) => e.raw.flatMap((r) => r.secretValues ?? []))),
  ].sort((a, b) => b.length - a.length);
  // Redact before shortening, so a cut-off credential cannot slip past a pattern.
  const clean = (text: string): string => redactText(scrubValues(text, secrets));
  for (const { rule, applicable, raw } of evaluated) {
    if (applicable.length === 0) {
      coverage.push({
        ruleId: rule.meta.id,
        ruleName: rule.meta.name,
        status: "not_applicable",
        sourcesEvaluated: 0,
        findings: 0,
      });
      continue;
    }
    const seen = new Set<string>();
    let count = 0;
    for (const r of raw) {
      const key = `${r.title}|${r.evidence.map((e) => `${e.file}${e.pointer ?? ""}`).join(",")}`;
      if (seen.has(key)) continue;
      seen.add(key);
      count++;
      findings.push({
        id: "",
        ruleId: rule.meta.id,
        ruleName: rule.meta.name,
        severity: r.severity ?? rule.meta.defaultSeverity,
        // Titles and details can embed config text (rule strings, paths): redact them like evidence.
        title: oneLine(clean(r.title)),
        description: clean(
          r.detail ? `${rule.meta.description} ${r.detail}` : rule.meta.description,
        ),
        risk: rule.meta.risk,
        remediation: rule.meta.remediation,
        confidence: r.confidence,
        method: r.method ?? rule.meta.method,
        evidence: r.evidence.map((e) => ({ ...e, snippet: clean(e.snippet) })),
        verification: "automated",
        ...(r.server ? { server: r.server } : {}),
      });
    }
    coverage.push({
      ruleId: rule.meta.id,
      ruleName: rule.meta.name,
      status: "evaluated",
      sourcesEvaluated: applicable.length,
      findings: count,
    });
  }
  findings.sort(
    (a, b) =>
      SEVERITY_RANK[b.severity] - SEVERITY_RANK[a.severity] ||
      a.ruleId.localeCompare(b.ruleId) ||
      (a.evidence[0]?.file ?? "").localeCompare(b.evidence[0]?.file ?? "") ||
      (a.evidence[0]?.line ?? 0) - (b.evidence[0]?.line ?? 0),
  );
  findings.forEach((f, i) => (f.id = `F-${String(i + 1).padStart(3, "0")}`));
  return { findings, coverage };
}

export function summarize(findings: Finding[]): ScanSummary {
  const counts = Object.fromEntries(SEVERITIES.map((s) => [s, 0])) as Record<Severity, number>;
  for (const f of findings) if (f.verification !== "false_positive") counts[f.severity]++;
  const highestSeverity = SEVERITIES.find((s) => counts[s] > 0) ?? null;
  return { counts, total: Object.values(counts).reduce((a, b) => a + b, 0), highestSeverity };
}
