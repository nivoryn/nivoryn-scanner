import {
  neutralizeText,
  redactText,
  scrubValues,
  SEVERITIES,
  SEVERITY_RANK,
  type Finding,
  type RuleCoverage,
  type ScanSummary,
  type Severity,
} from "@nivoryn/shared";
import { mcpServersOf, toPointer, type ParsedDocument } from "./model";
import type { RawFinding, Rule, RuleContext } from "./rule";
import { BUILTIN_RULES } from "./rules";
import { standardsOf } from "./standards";

/** A rule that stopped with an internal error. Its result for these files is unknown. */
export interface RuleFailure {
  ruleId: string;
  ruleName: string;
  /** Display paths of the files the rule could not be evaluated on. */
  files: string[];
  /** The error class only ("TypeError"). The message is never kept: it can quote file content. */
  reason: string;
}

/** A rule that reported more findings in one file than a report lists. */
export interface RuleTruncation {
  ruleId: string;
  ruleName: string;
  file: string;
  /** How many findings were left out (the least severe ones). */
  omitted: number;
}

export interface EngineResult {
  findings: Finding[];
  coverage: RuleCoverage[];
  failures: RuleFailure[];
  truncated: RuleTruncation[];
}

/** Titles are one line and bounded: a rule may quote a multi-line permission rule of any length. */
const MAX_TITLE_CHARS = 200;
function oneLine(text: string): string {
  const flat = text.replace(/\s+/g, " ").trim();
  return flat.length > MAX_TITLE_CHARS ? `${flat.slice(0, MAX_TITLE_CHARS - 1)}…` : flat;
}

/**
 * Upper bound on what one rule may list for one file, so a small hostile file cannot produce a
 * report of any size. The largest count seen in 29,088 public files is 166.
 */
export const MAX_FINDINGS_PER_RULE_AND_FILE = 500;

const ERROR_NAMES = new Set(["TypeError", "RangeError", "ReferenceError", "SyntaxError"]);
const errorName = (e: unknown): string =>
  e instanceof Error && ERROR_NAMES.has(e.name) ? e.name : "Error";

interface Evaluated {
  rule: Rule;
  applicable: ParsedDocument[];
  raw: RawFinding[];
  failed: ParsedDocument[];
  reason?: string;
}

/**
 * Run one rule so that it can never stop the scan. Rules are written not to throw, but they read
 * untrusted files: if one does throw, find the files it cannot handle, evaluate the others together
 * again (rules may compare files with each other) and report the rest as not evaluated.
 */
function evaluateRule(rule: Rule, ctx: RuleContext, applicable: ParsedDocument[]): Evaluated {
  if (applicable.length === 0) return { rule, applicable, raw: [], failed: [] };
  try {
    return { rule, applicable, raw: rule.evaluate({ ...ctx, documents: applicable }), failed: [] };
  } catch (first) {
    const reason = errorName(first);
    const good: ParsedDocument[] = [];
    const bad: ParsedDocument[] = [];
    for (const doc of applicable) {
      try {
        rule.evaluate({ ...ctx, documents: [doc] });
        good.push(doc);
      } catch {
        bad.push(doc);
      }
    }
    // It fails only on the combination, or on every file: nothing of this rule can be trusted.
    if (bad.length === 0 || good.length === 0)
      return { rule, applicable, raw: [], failed: applicable, reason };
    try {
      return {
        rule,
        applicable,
        raw: rule.evaluate({ ...ctx, documents: good }),
        failed: bad,
        reason,
      };
    } catch {
      return { rule, applicable, raw: [], failed: applicable, reason };
    }
  }
}

const fileOf = (r: RawFinding): string => r.evidence[0]?.file ?? "";

/** Rules about what a file holds (a credential, hidden text), not about what a started server does. */
const CONTENT_RULES = new Set(["NIV-011", "NIV-020", "NIV-023"]);

/**
 * Round 4: a server its file marks off ("disabled": true) in a client that has no such key
 * (model.ts, ignoresOffSwitch). The client still starts it, so the finding keeps its severity and
 * says why the off switch does not count and how to turn the server off.
 */
function offServerNotes(documents: ParsedDocument[]): (r: RawFinding) => RawFinding {
  const off = documents
    .flatMap((d) => {
      try {
        return mcpServersOf(d);
      } catch {
        return [];
      }
    })
    .filter((s) => s.offIgnoredNote)
    .map((s) => ({
      file: s.doc.source.displayPath,
      pointer: toPointer(s.path),
      note: s.offIgnoredNote!,
    }));
  if (off.length === 0) return (r) => r;
  const serverOf = (file: string, pointer: string | undefined) =>
    pointer === undefined
      ? undefined
      : off.find(
          (o) => o.file === file && (pointer === o.pointer || pointer.startsWith(`${o.pointer}/`)),
        );
  return (r) => {
    const hit =
      r.evidence.length > 0 ? serverOf(r.evidence[0]!.file, r.evidence[0]!.pointer) : undefined;
    if (!hit || !r.evidence.every((e) => serverOf(e.file, e.pointer) === hit)) return r;
    return { ...r, detail: `${r.detail ? `${r.detail} ` : ""}${hit.note}` };
  };
}

/** Run rules deterministically. Rules are pure functions of the parsed documents. */
export function runRules(ctx: RuleContext, rules: Rule[] = BUILTIN_RULES): EngineResult {
  const findings: Finding[] = [];
  const coverage: RuleCoverage[] = [];
  const failures: RuleFailure[] = [];
  const truncated: RuleTruncation[] = [];
  // Evaluate every rule first: a value one rule identifies as a credential is removed from the
  // output of all rules, whatever they quote (command lines, permission rules, hook commands).
  const evaluated = rules.map((rule) =>
    evaluateRule(
      rule,
      ctx,
      ctx.documents.filter((d) => rule.meta.appliesTo.includes(d.source.kind)),
    ),
  );
  const secrets = [
    ...new Set(evaluated.flatMap((e) => e.raw.flatMap((r) => r.secretValues ?? []))),
  ].sort((a, b) => b.length - a.length);
  // Redact before shortening, so a cut-off credential cannot slip past a pattern.
  const clean = (text: string): string => neutralizeText(redactText(scrubValues(text, secrets)));
  const offNote = offServerNotes(ctx.documents);
  for (const { rule, applicable, raw: found, failed, reason } of evaluated) {
    const raw = CONTENT_RULES.has(rule.meta.id) ? found : found.map(offNote);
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
    let failedDocs = failed;
    let failReason = reason;
    const own: Finding[] = [];
    const standards = standardsOf(rule.meta);
    const cut: RuleTruncation[] = [];
    try {
      const seen = new Set<string>();
      const unique: RawFinding[] = [];
      for (const r of raw) {
        const key = `${r.title}|${r.evidence.map((e) => `${e.file}${e.pointer ?? ""}`).join(",")}`;
        if (seen.has(key)) continue;
        seen.add(key);
        unique.push(r);
      }
      // Bound the list per file before any text is formatted; keep the most severe findings.
      const severityOf = (r: RawFinding): Severity => r.severity ?? rule.meta.defaultSeverity;
      const perFile = new Map<string, RawFinding[]>();
      for (const r of unique) {
        const list = perFile.get(fileOf(r));
        if (list) list.push(r);
        else perFile.set(fileOf(r), [r]);
      }
      const dropped = new Set<RawFinding>();
      for (const [file, list] of perFile) {
        if (list.length <= MAX_FINDINGS_PER_RULE_AND_FILE) continue;
        const ranked = list
          .map((r, i) => ({ r, i }))
          .sort(
            (a, b) => SEVERITY_RANK[severityOf(b.r)] - SEVERITY_RANK[severityOf(a.r)] || a.i - b.i,
          );
        for (const { r } of ranked.slice(MAX_FINDINGS_PER_RULE_AND_FILE)) dropped.add(r);
        cut.push({
          ruleId: rule.meta.id,
          ruleName: rule.meta.name,
          file,
          omitted: list.length - MAX_FINDINGS_PER_RULE_AND_FILE,
        });
      }
      for (const r of unique) {
        if (dropped.has(r)) continue;
        own.push({
          id: "",
          ruleId: rule.meta.id,
          ruleName: rule.meta.name,
          severity: severityOf(r),
          // Titles and details can embed config text (rule strings, paths): redact them like evidence.
          title: oneLine(clean(r.title)),
          description: clean(
            r.detail
              ? `${r.description ?? rule.meta.description} ${r.detail}`
              : (r.description ?? rule.meta.description),
          ),
          risk: rule.meta.risk,
          // Advice written for one finding may quote the configured value: redact it like evidence.
          remediation: r.remediation ? clean(r.remediation) : rule.meta.remediation,
          confidence: r.confidence,
          method: r.method ?? rule.meta.method,
          // File names and JSON pointers (which hold server and node names) come from the
          // repository: shown, never used to open anything, so they are made safe to show too.
          evidence: r.evidence.map((e) => ({
            ...e,
            file: neutralizeText(e.file),
            ...(e.pointer !== undefined ? { pointer: neutralizeText(e.pointer) } : {}),
            snippet: clean(e.snippet),
          })),
          verification: "automated",
          // The server name comes from the file: same cleaning as every other text.
          ...(r.server ? { server: clean(r.server) } : {}),
          ...(standards ? { standards } : {}),
        });
      }
    } catch (e) {
      // A rule returned something that cannot be turned into findings: none of it is reported.
      own.length = 0;
      cut.length = 0;
      failedDocs = applicable;
      failReason = errorName(e);
    }
    findings.push(...own);
    truncated.push(...cut);
    if (failedDocs.length > 0)
      failures.push({
        ruleId: rule.meta.id,
        ruleName: rule.meta.name,
        files: [...new Set(failedDocs.map((d) => d.source.displayPath))],
        reason: failReason ?? "Error",
      });
    coverage.push({
      ruleId: rule.meta.id,
      ruleName: rule.meta.name,
      status: "evaluated",
      sourcesEvaluated: applicable.length - failedDocs.length,
      findings: own.length,
      ...(failedDocs.length > 0 ? { failedSources: failedDocs.length } : {}),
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
  return { findings, coverage, failures, truncated };
}

export function summarize(findings: Finding[]): ScanSummary {
  const counts = Object.fromEntries(SEVERITIES.map((s) => [s, 0])) as Record<Severity, number>;
  for (const f of findings) if (f.verification !== "false_positive") counts[f.severity]++;
  const highestSeverity = SEVERITIES.find((s) => counts[s] > 0) ?? null;
  return { counts, total: Object.values(counts).reduce((a, b) => a + b, 0), highestSeverity };
}
