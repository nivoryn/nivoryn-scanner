import type { Finding, ReviewAnnotations, ScanResult, Severity } from "@nivoryn/shared";
import { summarize } from "@nivoryn/rules";

export interface ReportModel {
  scan: ScanResult;
  review?: ReviewAnnotations;
  findings: Finding[];
  diagnostics: Finding[];
  /** Findings accepted as known risks by an ignore file (not counted in `counts`). */
  accepted: Finding[];
  counts: Record<Severity, number>;
  total: number;
  reviewed: boolean;
}

/** Merge optional human review annotations onto an automated scan. Never mutates the input. */
export function buildReportModel(scan: ScanResult, review?: ReviewAnnotations): ReportModel {
  const all = scan.findings.map((f) => {
    const ann = review?.findings?.[f.id];
    if (!ann) return { ...f };
    return {
      ...f,
      severity: ann.severity ?? f.severity,
      verification: ann.verification ?? f.verification,
      ...(ann.note ? { reviewerNote: ann.note } : {}),
    };
  });
  const findings = all.filter((f) => f.ruleId !== "NIV-000");
  const diagnostics = all.filter((f) => f.ruleId === "NIV-000");
  const { counts, total } = summarize(findings);
  const accepted = (scan.accepted ?? []).map((f) => ({ ...f }));
  return {
    scan,
    review,
    findings,
    diagnostics,
    accepted,
    counts,
    total,
    reviewed: Boolean(review),
  };
}

export function executiveSummary(model: ReportModel): string[] {
  if (model.review?.executiveSummary) return model.review.executiveSummary.split(/\n{2,}/);
  const { scan, counts, total, findings } = model;
  const parsed = scan.sources.filter((s) => s.status === "parsed").length;
  const paras: string[] = [];
  if (scan.sources.length === 0) {
    paras.push(
      "No supported agent configuration files were found in the scanned scope. Nothing was evaluated, so no conclusion about this project's agent permissions can be drawn.",
    );
    return paras;
  }
  const parts = (["CRITICAL", "HIGH", "MEDIUM", "LOW", "INFO"] as const)
    .filter((s) => counts[s] > 0)
    .map((s) => `${counts[s]} ${s}`);
  paras.push(
    `NIVORYN evaluated ${parsed} of ${scan.sources.length} discovered configuration file${scan.sources.length === 1 ? "" : "s"} for project "${scan.project.name}" and recorded ${total} finding${total === 1 ? "" : "s"}${parts.length ? ` (${parts.join(", ")})` : ""}.`,
  );
  if (total === 0) {
    paras.push(
      "No supported rule matched. This is not evidence that the agent is secure: it means none of the specific risky patterns NIVORYN checks for were found in the files listed under Scope.",
    );
  } else {
    const top = [
      ...new Set(
        findings
          .filter((f) => f.severity === "CRITICAL" || f.severity === "HIGH")
          .map((f) => f.ruleName),
      ),
    ].slice(0, 4);
    if (top.length)
      paras.push(
        `The most significant issues relate to: ${top.join("; ")}. These should be addressed before the agent is given access to production systems or client data.`,
      );
  }
  if (model.accepted.length > 0) {
    const n = model.accepted.length;
    paras.push(
      `${n} further finding${n === 1 ? " was" : "s were"} accepted as ${n === 1 ? "a known risk" : "known risks"}, each with a recorded reason and expiry date, and ${n === 1 ? "is" : "are"} listed under Accepted risks.`,
    );
  }
  if (!scan.complete) {
    paras.push(
      "The scan is INCOMPLETE: one or more configuration files could not be evaluated. Their contents are unknown and must not be assumed safe.",
    );
  }
  const verified = findings.filter((f) => f.verification === "manually_verified").length;
  paras.push(
    verified > 0
      ? `${verified} finding${verified === 1 ? " has" : "s have"} been manually verified by a reviewer; the remainder are automated detections.`
      : "All findings are automated detections and have not been manually verified.",
  );
  return paras;
}
