import {
  findingFingerprint,
  isProjectPath,
  primaryEvidence,
  type BaselineState,
  type Finding,
  type RuleMetadata,
  type ScanResult,
  type Severity,
} from "@nivoryn/shared";

/** Kept here so imports from @nivoryn/report-engine written for 0.1.3 keep working. */
export { isProjectPath };

/**
 * SARIF 2.1.0 export, for GitHub code scanning (Security tab, pull request annotations) and any
 * other SARIF consumer. Only findings located in files inside the scanned project are emitted as
 * results: user-level files (~/.claude, Claude Desktop) have no place in a repository, so they are
 * counted in a tool notification instead of being silently dropped.
 */

const LEVEL: Record<Severity, "error" | "warning" | "note"> = {
  CRITICAL: "error",
  HIGH: "error",
  MEDIUM: "warning",
  LOW: "note",
  INFO: "note",
};

/** GitHub maps this to critical (>= 9.0), high (7.0-8.9), medium (4.0-6.9) and low (0.1-3.9). */
const SECURITY_SEVERITY: Record<Severity, string> = {
  CRITICAL: "9.5",
  HIGH: "8.0",
  MEDIUM: "5.5",
  LOW: "3.0",
  INFO: "1.0",
};

const DOCS = "https://getnivoryn.com/docs";

function ruleDescriptor(meta: RuleMetadata) {
  return {
    id: meta.id,
    name: meta.name,
    shortDescription: { text: meta.name },
    fullDescription: { text: meta.description },
    help: {
      text: `Risk: ${meta.risk}\n\nFix: ${meta.remediation}`,
      markdown: `**Risk:** ${meta.risk}\n\n**Fix:** ${meta.remediation}\n\n[Rule documentation](${DOCS}#${meta.id})`,
    },
    helpUri: `${DOCS}#${meta.id}`,
    defaultConfiguration: { level: LEVEL[meta.defaultSeverity] },
    properties: {
      tags: ["security", "ai-agent"],
      "security-severity": SECURITY_SEVERITY[meta.defaultSeverity],
      precision: meta.method === "heuristic" ? "medium" : "high",
    },
  };
}

function result(f: Finding, ruleIndex: number, withBaseline: boolean) {
  // Only called for findings with evidence in a project file, so this is that evidence.
  const ev = primaryEvidence(f)!;
  return {
    ruleId: f.ruleId,
    ruleIndex,
    level: LEVEL[f.severity],
    // Only when a baseline was applied, so output without --baseline is unchanged from 0.1.3.
    // Never "absent": GitHub would raise a fixed finding as an alert. A finding the baseline did
    // not classify counts as new (fail closed).
    ...(withBaseline ? { baselineState: (f.baselineState ?? "new") satisfies BaselineState } : {}),
    message: { text: `${f.title}\n\nFix: ${f.remediation}` },
    locations: [
      {
        physicalLocation: {
          artifactLocation: { uri: ev.file, uriBaseId: "%SRCROOT%" },
          region: { startLine: ev.line ?? 1 },
        },
      },
    ],
    partialFingerprints: {
      "nivoryn/v1": findingFingerprint(f),
    },
    properties: {
      severity: f.severity,
      "security-severity": SECURITY_SEVERITY[f.severity],
      confidence: f.confidence,
      method: f.method,
    },
  };
}

export function renderSarif(scan: ScanResult, rules: RuleMetadata[]): string {
  const ruleIndex = new Map(rules.map((r, i) => [r.id, i]));
  const findings = scan.findings.filter((f) => f.ruleId !== "NIV-000");
  const inProject = findings.filter(
    (f) => ruleIndex.has(f.ruleId) && f.evidence.some((e) => isProjectPath(e.file)),
  );
  const outside = findings.length - inProject.length;

  const notifications: { level: "warning" | "note"; message: { text: string } }[] = [];
  for (const s of scan.sources.filter((src) => src.status !== "parsed")) {
    notifications.push({
      level: "warning",
      message: {
        text: `${s.displayPath} could not be evaluated (${s.detail ?? s.status}). Treat it as unreviewed, not as safe.`,
      },
    });
  }
  if (outside > 0) {
    notifications.push({
      level: "note",
      message: {
        text: `${outside} finding(s) in files outside the project (user-level configuration) are not included here. Run \`nivoryn scan\` locally to see them.`,
      },
    });
  }

  const sarif = {
    $schema: "https://json.schemastore.org/sarif-2.1.0.json",
    version: "2.1.0",
    runs: [
      {
        tool: {
          driver: {
            name: "nivoryn",
            version: scan.tool.version,
            semanticVersion: scan.tool.version,
            informationUri: "https://getnivoryn.com",
            rules: rules.map(ruleDescriptor),
          },
        },
        invocations: [
          {
            executionSuccessful: true,
            toolExecutionNotifications: notifications,
          },
        ],
        results: inProject.map((f) => result(f, ruleIndex.get(f.ruleId)!, !!scan.baseline)),
        properties: {
          assessmentId: scan.assessmentId,
          complete: scan.complete,
          notChecked: scan.notChecked,
        },
      },
    ],
  };
  return JSON.stringify(sarif, null, 2) + "\n";
}
