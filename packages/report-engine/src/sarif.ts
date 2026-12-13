import {
  findingFingerprint,
  isProjectPath,
  neutralizeText,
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

/**
 * CodeQL's tag convention ("external/cwe/cwe-079"), which GitHub code scanning shows as CWE labels
 * and lets users filter by, plus the OWASP IDs ("external/owasp/llm03:2026").
 */
export function standardTags(meta: Pick<RuleMetadata, "standards">): string[] {
  const s = meta.standards;
  if (!s) return [];
  return [
    ...s.cwe.map((c) => `external/cwe/cwe-${c.replace(/^CWE-/, "").padStart(3, "0")}`),
    ...s.owasp.map((o) => `external/owasp/${o.toLowerCase()}`),
  ];
}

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
      tags: ["security", "ai-agent", ...standardTags(meta)],
      "security-severity": SECURITY_SEVERITY[meta.defaultSeverity],
      precision: meta.method === "heuristic" ? "medium" : "high",
    },
  };
}

/**
 * SARIF 2.1.0 (3.11.6): a plain-text message may embed links as [text](target), and literal "[",
 * "]" and "\\" must be escaped. File names and finding titles come from the scanned repository, so
 * escape them: an alert must not carry a link the repository author chose.
 */
export function sarifText(text: string): string {
  return text.replace(/[\\[\]]/g, (c) => `\\${c}`);
}

/** A relative path as a URI reference: each segment percent-encoded ("#", "%", spaces). */
export function sarifUri(path: string): string {
  return path.split("/").map(encodeURIComponent).join("/");
}

/**
 * Finding evidence names its file with invisible characters shown as <U+XXXX> markers; a SARIF
 * location must name the real file. Each project source's real path, by its shown form (a shown
 * form two files share is left out: the location then keeps the shown form).
 */
function realPaths(scan: ScanResult): Map<string, string> {
  const map = new Map<string, string>();
  const shared = new Set<string>();
  for (const s of scan.sources) {
    if (!isProjectPath(s.displayPath)) continue;
    const shown = neutralizeText(s.displayPath);
    if (shown === s.displayPath) continue;
    if (map.has(shown) && map.get(shown) !== s.displayPath) shared.add(shown);
    map.set(shown, s.displayPath);
  }
  for (const k of shared) map.delete(k);
  return map;
}

function result(f: Finding, ruleIndex: number, withBaseline: boolean, real: Map<string, string>) {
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
    message: { text: sarifText(`${f.title}\n\nFix: ${f.remediation}`) },
    locations: [
      {
        physicalLocation: {
          artifactLocation: { uri: sarifUri(real.get(ev.file) ?? ev.file), uriBaseId: "%SRCROOT%" },
          region: { startLine: ev.line ?? 1 },
        },
      },
    ],
    // SARIF 2.1.0 (3.27.23): an accepted risk is a suppressed result, with the reason as the
    // justification. "external": the decision is kept outside the source file (.nivoryn-ignore.json).
    ...(f.acceptance
      ? {
          suppressions: [
            {
              kind: "external",
              status: "accepted",
              justification: sarifText(
                `${f.acceptance.reason} (expires ${f.acceptance.expires}${f.acceptance.acceptedBy ? `, accepted by ${f.acceptance.acceptedBy}` : ""})`,
              ),
            },
          ],
        }
      : {}),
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
  const findings = [...scan.findings, ...(scan.accepted ?? [])].filter(
    (f) => f.ruleId !== "NIV-000",
  );
  const inProject = findings.filter(
    (f) => ruleIndex.has(f.ruleId) && f.evidence.some((e) => isProjectPath(e.file)),
  );
  const outside = findings.length - inProject.length;
  const real = realPaths(scan);

  const notifications: { level: "warning" | "note"; message: { text: string } }[] = [];
  for (const s of scan.sources.filter((src) => src.status !== "parsed")) {
    notifications.push({
      level: "warning",
      message: {
        text: sarifText(
          `${s.displayPath} could not be evaluated (${s.detail ?? s.status}). Treat it as unreviewed, not as safe.`,
        ),
      },
    });
  }
  for (const w of scan.ignore?.warnings ?? [])
    notifications.push({ level: "warning", message: { text: sarifText(`Ignore file: ${w}`) } });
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
        results: inProject.map((f) => result(f, ruleIndex.get(f.ruleId)!, !!scan.baseline, real)),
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
