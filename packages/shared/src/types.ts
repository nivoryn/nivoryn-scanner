/**
 * Core domain types shared by the scanner, rule engine, report engine and web app.
 * These types define the public JSON report contract (see REPORT_SCHEMA_VERSION).
 */

export const SEVERITIES = ["CRITICAL", "HIGH", "MEDIUM", "LOW", "INFO"] as const;
export type Severity = (typeof SEVERITIES)[number];

export const SEVERITY_RANK: Record<Severity, number> = {
  CRITICAL: 4,
  HIGH: 3,
  MEDIUM: 2,
  LOW: 1,
  INFO: 0,
};

/** How a rule reaches its conclusion. */
export type DetectionMethod = "static" | "heuristic" | "manual_review";

/** How confident the rule is that the finding is a true positive. */
export type Confidence = "high" | "medium" | "low";

/**
 * Verification state of a finding.
 * - automated: produced by the scanner, not reviewed by a human.
 * - manually_verified: confirmed by a NIVORYN reviewer.
 * - false_positive: reviewed and dismissed (kept for traceability).
 * - unverified_recommendation: advice that was not verified against the live system.
 */
export type VerificationStatus =
  "automated" | "manually_verified" | "false_positive" | "unverified_recommendation";

export type SourceKind =
  | "claude-code-settings"
  | "claude-code-mcp"
  | "claude-code-user"
  | "claude-code-agent"
  | "claude-desktop"
  | "generic-mcp"
  | "n8n-workflow"
  /** Gemini CLI settings.json (MCP servers plus tool pre-approvals). */
  | "gemini-settings"
  /** OpenAI Codex CLI config.toml. */
  | "codex-config"
  /** VS Code settings.json (agent auto-approval settings). */
  | "vscode-settings"
  /** Instruction and rules files an agent loads by itself (AGENTS.md, CLAUDE.md, .cursor/rules …). */
  | "agent-instructions";

export interface ConfigSource {
  /** Path relative to the scan root, or an absolute path with the home directory replaced by "~". */
  displayPath: string;
  kind: SourceKind;
  /** Human-readable product name, e.g. "Claude Code project settings". */
  label: string;
  scope: "project" | "user";
}

export interface SourceStatus extends ConfigSource {
  status: "parsed" | "parse_error" | "unreadable" | "skipped";
  /** Explanation when status is not "parsed". Never contains file contents. */
  detail?: string;
}

export interface Evidence {
  /** Display path of the file that contains the evidence. */
  file: string;
  /** RFC 6901 JSON pointer (also for TOML files), or "frontmatter:<key>" for Markdown agents. */
  pointer?: string;
  /** 1-based line number when it could be determined. */
  line?: number;
  /** Redacted excerpt. Must never contain secret values. */
  snippet: string;
}

/**
 * How a finding compares with a baseline scan (`nivoryn scan --baseline`).
 * - new: not in the baseline (or more severe than its baseline match). Only these fail --fail-on.
 * - unchanged: the same rule and title in the same file is in the baseline, at the same location
 *   or at one shifted because an entry before it was added or removed.
 * - updated: only with a baseline from another nivoryn version: same rule, location and evidence
 *   as a baseline finding, different wording, not more severe.
 */
export type BaselineState = "new" | "unchanged" | "updated";

/** Summary of the comparison with a baseline scan. Present only when a baseline was applied. */
export interface BaselineSummary {
  /** The baseline file as given on the command line. */
  path: string;
  assessmentId: string;
  /** nivoryn version that produced the baseline. */
  toolVersion: string;
  /** When the baseline scan ran (ISO 8601). */
  createdAt: string;
  new: number;
  unchanged: number;
  updated: number;
  /** Baseline findings not found in this scan (fixed or removed since). */
  absent: number;
}

export interface Finding {
  /** Stable per-report identifier, e.g. "F-001". */
  id: string;
  ruleId: string;
  ruleName: string;
  severity: Severity;
  title: string;
  description: string;
  risk: string;
  remediation: string;
  confidence: Confidence;
  method: DetectionMethod;
  evidence: Evidence[];
  verification: VerificationStatus;
  /** Optional reviewer note (only present in human-reviewed reports). */
  reviewerNote?: string;
  /** Optional MCP server name the finding relates to. */
  server?: string;
  /** Set on every finding except NIV-000 diagnostics when the scan was compared with a baseline. */
  baselineState?: BaselineState;
  /** The rule's CWE and OWASP labels (absent for NIV-000 diagnostics and in reports before 0.4.0). */
  standards?: RuleStandards;
}

/**
 * Weakness and risk categories a rule maps to. A mapping to help triage and reporting, not a
 * certification: a finding shows the weakness exists in the configuration, not that it was exploited.
 */
export interface RuleStandards {
  /** MITRE CWE identifiers, e.g. "CWE-798". */
  cwe: string[];
  /**
   * OWASP Top 10 entries, e.g. "LLM03:2026" (Top 10 for LLM Applications 2026) or "ASI02"
   * (Top 10 for Agentic Applications 2026).
   */
  owasp: string[];
}

export interface RuleMetadata {
  id: string;
  name: string;
  defaultSeverity: Severity;
  description: string;
  risk: string;
  remediation: string;
  method: DetectionMethod;
  /** Source kinds this rule inspects. Used to report coverage honestly. */
  appliesTo: SourceKind[];
  references?: string[];
  /** CWE and OWASP labels. Set on every built-in rule. */
  standards?: RuleStandards;
}

export interface RuleCoverage {
  ruleId: string;
  ruleName: string;
  /** "evaluated" if at least one applicable source was parsed. */
  status: "evaluated" | "not_applicable";
  sourcesEvaluated: number;
  findings: number;
  /**
   * Files this rule stopped on with an internal error. Its result for them is unknown and the scan
   * is reported as incomplete. Absent when the rule ran on every applicable file.
   */
  failedSources?: number;
}

export interface ScanSummary {
  counts: Record<Severity, number>;
  total: number;
  highestSeverity: Severity | null;
}

export interface ScanResult {
  schemaVersion: string;
  tool: { name: "nivoryn"; version: string };
  assessmentId: string;
  /** ISO 8601 timestamp. */
  createdAt: string;
  project: { name: string; root: string };
  scope: {
    includeUserConfig: boolean;
    supportedSources: string[];
  };
  /** True when one or more discovered sources could not be parsed or read. */
  complete: boolean;
  sources: SourceStatus[];
  findings: Finding[];
  coverage: RuleCoverage[];
  summary: ScanSummary;
  notChecked: string[];
  limitations: string[];
  /** Present only when the scan was compared with a baseline (`nivoryn scan --baseline`). */
  baseline?: BaselineSummary;
}

/** Optional human review layer merged on top of a scan to produce a client report. */
export interface ReviewAnnotations {
  reviewer?: string;
  clientName?: string;
  workflowName?: string;
  executiveSummary?: string;
  retest?: { status: "not_requested" | "requested" | "completed"; date?: string; notes?: string };
  findings?: Record<
    string,
    {
      verification?: VerificationStatus;
      severity?: Severity;
      note?: string;
    }
  >;
  additionalRecommendations?: { title: string; detail: string }[];
}
