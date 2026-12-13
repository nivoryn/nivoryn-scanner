import type {
  Confidence,
  DetectionMethod,
  Evidence,
  RuleMetadata,
  Severity,
} from "@nivoryn/shared";
import type { ParsedDocument } from "./model";

/** A finding as produced by a rule before the engine assigns IDs and metadata. */
export interface RawFinding {
  title: string;
  severity?: Severity;
  confidence: Confidence;
  method?: DetectionMethod;
  evidence: Evidence[];
  /**
   * Replaces the rule description for this finding, when the rule's general claim does not hold
   * for it (an MCP shell server the client still confirms is not "pre-approved").
   */
  description?: string;
  /** Optional extra explanation appended to the rule description. */
  detail?: string;
  /** How to fix this finding, when the rule's general advice names another product's settings. */
  remediation?: string;
  server?: string;
  /**
   * Literal credential values this finding is about. Never emitted: the engine removes every
   * occurrence of them from the titles, descriptions and evidence of all findings.
   */
  secretValues?: string[];
}

export interface RuleContext {
  documents: ParsedDocument[];
  /** Whether user-level configuration (home directory) was in scope. */
  includeUserConfig: boolean;
}

export interface Rule {
  meta: RuleMetadata;
  evaluate(ctx: RuleContext): RawFinding[];
}

export function defineRule(rule: Rule): Rule {
  return rule;
}
