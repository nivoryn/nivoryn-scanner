import type { ParsedDocument } from "../src";
import type { RawFinding } from "../src/rule";
import { parseJsonDocument } from "../../scanner/src/parse";
import {
  n8nAgentSideEffects,
  n8nApprovalGaps,
  n8nCommandExecution,
  n8nSecrets,
  n8nTransport,
  n8nUnauthenticatedTriggers,
  n8nUntrustedFlows,
} from "../src/rules/n8n";

/**
 * Shared by the audit-n8n-*.test.ts files. Documents are parsed by the scanner's own JSON parser, so
 * objects in them have no prototype, exactly as in a real scan.
 */
export function n8nDoc(text: string, displayPath = "workflows/w.json"): ParsedDocument {
  const parsed = parseJsonDocument(
    { displayPath, kind: "n8n-workflow", label: "n8n workflow", scope: "project" },
    text,
    { allowArray: true },
  );
  if (!parsed.ok) throw new Error(`test fixture does not parse: ${parsed.detail}`);
  return parsed.doc;
}

export const N8N_RULE_FUNCTIONS: Record<string, (docs: ParsedDocument[]) => RawFinding[]> = {
  n8nCommandExecution,
  n8nUnauthenticatedTriggers,
  n8nAgentSideEffects,
  n8nApprovalGaps,
  n8nSecrets,
  n8nTransport,
  n8nUntrustedFlows,
};

/** Every n8n rule function on the given documents. Throws if any rule throws. */
export function runN8nRules(docs: ParsedDocument[]): RawFinding[] {
  return Object.values(N8N_RULE_FUNCTIONS).flatMap((f) => f(docs));
}
