export * from "./model";
export * from "./rule";
export * from "./engine";
import { BUILTIN_RULES as RULES } from "./rules";
import type { Rule } from "./rule";
import { withStandards } from "./standards";

/** All built-in rules, in report order, with their CWE and OWASP labels. */
export const BUILTIN_RULES: Rule[] = RULES.map((r) => ({ ...r, meta: withStandards(r.meta) }));
export {
  CWE_TITLES,
  OWASP_TITLES,
  RULE_STANDARDS,
  standardLabel,
  standardsOf,
  withStandards,
} from "./standards";
export { classifySecret } from "./rules/secrets";
export { packageExecution } from "./rules/mcp";
export { isN8nWorkflowData, n8nWorkflowsOf } from "./n8n";
export { isToolListData, toolEntriesOf } from "./rules/tool-lists";
export { classifySecret as classifySecretValue } from "./rules/secrets";
export { inventoryOf, splitPackageSpec, MAX_INVENTORY_ITEMS } from "./inventory";
export {
  AGENT_IMPORT_HINT,
  agentImportOf,
  isTestPath,
  languageOf,
  lexCode,
  type CodeLanguage,
  type CodeView,
} from "./agent-code";
