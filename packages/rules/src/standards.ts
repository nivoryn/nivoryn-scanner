import type { RuleMetadata, RuleStandards } from "@nivoryn/shared";

/**
 * CWE and OWASP labels per rule, kept in one place so they are reviewed together.
 *
 * OWASP IDs:
 *  - "LLMxx:2026": OWASP Top 10 for LLM Applications 2026 (LLM01 Prompt Injection, LLM02 Sensitive
 *    Information Disclosure, LLM03 Excessive Agency, LLM04 Supply Chain, LLM10 Improper Output
 *    Handling).
 *  - "ASIxx": OWASP Top 10 for Agentic Applications 2026. Only ASI01-ASI07 are used: those are the
 *    entries whose titles were checked against OWASP's own page (ASI01 Agent Goal Hijack, ASI02 Tool
 *    Misuse and Exploitation, ASI03 Identity and Privilege Abuse, ASI04 Agentic Supply Chain
 *    Vulnerabilities, ASI05 Unexpected Code Execution, ASI07 Insecure Inter-Agent Communication).
 *
 * A label says which category the weakness belongs to. It is not a claim of full coverage of that
 * category; docs/product/standards.md says what each rule does and does not cover.
 */
export const RULE_STANDARDS: Readonly<Record<string, RuleStandards>> = {
  // Unrestricted shell execution
  "NIV-001": { cwe: ["CWE-250", "CWE-78"], owasp: ["LLM03:2026", "ASI02", "ASI05"] },
  // Human approval disabled
  "NIV-002": { cwe: ["CWE-862"], owasp: ["LLM03:2026", "ASI02"] },
  // Broad filesystem access
  "NIV-003": { cwe: ["CWE-250", "CWE-552"], owasp: ["LLM03:2026", "ASI02"] },
  // Access to sensitive credential paths
  "NIV-004": { cwe: ["CWE-522", "CWE-552"], owasp: ["LLM02:2026", "ASI03"] },
  // Unrestricted network access
  "NIV-005": { cwe: ["CWE-668"], owasp: ["LLM02:2026", "LLM03:2026", "ASI02"] },
  // Unpinned external package execution
  "NIV-006": { cwe: ["CWE-829", "CWE-494"], owasp: ["LLM04:2026", "ASI04"] },
  // Risky MCP server launch configuration
  "NIV-007": { cwe: ["CWE-829", "CWE-250"], owasp: ["LLM04:2026", "ASI04", "ASI05"] },
  // Missing tool restrictions
  "NIV-008": { cwe: ["CWE-272"], owasp: ["LLM03:2026", "ASI02"] },
  // Sensitive actions run without human approval
  "NIV-009": { cwe: ["CWE-862"], owasp: ["LLM03:2026", "ASI02"] },
  // Dangerous command permissions
  "NIV-010": { cwe: ["CWE-250", "CWE-272"], owasp: ["LLM03:2026", "ASI02", "ASI05"] },
  // Potentially exposed secrets
  "NIV-011": { cwe: ["CWE-798", "CWE-312"], owasp: ["LLM02:2026", "ASI03"] },
  // Insecure remote transport and unverified authorization
  "NIV-012": { cwe: ["CWE-319", "CWE-295"], owasp: ["LLM02:2026", "ASI07"] },
  // Automatic hook commands
  "NIV-013": { cwe: ["CWE-829"], owasp: ["ASI05"] },
  // Secret files are not explicitly denied
  "NIV-014": { cwe: ["CWE-552"], owasp: ["LLM02:2026"] },
  // n8n command and code execution
  "NIV-015": { cwe: ["CWE-78", "CWE-94"], owasp: ["LLM03:2026", "ASI05"] },
  // n8n unauthenticated trigger
  "NIV-016": { cwe: ["CWE-306"], owasp: ["LLM01:2026", "ASI01"] },
  // n8n agent tools with side effects
  "NIV-017": { cwe: ["CWE-272"], owasp: ["LLM03:2026", "ASI02"] },
  // n8n approval step that doesn't stop the action
  "NIV-018": { cwe: ["CWE-863"], owasp: ["LLM03:2026", "ASI02"] },
  // n8n outside input steers an outbound action
  "NIV-019": { cwe: ["CWE-74", "CWE-918"], owasp: ["LLM01:2026", "LLM10:2026", "ASI01"] },
  // Hidden text in instructions or configuration
  "NIV-020": { cwe: ["CWE-451"], owasp: ["LLM01:2026", "ASI01"] },
  // Instruction file tells the agent to bypass safety
  "NIV-021": { cwe: ["CWE-1427"], owasp: ["LLM01:2026", "ASI01"] },
  // Agent code gives the model a shell, code execution or no approval
  "NIV-022": { cwe: ["CWE-78", "CWE-94", "CWE-250"], owasp: ["LLM03:2026", "ASI02", "ASI05"] },
  // Credential hardcoded in agent code
  "NIV-023": { cwe: ["CWE-798"], owasp: ["LLM02:2026", "ASI03"] },
  // Tool poisoning in an MCP tool list
  "NIV-024": { cwe: ["CWE-1427", "CWE-506"], owasp: ["LLM01:2026", "ASI01", "ASI04"] },
  // Harmful code in a skill helper script
  "NIV-025": { cwe: ["CWE-506", "CWE-200", "CWE-494"], owasp: ["LLM04:2026", "ASI04", "ASI05"] },
};

/** The labels for a rule: its own, or the central table's. */
export function standardsOf(
  meta: Pick<RuleMetadata, "id" | "standards">,
): RuleStandards | undefined {
  return meta.standards ?? RULE_STANDARDS[meta.id];
}

/** Rule metadata with its labels filled in from the central table. */
export function withStandards<T extends RuleMetadata>(meta: T): T {
  const standards = standardsOf(meta);
  return standards ? { ...meta, standards } : meta;
}

/** Full names, for reports and `nivoryn explain`. */
export const OWASP_TITLES: Readonly<Record<string, string>> = {
  "LLM01:2026": "Prompt Injection",
  "LLM02:2026": "Sensitive Information Disclosure",
  "LLM03:2026": "Excessive Agency",
  "LLM04:2026": "Supply Chain",
  "LLM10:2026": "Improper Output Handling",
  ASI01: "Agent Goal Hijack",
  ASI02: "Tool Misuse and Exploitation",
  ASI03: "Identity and Privilege Abuse",
  ASI04: "Agentic Supply Chain Vulnerabilities",
  ASI05: "Unexpected Code Execution",
  ASI07: "Insecure Inter-Agent Communication",
};

export const CWE_TITLES: Readonly<Record<string, string>> = {
  "CWE-74":
    "Improper Neutralization of Special Elements in Output Used by a Downstream Component ('Injection')",
  "CWE-78":
    "Improper Neutralization of Special Elements used in an OS Command ('OS Command Injection')",
  "CWE-94": "Improper Control of Generation of Code ('Code Injection')",
  "CWE-200": "Exposure of Sensitive Information to an Unauthorized Actor",
  "CWE-250": "Execution with Unnecessary Privileges",
  "CWE-272": "Least Privilege Violation",
  "CWE-295": "Improper Certificate Validation",
  "CWE-306": "Missing Authentication for Critical Function",
  "CWE-312": "Cleartext Storage of Sensitive Information",
  "CWE-319": "Cleartext Transmission of Sensitive Information",
  "CWE-451": "User Interface (UI) Misrepresentation of Critical Information",
  "CWE-494": "Download of Code Without Integrity Check",
  "CWE-506": "Embedded Malicious Code",
  "CWE-522": "Insufficiently Protected Credentials",
  "CWE-552": "Files or Directories Accessible to External Parties",
  "CWE-668": "Exposure of Resource to Wrong Sphere",
  "CWE-798": "Use of Hard-coded Credentials",
  "CWE-829": "Inclusion of Functionality from Untrusted Control Sphere",
  "CWE-862": "Missing Authorization",
  "CWE-863": "Incorrect Authorization",
  "CWE-918": "Server-Side Request Forgery (SSRF)",
  "CWE-1427": "Improper Neutralization of Input Used for LLM Prompting",
};

/** "LLM03:2026 Excessive Agency" or the bare ID when the title is not in the table. */
export function standardLabel(id: string): string {
  const title = OWASP_TITLES[id] ?? CWE_TITLES[id];
  return title ? `${id} ${title}` : id;
}
