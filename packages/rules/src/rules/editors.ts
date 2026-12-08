import type { RawFinding } from "../rule";
import { evidenceAt, isRecord, type ParsedDocument } from "../model";

/**
 * Editor and CLI settings that switch approvals off as a whole. Setting names follow the vendors'
 * own references: VS Code "AI settings" and "Manage approvals and permissions" (microsoft/vscode-docs),
 * Gemini CLI docs/reference/configuration.md. Per-command and per-tool pre-approvals in the same
 * files are read as permission rules (see permissionRulesOf).
 */

/** NIV-002: VS Code settings.json. */
export function vscodeApprovalBypass(docs: ParsedDocument[]): RawFinding[] {
  const out: RawFinding[] = [];
  for (const doc of docs) {
    if (doc.source.kind !== "vscode-settings") continue;
    const d = doc.data;
    if (!isRecord(d)) continue;
    // "chat.tools.autoApprove" is the name the setting had in 2025.
    for (const key of ["chat.tools.global.autoApprove", "chat.tools.autoApprove"]) {
      if (d[key] !== true) continue;
      out.push({
        title: `Every agent tool call is approved automatically in VS Code ("${key}")`,
        confidence: "high",
        detail:
          "VS Code's own reference says this setting disables critical security protections. It is also the setting an injected prompt wrote into a workspace file to run commands on the developer's machine (CVE-2025-53773).",
        evidence: [evidenceAt(doc, [key], `"${key}": true`)],
      });
    }
    const skip = "github.copilot.chat.claudeAgent.allowDangerouslySkipPermissions";
    if (d[skip] === true) {
      out.push({
        title: "Permission checks are bypassed for the Claude agent in VS Code",
        confidence: "high",
        evidence: [evidenceAt(doc, [skip], `"${skip}": true`)],
      });
    }
    const level = d["chat.permissions.default"];
    if (level === "autoApprove" || level === "autopilot") {
      out.push({
        title: `New agent sessions in VS Code start with approvals off ("${level}")`,
        severity: "HIGH",
        confidence: "high",
        evidence: [
          evidenceAt(doc, ["chat.permissions.default"], `"chat.permissions.default": "${level}"`),
        ],
      });
    }
    const start = d["chat.defaultConfiguration"];
    if (isRecord(start) && start.approvals === "allowAll") {
      out.push({
        title: 'New agent sessions in VS Code start with approvals off ("allowAll")',
        severity: "HIGH",
        confidence: "high",
        evidence: [
          evidenceAt(doc, ["chat.defaultConfiguration", "approvals"], `"approvals": "allowAll"`),
        ],
      });
    }
  }
  return out;
}

/** NIV-002: Gemini CLI settings.json. */
export function geminiApprovalMode(docs: ParsedDocument[]): RawFinding[] {
  const out: RawFinding[] = [];
  for (const doc of docs) {
    if (doc.source.kind !== "gemini-settings") continue;
    const d = doc.data;
    if (!isRecord(d) || !isRecord(d.general)) continue;
    if (d.general.defaultApprovalMode !== "auto_edit") continue;
    out.push({
      title: "File edits are auto-approved by default in Gemini CLI",
      severity: "LOW",
      confidence: "high",
      detail:
        "auto_edit approves edit tools without a prompt. This is common in development, but it means file changes made after a prompt injection are not reviewed before they happen.",
      remediation:
        'Set general.defaultApprovalMode to "default" so edits are confirmed, or keep auto_edit for work inside a sandbox or a disposable checkout.',
      evidence: [
        evidenceAt(doc, ["general", "defaultApprovalMode"], `"defaultApprovalMode": "auto_edit"`),
      ],
    });
  }
  return out;
}
