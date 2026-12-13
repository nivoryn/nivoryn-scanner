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

/**
 * NIV-002: Zed settings (.zed/settings.json, ~/.config/zed/settings.json). Zed docs, "Tool
 * Permissions" (https://zed.dev/docs/ai/tool-permissions): from v0.224.0 tool approval is set by
 * agent.tool_permissions.default ("confirm" by default; "allow" under "Global Auto-Approve"
 * "bypasses confirmation prompts for most tools"); earlier versions used the boolean
 * agent.always_allow_tool_actions (default false). always_deny, always_confirm, Zed's built-in
 * security rules and edits inside Zed settings folders still prompt or block. The docs do not say
 * whether a project's .zed/settings.json may set agent options, so a project file's finding says so.
 */
export function zedApprovalBypass(docs: ParsedDocument[]): RawFinding[] {
  const out: RawFinding[] = [];
  for (const doc of docs) {
    if (doc.source.kind !== "zed-settings") continue;
    const d = doc.data;
    if (!isRecord(d) || !isRecord(d.agent)) continue;
    const project = !/(^|[\\/])\.config[\\/]zed[\\/]settings\.json$/i.test(doc.source.displayPath);
    const scope = project
      ? " Zed's documentation does not say whether a project's .zed/settings.json can set agent options; if it can, everyone who opens this project with the agent gets this setting."
      : "";
    const remediation =
      'Remove the setting, or set agent.tool_permissions.default to "confirm" and approve narrow commands with always_allow patterns instead.';
    if (d.agent.always_allow_tool_actions === true) {
      out.push({
        title:
          "Every agent tool action is approved automatically in Zed (always_allow_tool_actions)",
        severity: "HIGH",
        confidence: project ? "medium" : "high",
        detail: `With agent.always_allow_tool_actions set to true, Zed's agent runs terminal commands, edits and other tool calls without asking (Zed releases before v0.224.0; later releases use agent.tool_permissions.default).${scope}`,
        remediation,
        evidence: [
          evidenceAt(
            doc,
            ["agent", "always_allow_tool_actions"],
            '"always_allow_tool_actions": true',
          ),
        ],
      });
    }
    const perms = d.agent.tool_permissions;
    if (isRecord(perms) && perms.default === "allow") {
      out.push({
        title:
          'Agent tool calls are approved automatically in Zed (tool_permissions.default "allow")',
        severity: "HIGH",
        confidence: project ? "medium" : "high",
        detail: `Zed's documentation lists "default": "allow" as the way to auto-approve all tool actions: terminal commands and other tools run without a prompt unless an always_deny or always_confirm pattern, a tool's own default or a built-in security rule stops them.${scope}`,
        remediation,
        evidence: [evidenceAt(doc, ["agent", "tool_permissions", "default"], '"default": "allow"')],
      });
    }
  }
  return out;
}

/**
 * NIV-002: Goose (config.yaml). goose docs, "Configuration Overview"
 * (https://goose-docs.ai/docs/guides/config-files): GOOSE_MODE at the root of config.yaml sets
 * "Tool execution behavior", one of "auto", "approve" or "smart_approve". "goose Permission Modes"
 * (https://goose-docs.ai/docs/guides/managing-tools/goose-permissions): in Completely Autonomous
 * mode "goose can modify files, use extensions, and delete files without requiring approval", and
 * it is the default; Manual and Smart Approval ask first. An explicit "auto" is reported; a file
 * without GOOSE_MODE is not, because its effective mode depends on the Goose version and the
 * environment (an environment variable overrides the file).
 */
export function gooseApprovalMode(docs: ParsedDocument[]): RawFinding[] {
  const out: RawFinding[] = [];
  for (const doc of docs) {
    if (doc.source.kind !== "goose-config") continue;
    const d = doc.data;
    if (!isRecord(d) || typeof d.GOOSE_MODE !== "string") continue;
    if (d.GOOSE_MODE.trim().toLowerCase() !== "auto") continue;
    out.push({
      title: 'Goose runs tools without approval (GOOSE_MODE: "auto")',
      severity: "HIGH",
      confidence: "high",
      detail:
        "In auto (Completely Autonomous) mode Goose modifies and deletes files and uses every extension without asking, so an instruction injected through a web page, an issue or a tool result runs on this machine unreviewed. Goose's documentation names this mode as the default, so removing the key does not turn approvals on.",
      remediation:
        'Set GOOSE_MODE to "smart_approve" or "approve" in config.yaml (or run goose configure and pick another goose mode). Keep "auto" for disposable environments that hold no credentials.',
      evidence: [evidenceAt(doc, ["GOOSE_MODE"], `GOOSE_MODE: "${d.GOOSE_MODE}"`)],
    });
  }
  return out;
}

/** opencode V2 rule actions that cover running shell commands (opencode docs, "Permissions"). */
const OPENCODE_SHELL_ACTION = /^(\*|shell)$/;

/**
 * NIV-002: opencode (opencode.json[c], .opencode/opencode.json[c], ~/.config/opencode/). Checked
 * against the opencode docs, "Permissions" (https://opencode.ai/docs/permissions/), and the config
 * schema (https://opencode.ai/config.json):
 * - V2 "permissions": ordered {action, resource, effect} rules, effect allow / ask / deny, "*" a
 *   whole-value wildcard, and "the last matching rule wins". Shell commands are the "shell" action.
 * - V1 "permission" (deprecated in the schema, still accepted): "allow" / "ask" / "deny" for every
 *   tool, or an object per tool where "bash" is an action or a map of command pattern to action.
 * The documented base policy already allows every action, so an explicit allow of all commands
 * changes nothing today; it is reported LOW as a recorded choice that keeps shell commands
 * unreviewed for everyone who uses this file, where an "ask" rule would add the checkpoint.
 */
export function opencodePermissions(docs: ParsedDocument[]): RawFinding[] {
  const out: RawFinding[] = [];
  for (const doc of docs) {
    if (doc.source.kind !== "opencode-config") continue;
    const d = doc.data;
    if (!isRecord(d)) continue;
    let hit: { path: (string | number)[]; snippet: string } | undefined;
    if (Array.isArray(d.permissions)) {
      // The last rule that decides "any shell command" (resource "*") is the one in force.
      d.permissions.forEach((r, i) => {
        if (!isRecord(r) || typeof r.action !== "string" || r.resource !== "*") return;
        if (!OPENCODE_SHELL_ACTION.test(r.action.trim())) return;
        hit =
          r.effect === "allow"
            ? {
                path: ["permissions", i],
                snippet: `{ "action": "${r.action}", "resource": "*", "effect": "allow" }`,
              }
            : undefined;
      });
    }
    const v1 = d.permission;
    if (!hit && v1 === "allow") hit = { path: ["permission"], snippet: '"permission": "allow"' };
    if (!hit && isRecord(v1)) {
      if (v1.bash === "allow") hit = { path: ["permission", "bash"], snippet: '"bash": "allow"' };
      else if (isRecord(v1.bash) && v1.bash["*"] === "allow")
        hit = { path: ["permission", "bash", "*"], snippet: '"bash": { "*": "allow" }' };
    }
    if (!hit) continue;
    out.push({
      title: "opencode is configured to run every shell command without asking",
      severity: "LOW",
      confidence: "high",
      detail:
        "This rule approves any shell command for the agent, so an instruction injected through a file, a web page or a tool result runs without a prompt. opencode's documented base policy already allows every action, so the file records that choice for everyone who uses it rather than changing the default.",
      remediation:
        'Add an "ask" rule for shell commands ({ "action": "shell", "resource": "*", "effect": "ask" }) followed by "allow" rules for the exact commands the project needs (for example "git status *").',
      evidence: [evidenceAt(doc, hit.path, hit.snippet)],
    });
  }
  return out;
}
