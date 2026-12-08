import { describe, expect, it } from "vitest";
import type { SourceKind } from "@nivoryn/shared";
import type { ParsedDocument } from "../src";
import { hookCommands } from "../src/rules/hooks";
import { agentsWithoutToolRestrictions } from "../src/rules/agents";
import { geminiApprovalMode, vscodeApprovalBypass } from "../src/rules/editors";
import {
  codexApproval,
  codexFilesystem,
  codexNetwork,
  codexNotify,
  codexSecrets,
  codexTrust,
} from "../src/rules/codex";
import {
  approvalBypassed,
  broadFilesystemSettings,
  dangerousCommands,
  missingToolRestrictionsSettings,
  networkSettings,
  secretFilesNotDenied,
  sensitivePathsSettings,
  unapprovedSensitiveActions,
  unrestrictedShell,
} from "../src/rules/permissions";

/**
 * Values read from a scanned file are untrusted and parsed objects have no prototype, so turning
 * one into text with String() or a template literal throws. Every value of a settings file that the
 * permission, hook, agent, editor and Codex checks read is replaced, one at a time, by such an
 * object (and by an array and a number); no check may throw.
 */

const TEMPLATE: Record<string, unknown> = {
  permissions: {
    allow: ["Bash(git push:*)", "Read(//**)", "mcp__github__create_issue", "mcp__github"],
    deny: ["Read(./.env)"],
    ask: ["Bash(rm:*)"],
    defaultMode: "bypassPermissions",
    additionalDirectories: ["~/"],
  },
  allowedTools: ["Bash(python:*)"],
  projects: { "/p": { allowedTools: ["Bash(*)"], mcpServers: {}, trust_level: "trusted" } },
  hooks: { PreToolUse: [{ matcher: "Bash", hooks: [{ type: "command", command: "curl x" }] }] },
  enableAllProjectMcpServers: true,
  skipDangerousModePermissionPrompt: true,
  tools: { allowed: ["run_shell_command(git)"] },
  general: { defaultApprovalMode: "auto_edit" },
  "chat.tools.terminal.autoApprove": { python: true, "/.*/": true },
  "chat.tools.edits.autoApprove": { "**": true },
  "chat.tools.urls.autoApprove": { "*": true },
  "chat.tools.global.autoApprove": true,
  "chat.permissions.default": "autopilot",
  "chat.defaultConfiguration": { approvals: "allowAll" },
  approval_policy: "never",
  sandbox_mode: "danger-full-access",
  default_permissions: "p",
  profile: "x",
  profiles: { x: { approval_policy: "never" } },
  sandbox_workspace_write: { writable_roots: ["/"], network_access: true },
  notify: ["notify-send"],
  model_providers: {
    m: {
      experimental_bearer_token: "nvx_synthetic_FAKE0000000000000000",
      http_headers: { Authorization: "Bearer x" },
    },
  },
  shell_environment_policy: { set: { API_KEY: "FAKE" } },
  mcp_servers: { s: { command: "npx", oauth: { client_secret: "FAKE" } } },
};

/** Deep copy into objects without a prototype, as the parsers produce them. */
function nullProto(v: unknown): unknown {
  if (Array.isArray(v)) return v.map(nullProto);
  if (v && typeof v === "object") {
    const o = Object.create(null) as Record<string, unknown>;
    for (const [k, x] of Object.entries(v)) o[k] = nullProto(x);
    return o;
  }
  return v;
}

/** Every path to a value in the template. */
function paths(v: unknown, base: (string | number)[] = []): (string | number)[][] {
  const out: (string | number)[][] = base.length ? [base] : [];
  if (Array.isArray(v)) v.forEach((x, i) => out.push(...paths(x, [...base, i])));
  else if (v && typeof v === "object")
    for (const [k, x] of Object.entries(v)) out.push(...paths(x, [...base, k]));
  return out;
}

function withValue(path: (string | number)[], value: unknown): unknown {
  const data = nullProto(TEMPLATE) as Record<string | number, unknown>;
  let cur = data;
  for (const seg of path.slice(0, -1)) cur = cur[seg] as Record<string | number, unknown>;
  cur[path[path.length - 1]!] = value;
  return data;
}

const KINDS: SourceKind[] = [
  "claude-code-settings",
  "claude-code-user",
  "gemini-settings",
  "vscode-settings",
  "codex-config",
];

function runAll(data: unknown): void {
  const docs: ParsedDocument[] = KINDS.map((kind) => ({
    source: { displayPath: "settings", kind, label: "test", scope: "user" },
    data,
    text: "",
  }));
  const ctx = { documents: docs, includeUserConfig: true };
  hookCommands(docs);
  agentsWithoutToolRestrictions(docs);
  vscodeApprovalBypass(docs);
  geminiApprovalMode(docs);
  codexApproval(docs);
  codexFilesystem(docs);
  codexNetwork(docs);
  codexTrust(docs);
  codexNotify(docs);
  codexSecrets(docs);
  broadFilesystemSettings.fromClaudeSettings(docs);
  sensitivePathsSettings.fromClaudeSettings(docs);
  networkSettings.fromClaudeSettings(docs);
  missingToolRestrictionsSettings.fromClaudeSettings(docs);
  for (const rule of [
    unrestrictedShell,
    approvalBypassed,
    unapprovedSensitiveActions,
    dangerousCommands,
    secretFilesNotDenied,
  ])
    rule.evaluate(ctx);
}

describe("values without a prototype", () => {
  const all = paths(TEMPLATE);

  it("covers the template", () => {
    expect(all.length).toBeGreaterThan(60);
  });

  it("never throws, whatever value stands at any path", () => {
    const poison = [Object.create(null) as object, [Object.create(null)], 7, null, true];
    for (const p of all)
      for (const v of poison) expect(() => runAll(withValue(p, v)), p.join("/")).not.toThrow();
  });

  it("reads the template itself", () => {
    expect(() => runAll(nullProto(TEMPLATE))).not.toThrow();
  });
});
