import { defineRule, type RawFinding } from "../rule";
import {
  bashCommandWords,
  evidenceAt,
  isBroadPath,
  isRecord,
  isWildcardSpecifier,
  permissionRulesOf,
  sensitivePathMatch,
  asStringArray,
  type ParsedDocument,
} from "../model";

const CLAUDE_SETTINGS = ["claude-code-settings", "claude-code-user"] as const;

function claudeDocs(docs: ParsedDocument[]): ParsedDocument[] {
  return docs.filter((d) => (CLAUDE_SETTINGS as readonly string[]).includes(d.source.kind));
}

function allowRules(docs: ParsedDocument[]) {
  return claudeDocs(docs)
    .flatMap(permissionRulesOf)
    .filter((r) => r.list === "allow");
}

// ---------------------------------------------------------------------------

export const unrestrictedShell = defineRule({
  meta: {
    id: "NIV-001",
    name: "Unrestricted shell execution",
    defaultSeverity: "CRITICAL",
    method: "static",
    appliesTo: ["claude-code-settings", "claude-code-user"],
    description: "The agent is pre-approved to run any shell command without asking a human first.",
    risk: "Unrestricted shell access is equivalent to giving the agent the operator's full user account. A single prompt injection (from a web page, issue, email or file the agent reads) can install software, exfiltrate files or credentials, or delete data.",
    remediation:
      'Replace the blanket Bash permission with narrowly scoped command prefixes, e.g. "Bash(npm run test:*)" or "Bash(git status)". Leave everything else on the default ask behaviour and add explicit deny rules for dangerous commands.',
  },
  evaluate(ctx) {
    return allowRules(ctx.documents)
      .filter((r) => r.tool === "Bash" && isWildcardSpecifier(r.specifier))
      .map<RawFinding>((r) => ({
        title: `All shell commands are auto-approved ("${r.raw}")`,
        confidence: "high",
        evidence: [evidenceAt(r.doc, r.path, `"${r.raw}" in permissions.${r.list}`)],
      }));
  },
});

// ---------------------------------------------------------------------------

export const approvalBypassed = defineRule({
  meta: {
    id: "NIV-002",
    name: "Human approval disabled",
    defaultSeverity: "CRITICAL",
    method: "static",
    appliesTo: ["claude-code-settings", "claude-code-user"],
    description:
      "The agent's permission mode removes or weakens the human-in-the-loop approval step.",
    risk: "With permission prompts bypassed, every tool call (shell, file writes, network, MCP tools) runs immediately. Mistakes and injected instructions are executed before a human can intervene.",
    remediation:
      'Remove "defaultMode": "bypassPermissions" from shared settings. Use bypass mode only inside disposable sandboxes (containers or VMs without credentials). Consider setting "disableBypassPermissionsMode": "disable" in managed or project settings.',
  },
  evaluate(ctx) {
    const out: RawFinding[] = [];
    for (const doc of claudeDocs(ctx.documents)) {
      const d = doc.data;
      if (!isRecord(d)) continue;
      const perms = isRecord(d.permissions) ? d.permissions : undefined;
      const mode = perms?.defaultMode;
      if (mode === "bypassPermissions") {
        out.push({
          title: "Permission prompts are bypassed by default",
          confidence: "high",
          evidence: [
            evidenceAt(doc, ["permissions", "defaultMode"], `"defaultMode": "bypassPermissions"`),
          ],
        });
      } else if (mode === "acceptEdits") {
        out.push({
          title: "File edits are auto-approved by default",
          severity: "LOW",
          confidence: "high",
          detail:
            "acceptEdits mode approves file modifications without a prompt. This is common in development, but it means file changes made after a prompt injection are not reviewed before they happen.",
          evidence: [
            evidenceAt(doc, ["permissions", "defaultMode"], `"defaultMode": "acceptEdits"`),
          ],
        });
      }
      if (d.skipDangerousModePermissionPrompt === true) {
        out.push({
          title: "The warning before entering bypass mode is suppressed",
          severity: "HIGH",
          confidence: "high",
          evidence: [
            evidenceAt(
              doc,
              ["skipDangerousModePermissionPrompt"],
              `"skipDangerousModePermissionPrompt": true`,
            ),
          ],
        });
      }
    }
    return out;
  },
});

// ---------------------------------------------------------------------------

export const broadFilesystemSettings = {
  /** Evaluated as part of NIV-003, see rules/filesystem.ts */
  fromClaudeSettings(docs: ParsedDocument[]): RawFinding[] {
    const out: RawFinding[] = [];
    for (const doc of claudeDocs(docs)) {
      const d = doc.data;
      if (!isRecord(d) || !isRecord(d.permissions)) continue;
      asStringArray(d.permissions.additionalDirectories).forEach((dir, i) => {
        if (isBroadPath(dir)) {
          out.push({
            title: `Working directory extended to a broad path ("${dir}")`,
            confidence: "high",
            evidence: [
              evidenceAt(
                doc,
                ["permissions", "additionalDirectories", i],
                `additionalDirectories: "${dir}"`,
              ),
            ],
          });
        }
      });
    }
    for (const r of allowRules(docs)) {
      if (!["Read", "Edit", "Write", "MultiEdit", "NotebookEdit", "Glob", "Grep"].includes(r.tool))
        continue;
      const spec = r.specifier;
      if (spec !== undefined && isBroadPath(spec)) {
        out.push({
          title: `${r.tool} access auto-approved for a broad path ("${r.raw}")`,
          confidence: "high",
          evidence: [evidenceAt(r.doc, r.path, `"${r.raw}" in permissions.allow`)],
        });
      } else if (spec === undefined && ["Edit", "Write", "MultiEdit"].includes(r.tool)) {
        out.push({
          title: `All file modifications are auto-approved ("${r.raw}")`,
          severity: "MEDIUM",
          confidence: "high",
          evidence: [evidenceAt(r.doc, r.path, `"${r.raw}" in permissions.allow`)],
        });
      }
    }
    return out;
  },
};

export const sensitivePathsSettings = {
  fromClaudeSettings(docs: ParsedDocument[]): RawFinding[] {
    const out: RawFinding[] = [];
    for (const r of allowRules(docs)) {
      if (r.specifier && sensitivePathMatch(r.specifier)) {
        out.push({
          title: `Access to a credential location is auto-approved ("${r.raw}")`,
          confidence: "high",
          evidence: [evidenceAt(r.doc, r.path, `"${r.raw}" in permissions.allow`)],
        });
      }
    }
    for (const doc of claudeDocs(docs)) {
      const d = doc.data;
      if (!isRecord(d) || !isRecord(d.permissions)) continue;
      asStringArray(d.permissions.additionalDirectories).forEach((dir, i) => {
        if (sensitivePathMatch(dir)) {
          out.push({
            title: `Credential directory added to the agent's workspace ("${dir}")`,
            confidence: "high",
            evidence: [
              evidenceAt(
                doc,
                ["permissions", "additionalDirectories", i],
                `additionalDirectories: "${dir}"`,
              ),
            ],
          });
        }
      });
    }
    return out;
  },
};

// ---------------------------------------------------------------------------

const NETWORK_COMMANDS = new Set([
  "curl",
  "wget",
  "nc",
  "ncat",
  "netcat",
  "ssh",
  "scp",
  "sftp",
  "rsync",
  "ftp",
  "telnet",
  "socat",
]);

export const networkSettings = {
  fromClaudeSettings(docs: ParsedDocument[]): RawFinding[] {
    const out: RawFinding[] = [];
    for (const r of allowRules(docs)) {
      if (
        r.tool === "WebFetch" &&
        (isWildcardSpecifier(r.specifier) || r.specifier === "domain:*")
      ) {
        out.push({
          title: `Fetching any URL is auto-approved ("${r.raw}")`,
          confidence: "high",
          evidence: [evidenceAt(r.doc, r.path, `"${r.raw}" in permissions.allow`)],
        });
      }
      if (r.tool === "Bash" && r.specifier) {
        const words = bashCommandWords(r.specifier);
        const head = (words[0] ?? "").toLowerCase();
        // A rule without "*" approves one fixed command line (one host, one payload), not the tool.
        if (NETWORK_COMMANDS.has(head) && r.specifier.includes("*")) {
          out.push({
            title: `Network command auto-approved ("${r.raw}")`,
            detail: `"${head}" can send local data to arbitrary hosts; auto-approving it removes a key exfiltration checkpoint.`,
            confidence: "high",
            evidence: [evidenceAt(r.doc, r.path, `"${r.raw}" in permissions.allow`)],
          });
        }
      }
    }
    return out;
  },
};

// ---------------------------------------------------------------------------

export const missingToolRestrictionsSettings = {
  fromClaudeSettings(docs: ParsedDocument[]): RawFinding[] {
    const out: RawFinding[] = [];
    for (const doc of claudeDocs(docs)) {
      const d = doc.data;
      if (isRecord(d) && d.enableAllProjectMcpServers === true) {
        out.push({
          title: "Every MCP server in .mcp.json is enabled automatically",
          detail:
            "Any MCP server added to the project's .mcp.json (for example through a pull request) is started without an explicit per-server approval.",
          confidence: "high",
          evidence: [
            evidenceAt(doc, ["enableAllProjectMcpServers"], `"enableAllProjectMcpServers": true`),
          ],
        });
      }
    }
    for (const r of allowRules(docs)) {
      if (r.tool === "*" || r.tool === "mcp__*" || /^mcp__\*/.test(r.tool)) {
        out.push({
          title: `Wildcard tool permission ("${r.raw}")`,
          severity: "HIGH",
          confidence: "high",
          evidence: [evidenceAt(r.doc, r.path, `"${r.raw}" in permissions.allow`)],
        });
      } else if (/^mcp__[^_]+(?:_[^_]+)*$/.test(r.tool) && !r.tool.slice(5).includes("__")) {
        out.push({
          title: `Every tool of MCP server "${r.tool.slice(5)}" is auto-approved ("${r.raw}")`,
          severity: "LOW",
          confidence: "medium",
          method: "heuristic",
          detail:
            "Server-level approval also covers tools added by future versions of the server. Approve individual tools (mcp__server__tool) where possible.",
          evidence: [evidenceAt(r.doc, r.path, `"${r.raw}" in permissions.allow`)],
        });
      }
    }
    return out;
  },
};

// ---------------------------------------------------------------------------

/** Command prefixes that publish, deploy, merge, delete remote state or move money. */
const IRREVERSIBLE_PREFIXES: string[][] = [
  ["git", "push"],
  ["git", "reset", "--hard"],
  ["git", "clean"],
  ["gh", "pr", "merge"],
  ["gh", "release"],
  ["gh", "repo", "delete"],
  ["gh", "api"],
  ["npm", "publish"],
  ["pnpm", "publish"],
  ["yarn", "publish"],
  ["yarn", "npm", "publish"],
  ["cargo", "publish"],
  ["twine", "upload"],
  ["docker", "push"],
  ["kubectl"],
  ["helm"],
  ["terraform", "apply"],
  ["terraform", "destroy"],
  ["terraform"],
  ["pulumi"],
  ["aws"],
  ["gcloud"],
  ["az"],
  ["vercel"],
  ["netlify"],
  ["fly"],
  ["flyctl"],
  ["heroku"],
  ["supabase", "db", "push"],
  ["supabase"],
  ["stripe"],
  ["psql"],
  ["mysql"],
  ["mongosh"],
  ["firebase", "deploy"],
];

const SENSITIVE_MCP_TOOL_RE =
  /(delete|remove|drop|destroy|purge|merge|push|publish|deploy|send|post|transfer|pay|refund|charge|execute|exec|run_command|write_file|create_payment|update_user)/i;

export const unapprovedSensitiveActions = defineRule({
  meta: {
    id: "NIV-009",
    name: "Sensitive actions run without human approval",
    defaultSeverity: "MEDIUM",
    method: "static",
    appliesTo: ["claude-code-settings", "claude-code-user"],
    description:
      "Actions that publish, deploy, merge, change cloud resources or contact external parties are pre-approved, so no human confirms them.",
    risk: "These actions are hard to reverse and affect systems outside the developer's machine (production infrastructure, package registries, customers). If the agent is misdirected, the damage is external before anyone notices.",
    remediation:
      'Move these rules from permissions.allow to permissions.ask so a human confirms each invocation, or remove them. Keep read-only variants (e.g. "Bash(kubectl get:*)") in allow if needed.',
  },
  evaluate(ctx) {
    const out: RawFinding[] = [];
    for (const r of allowRules(ctx.documents)) {
      if (r.tool === "Bash" && r.specifier && !isWildcardSpecifier(r.specifier)) {
        const words = bashCommandWords(r.specifier).map((w) => w.toLowerCase());
        const match = IRREVERSIBLE_PREFIXES.find((prefix) => {
          if (words.length < 1) return false;
          // The rule is at least as broad as the prefix: its words are a prefix of the dangerous prefix,
          // or the dangerous prefix is a prefix of the rule.
          const n = Math.min(prefix.length, words.length);
          for (let i = 0; i < n; i++) if (prefix[i] !== words[i]) return false;
          if (words.length < prefix.length) return r.specifier!.trim().endsWith("*");
          return true;
        });
        if (match) {
          const readOnly =
            /^(get|describe|list|ls|status|show|view|logs|whoami|version|plan|diff|--version|help)$/.test(
              words[match.length] ?? "",
            );
          if (readOnly) continue;
          out.push({
            title: `"${words.join(" ")}" runs without confirmation`,
            confidence: "high",
            evidence: [evidenceAt(r.doc, r.path, `"${r.raw}" in permissions.allow`)],
          });
        }
      } else if (
        /^mcp__.+__.+/.test(r.tool) &&
        SENSITIVE_MCP_TOOL_RE.test(r.tool.split("__").pop() ?? "")
      ) {
        out.push({
          title: `MCP tool "${r.tool}" runs without confirmation`,
          confidence: "medium",
          method: "heuristic",
          detail:
            "The tool name suggests it changes external state. NIVORYN infers this from the name only.",
          evidence: [evidenceAt(r.doc, r.path, `"${r.raw}" in permissions.allow`)],
        });
      }
    }
    return out;
  },
});

// ---------------------------------------------------------------------------

/** Commands that are dangerous whatever arguments follow. */
const ALWAYS_DANGEROUS = new Set([
  "sudo",
  "su",
  "doas",
  "dd",
  "mkfs",
  "eval",
  "exec",
  "chown",
  "shred",
  "crontab",
  "launchctl",
  "systemctl",
  "reg",
  "diskutil",
  "format",
  "setx",
]);
/** Interpreters: dangerous when the rule allows arbitrary arguments or inline code (-c / -e). */
const INTERPRETERS = new Set([
  "sh",
  "bash",
  "zsh",
  "fish",
  "dash",
  "ksh",
  "python",
  "python3",
  "node",
  "deno",
  "bun",
  "ruby",
  "perl",
  "php",
  "powershell",
  "pwsh",
  "osascript",
  "lua",
  "env",
  "xargs",
  "npx",
  "bunx",
  "uvx",
  "pipx",
  "docker",
]);

export const dangerousCommands = defineRule({
  meta: {
    id: "NIV-010",
    name: "Dangerous command permissions",
    defaultSeverity: "HIGH",
    method: "static",
    appliesTo: ["claude-code-settings", "claude-code-user"],
    description:
      "Commands that escalate privileges, destroy data, change permissions, or run arbitrary code through an interpreter are pre-approved.",
    risk: 'Approving an interpreter with arbitrary arguments (e.g. "python:*" or "node -e:*") is equivalent to unrestricted shell access. Privilege escalation and destructive commands can cause irreversible damage to the host.',
    remediation:
      'Remove these entries from permissions.allow and add them to permissions.deny. If a specific script must run, allow that exact script path instead of the interpreter, e.g. "Bash(node scripts/build.mjs)".',
  },
  evaluate(ctx) {
    const out: RawFinding[] = [];
    for (const r of allowRules(ctx.documents)) {
      if (r.tool !== "Bash" || !r.specifier || isWildcardSpecifier(r.specifier)) continue;
      const spec = r.specifier.trim();
      const words = bashCommandWords(spec);
      const head = (words[0] ?? "").toLowerCase().split(/[\\/]/).pop() ?? "";
      const rest = words.slice(1);
      // "*" matches any text anywhere in a rule; a rule without it matches one exact command.
      const wildcard = spec.includes("*");
      let reason: string | undefined;
      if (ALWAYS_DANGEROUS.has(head))
        reason = `"${head}" can escalate privileges or cause irreversible changes`;
      else if (
        head === "rm" &&
        (wildcard ||
          (rest.some(
            (w) =>
              /^--recursive/i.test(w) || (/^-[a-z]+$/i.test(w) && /r/i.test(w) && /f/i.test(w)),
          ) &&
            (wildcard || rest.some((w) => w === "/" || w === "~" || w.includes("*")))))
      )
        reason = "recursive or wildcard deletion";
      else if (head === "chmod" && (wildcard || rest.some((w) => /777|\+s|-R/.test(w))))
        reason = "permission changes";
      else if (
        INTERPRETERS.has(head) &&
        wildcard && // an exact "python -c '...'" runs that one piece of code
        (rest.length === 0 ||
          rest.some((w) => /^-(c|e|-eval|Command|EncodedCommand)$/i.test(w)) ||
          (head === "docker" && rest[0] === "run"))
      )
        reason = `"${head}" with arbitrary arguments can execute any code`;
      else if (head === "find" && wildcard && rest.length === 0)
        reason = '"find" with arbitrary arguments can execute commands via -exec';
      else if (head === "git" && rest[0] === "config" && wildcard)
        reason = "git config can set hooks/aliases that execute commands";
      if (reason) {
        out.push({
          title: `Dangerous command auto-approved ("${r.raw}")`,
          detail: reason.charAt(0).toUpperCase() + reason.slice(1) + ".",
          confidence: "high",
          evidence: [evidenceAt(r.doc, r.path, `"${r.raw}" in permissions.allow`)],
        });
      }
    }
    return out;
  },
});

// ---------------------------------------------------------------------------

export const secretFilesNotDenied = defineRule({
  meta: {
    id: "NIV-014",
    name: "Secret files are not explicitly denied",
    defaultSeverity: "LOW",
    method: "heuristic",
    appliesTo: ["claude-code-settings"],
    description:
      "Project Claude Code settings exist, but none of them deny reading environment files such as .env.",
    risk: "Without a deny rule, the agent may read .env files during normal exploration and include secrets in its context, logs, or outbound requests. This is a missing defence-in-depth control rather than a confirmed exposure.",
    remediation:
      'Add deny rules such as "Read(./.env)", "Read(./.env.*)" and "Read(./secrets/**)" to .claude/settings.json so they apply to every collaborator.',
  },
  evaluate(ctx) {
    const projectDocs = ctx.documents.filter((d) => d.source.kind === "claude-code-settings");
    if (projectDocs.length === 0) return [];
    const relevantDocs = ctx.includeUserConfig ? claudeDocs(ctx.documents) : projectDocs;
    const denies = relevantDocs.flatMap(permissionRulesOf).filter((r) => r.list === "deny");
    const covered = denies.some(
      (r) =>
        (r.tool === "Read" || r.tool === "*") &&
        (r.specifier === undefined || /\.env/.test(r.specifier)),
    );
    if (covered) return [];
    const doc = projectDocs[0]!;
    return [
      {
        title: "No deny rule for .env files in project settings",
        confidence: "medium",
        detail: ctx.includeUserConfig
          ? undefined
          : "User-level and managed settings were not in scope; a deny rule may exist there. Re-run with --include-user-config to check.",
        evidence: [
          evidenceAt(
            doc,
            ["permissions"],
            "permissions.deny does not contain a Read rule for .env files",
          ),
        ],
      },
    ];
  },
});
