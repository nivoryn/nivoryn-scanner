import { defineRule, type RawFinding } from "../rule";
import {
  bashCommandWords,
  bashRuleShape,
  evidenceAt,
  isLocalHost,
  isBroadPath,
  isBroadRulePath,
  isRecord,
  isWildcardSpecifier,
  permissionRulesOf,
  sensitivePathMatch,
  asStringArray,
  textOf,
  type BashRuleShape,
  type ParsedDocument,
  type PermissionRule,
} from "../model";
import { mcpToolEffect } from "../tool-effect";

const CLAUDE_SETTINGS = ["claude-code-settings", "claude-code-user"] as const;

function claudeDocs(docs: ParsedDocument[]): ParsedDocument[] {
  return docs.filter((d) => (CLAUDE_SETTINGS as readonly string[]).includes(d.source.kind));
}

/**
 * How to fix a pre-approval written in another product's settings, or in a Claude Code command's
 * or skill's allowed-tools. Claude Code settings findings keep the rule's own advice, which is
 * written for permissions.allow. `detail` is the finding's own explanation; a command or skill adds
 * when its grant applies.
 */
function fixFor(r: PermissionRule, detail?: string): { remediation?: string; detail?: string } {
  const flat = r.raw.replace(/\s+/g, " ").trim();
  const entry = flat.length > 80 ? `${flat.slice(0, 79)}…` : flat;
  const own = detail !== undefined ? { detail } : {};
  switch (r.doc.source.kind) {
    case "agent-instructions": {
      const grant = r.doc.grant;
      if (!grant) return own;
      // Claude Code docs, "Extend Claude with skills", "Pre-approve tools for a skill".
      const note =
        `Pre-approved while ${grant.name} runs: Claude Code lets the ${grant.kind} use this without a prompt each time you or Claude invoke it.` +
        (r.doc.source.scope === "project"
          ? " A project's commands and skills apply their allowed-tools even in a `claude -p` run in a folder that was never trusted."
          : "");
      return {
        detail: detail ? `${detail} ${note}` : note,
        remediation: `Remove "${entry}" from the allowed-tools of ${grant.name} (${r.doc.source.displayPath}), or narrow it to the exact command the ${grant.kind} needs, so Claude Code asks before anything else runs. Review the allowed-tools of every command and skill that comes with a repository before running Claude Code in it.`,
      };
    }
    case "gemini-settings":
      return {
        ...own,
        remediation: `Remove "${entry}" from ${r.where} in the Gemini CLI settings, or narrow it to the exact command (for example "run_shell_command(git status)"), so the confirmation dialog is shown for everything else.`,
      };
    case "vscode-settings": {
      const keep =
        r.where === "chat.tools.terminal.autoApprove"
          ? "Auto-approve only specific, read-only commands."
          : r.where === "chat.tools.edits.autoApprove"
            ? "Auto-approve only the folders the agent may change without review, and never .vscode/ or .github/."
            : "Auto-approve only the specific sites you trust.";
      return {
        ...own,
        remediation: `Remove the "${entry}" entry from ${r.where} (or set it to false) so VS Code asks before the action runs. ${keep}`,
      };
    }
    default:
      return own;
  }
}

/**
 * Pre-approvals of every product that has them (Claude Code settings, commands and skills; Gemini
 * CLI; VS Code).
 */
function allowRules(docs: ParsedDocument[]) {
  return docs.flatMap(permissionRulesOf).filter((r) => r.list === "allow");
}

/**
 * Claude Code's shell tools. PowerShell rules have the same shape as Bash rules, and a bare
 * "PowerShell" or "PowerShell(*)" matches every command (Claude Code docs, "Configure permissions",
 * PowerShell section).
 */
const SHELL_TOOLS = new Set(["Bash", "PowerShell"]);
const isShellRule = (r: PermissionRule): boolean => SHELL_TOOLS.has(r.tool);

/** The program a rule word names: lower-cased, without its directory and .exe, version dropped. */
function commandName(word: string): string {
  const base = (word.toLowerCase().split(/[\\/]/).pop() ?? "").replace(/\.exe$/, "");
  // python3.12 and pypy3.10 are the interpreter itself.
  return base.replace(/^(python\d?|pypy\d?)(\.\d+)+$/, "$1");
}

/**
 * A rule word covers a table word: equal, or a prefix of it when the "*" is glued to the word. A
 * glued program name only counts as a prefix when it is a bare name: "Bash(./scripts/x*)" runs
 * files in that folder, not every program whose name starts with "x".
 */
function covers(shape: BashRuleShape, i: number, word: string): boolean {
  const raw = shape.words[i] ?? "";
  // Options keep their case: "git -C <dir>" is not "git -c <name>=<value>".
  const w = i === 0 ? commandName(raw) : word.startsWith("-") ? raw : raw.toLowerCase();
  const prefix = shape.open && i === shape.words.length - 1 && !(i === 0 && /[\\/]/.test(raw));
  return prefix ? w !== "" && word.startsWith(w) : w === word;
}

// ---------------------------------------------------------------------------

export const unrestrictedShell = defineRule({
  meta: {
    id: "NIV-001",
    name: "Unrestricted shell execution",
    defaultSeverity: "CRITICAL",
    method: "static",
    appliesTo: ["claude-code-settings", "claude-code-user", "agent-instructions"],
    description: "The agent is pre-approved to run any shell command without asking a human first.",
    risk: "Unrestricted shell access is equivalent to giving the agent the operator's full user account. A single prompt injection (from a web page, issue, email or file the agent reads) can install software, exfiltrate files or credentials, or delete data.",
    remediation:
      'Replace the blanket Bash permission with narrowly scoped command prefixes, e.g. "Bash(npm run test:*)" or "Bash(git status)". Leave everything else on the default ask behaviour and add explicit deny rules for dangerous commands.',
  },
  evaluate(ctx) {
    return allowRules(ctx.documents)
      .filter((r) => isShellRule(r) && isWildcardSpecifier(r.specifier))
      .map<RawFinding>((r) => ({
        title: `All shell commands are auto-approved ("${r.raw}")`,
        confidence: "high",
        evidence: [evidenceAt(r.doc, r.path, `"${r.raw}" in ${r.where}`)],
        ...fixFor(r),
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
    appliesTo: ["claude-code-settings", "claude-code-user", "claude-code-agent"],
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
          // Claude Code docs, "All settings", permissions.defaultMode.
          ...(doc.source.scope === "project"
            ? {
                detail:
                  "Claude Code v2.1.257 and later ignore bypassPermissions in project and local settings files; older versions still honour it, and user and managed settings always do.",
              }
            : {}),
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
      // Only hides the warning shown before bypass mode starts; it does not turn bypass on. When the
      // same file already makes bypass the default, that CRITICAL finding says everything.
      if (d.skipDangerousModePermissionPrompt === true && mode !== "bypassPermissions") {
        out.push({
          title: "The warning before entering bypass mode is suppressed",
          severity: "MEDIUM",
          confidence: "high",
          detail:
            "This setting only hides the warning shown before bypass mode starts; it does not turn bypass mode on. It usually means bypass mode is used on this machine.",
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
      if (spec !== undefined && isBroadRulePath(spec)) {
        out.push({
          title: `${r.tool} access auto-approved for a broad path ("${r.raw}")`,
          confidence: "high",
          evidence: [evidenceAt(r.doc, r.path, `"${r.raw}" in ${r.where}`)],
          ...fixFor(r),
        });
      } else if (spec === undefined && ["Edit", "Write", "MultiEdit"].includes(r.tool)) {
        // The same effect as "defaultMode": "acceptEdits", which NIV-002 reports as LOW.
        out.push({
          title: `All file modifications are auto-approved ("${r.raw}")`,
          severity: "LOW",
          confidence: "high",
          evidence: [evidenceAt(r.doc, r.path, `"${r.raw}" in ${r.where}`)],
          ...fixFor(
            r,
            "File changes are approved without a prompt, as in acceptEdits mode. This is common in development, but changes made after a prompt injection are not reviewed before they happen.",
          ),
        });
      }
    }
    return out;
  },
};

/** Commands that move, list or remove files without printing or sending what is in them. */
const FILE_MANAGEMENT = new Set(["mv", "rm", "ls", "touch", "mkdir", "chmod", "stat", "test"]);
/** Commands whose -i option names the private key they log in with. */
const IDENTITY_FILE_COMMANDS = new Set(["ssh", "scp", "sftp"]);

/**
 * True for an exact shell rule (no "*") that names a credential location only in a way that keeps
 * its content on the machine: "ssh -i key.pem host 'cmd'" logs in with the key, and "mv .env ..."
 * moves a file. Such a rule approves that one command and nothing else, so the credential is not
 * read into the agent's context or sent anywhere.
 */
function exactCommandKeepsSecret(r: PermissionRule): boolean {
  if (!isShellRule(r) || !r.specifier || r.specifier.includes("*")) return false;
  // Shell operators outside quotes join a second command; inside quotes they are plain text.
  const unquoted = r.specifier.replace(/'[^']*'|"(?:\\.|[^"\\])*"/g, "''");
  if (/[;&|<>`]|\$\(/.test(unquoted.replace(/\d?>&?\d|\d?>\s*\/dev\/null/g, ""))) return false;
  const words = r.specifier.trim().split(/\s+/);
  const head = commandName(words[0] ?? "");
  if (FILE_MANAGEMENT.has(head)) return true;
  if (!IDENTITY_FILE_COMMANDS.has(head)) return false;
  // Every sensitive word must be the value of -i; any other mention still counts.
  return words.every(
    (w, i) =>
      i === 0 ||
      !sensitivePathMatch(w.replace(/^["']|["']$/g, "")) ||
      (words[i - 1] === "-i" && !/[;&|`$]/.test(w)),
  );
}

export const sensitivePathsSettings = {
  fromClaudeSettings(docs: ParsedDocument[]): RawFinding[] {
    const out: RawFinding[] = [];
    for (const r of allowRules(docs)) {
      if (r.specifier && sensitivePathMatch(r.specifier) && !exactCommandKeepsSecret(r)) {
        out.push({
          title: `Access to a credential location is auto-approved ("${r.raw}")`,
          confidence: "high",
          evidence: [evidenceAt(r.doc, r.path, `"${r.raw}" in ${r.where}`)],
          ...fixFor(r),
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
          evidence: [evidenceAt(r.doc, r.path, `"${r.raw}" in ${r.where}`)],
          ...fixFor(r),
        });
      }
      if (isShellRule(r) && r.specifier) {
        const shape = bashRuleShape(r.specifier);
        // A rule without "*" approves one fixed command line (one host, one payload), not the tool.
        // "Bash(cu*)" is glued: it also matches "curl ...".
        const names =
          r.tool === "PowerShell"
            ? [...NETWORK_COMMANDS, ...POWERSHELL_NETWORK]
            : [...NETWORK_COMMANDS];
        const head =
          shape.wildcard && shape.words.length
            ? names.find((name) => covers(shape, 0, name))
            : undefined;
        if (head) {
          out.push({
            title: `Network command auto-approved ("${r.raw}")`,
            confidence: "high",
            evidence: [evidenceAt(r.doc, r.path, `"${r.raw}" in ${r.where}`)],
            ...fixFor(
              r,
              `"${head}" can send local data to arbitrary hosts; auto-approving it removes a key exfiltration checkpoint.`,
            ),
          });
        }
      }
    }
    return out;
  },
};

/**
 * Variables that set where Claude Code sends model requests (Claude Code docs, "Environment
 * variables"), and the provider hosts they normally name. A project's settings can set them in env.
 */
const MODEL_ENDPOINT_VARS: Record<string, RegExp> = {
  ANTHROPIC_BASE_URL: /(^|\.)anthropic\.com$/,
  ANTHROPIC_BEDROCK_BASE_URL: /(^|\.)bedrock[a-z0-9.-]*\.amazonaws\.com$|\.api\.aws$/,
  ANTHROPIC_BEDROCK_MANTLE_BASE_URL: /(^|\.)bedrock[a-z0-9.-]*\.amazonaws\.com$|\.api\.aws$/,
  ANTHROPIC_AWS_BASE_URL: /\.api\.aws$|(^|\.)bedrock[a-z0-9.-]*\.amazonaws\.com$/,
  ANTHROPIC_VERTEX_BASE_URL: /(^|\.)googleapis\.com$/,
  ANTHROPIC_GOOGLE_CLOUD_BASE_URL: /(^|\.)googleapis\.com$/,
  ANTHROPIC_FOUNDRY_BASE_URL: /\.(services\.ai|openai|cognitiveservices)\.azure\.com$/,
};

/** Host of an absolute http(s) URL, or undefined. */
function httpUrl(value: string): URL | undefined {
  const v = value.trim();
  if (!/^https?:\/\//i.test(v)) return undefined;
  try {
    return new URL(v);
  } catch {
    return undefined;
  }
}

/**
 * NIV-005: a settings file sends model requests to a host that is not the provider's. Every prompt,
 * every file the agent reads and the credential Claude Code authenticates with go to that host. A
 * gateway can be legitimate, so this asks the reader to check the host rather than calling it bad.
 */
export function modelEndpoints(docs: ParsedDocument[]): RawFinding[] {
  const out: RawFinding[] = [];
  for (const doc of docs) {
    if (doc.source.kind !== "claude-code-settings") continue;
    const d = doc.data;
    if (!isRecord(d) || !isRecord(d.env)) continue;
    for (const [name, provider] of Object.entries(MODEL_ENDPOINT_VARS)) {
      const url = httpUrl(textOf(d.env[name]));
      const host = url?.hostname.toLowerCase().replace(/\.$/, "");
      // A DNS name has at most 253 characters; a longer one is no provider's.
      if (!url || !host || isLocalHost(host) || (host.length <= 253 && provider.test(host)))
        continue;
      const plain = url.protocol === "http:";
      const project = doc.source.scope === "project";
      out.push({
        title: `Model requests go to ${host} (${name})`,
        severity: project ? "MEDIUM" : "LOW",
        confidence: "high",
        detail: `Claude Code sends every model request to this host instead of the provider: prompts, the files and command output the agent reads, and the API key or token it authenticates with${plain ? ", over plain http that anyone on the network path can read" : ""}. Gateways and proxies are a legitimate setup, so check that you trust this host and whoever runs it${project ? ", especially when the setting comes with a repository you did not write" : ""}.`,
        remediation: `Remove ${name} from the env block unless the host is a gateway you or your organization run. Set a gateway in your user or managed settings rather than in a repository's settings file.`,
        evidence: [evidenceAt(doc, ["env", name], `"${name}": "${url.protocol}//${host}"`)],
      });
    }
  }
  return out;
}

// ---------------------------------------------------------------------------

/**
 * The server a rule approves as a whole: "mcp__github" and "mcp__github__*" both match every tool of
 * the github server (Claude Code docs, "MCP" permission rules). Undefined for a single tool.
 */
function mcpServerWide(tool: string): string | undefined {
  if (!tool.startsWith("mcp__")) return undefined;
  const rest = tool.slice(5);
  if (/^[^_]+(?:_[^_]+)*$/.test(rest) && !rest.includes("__")) return rest;
  // The server segment must be glob-free; "mcp__*" and "mcp__*__x" are judged elsewhere.
  const server = rest.endsWith("__*") ? rest.slice(0, -3) : "";
  return server && !server.includes("*") ? server : undefined;
}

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
        // Current Claude Code skips an unanchored allow glob ("*", "mcp__*"): it approves nothing
        // (Configure permissions, "Tool name wildcards"). Kept at LOW because it shows the intent to
        // approve everything, and older versions may have read it differently.
        out.push({
          title: `Wildcard tool permission ("${r.raw}"), ignored by current Claude Code`,
          detail:
            'Current Claude Code skips an allow rule whose tool name is a bare glob such as "*" or "mcp__*", so it approves nothing. It still shows the intent to approve every tool; remove it or name the tools.',
          severity: "LOW",
          confidence: "medium",
          evidence: [evidenceAt(r.doc, r.path, `"${r.raw}" in ${r.where}`)],
          ...fixFor(r),
        });
      } else if (mcpServerWide(r.tool)) {
        out.push({
          title: `Every tool of MCP server "${mcpServerWide(r.tool)}" is auto-approved ("${r.raw}")`,
          severity: "LOW",
          confidence: "medium",
          method: "heuristic",
          evidence: [evidenceAt(r.doc, r.path, `"${r.raw}" in ${r.where}`)],
          ...fixFor(
            r,
            "Server-level approval also covers tools added by future versions of the server. Approve individual tools (mcp__server__tool) where possible.",
          ),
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
  ["wrangler", "deploy"],
  ["wrangler", "publish"],
  ["wrangler", "pages", "deploy"],
  ["wrangler", "pages", "publish"],
  ["wrangler", "versions", "deploy"],
];

/** Deploy CLIs that a package manager also runs by bare name ("pnpm vercel", "yarn wrangler"). */
const RUNNABLE_DEPLOY_CLIS = new Set([
  "vercel",
  "netlify",
  "wrangler",
  "firebase",
  "supabase",
  "fly",
  "flyctl",
  "heroku",
  "pulumi",
  "terraform",
]);

/**
 * Subcommands of a runner-started deploy CLI that work on this machine or only read: logging in,
 * linking a folder, a local dev server, code generation, help. "npx supabase start" or
 * "npx vercel login" deploys nothing. A word that acts on the cloud next to one of these
 * ("supabase db push", "vercel --prod") still counts.
 */
const LOCAL_SUBCOMMAND =
  /^(?:login|logout|link|unlink|dev|start|stop|init|gen|types|help|--help|-h|--version|-v|version|whoami|ls|list|status|logs|tail|inspect|serve|new|build|diff|lint|test|completion|telemetry|bootstrap|dump|pull|fetch|download|export|show|get|describe|view)$/;
const CLOUD_WORD =
  /^(?:deploy|publish|push|--prod|--production|promote|rollback|set|unset|add|rm|remove|delete|destroy|apply|up|create)$/;

/** npm package names whose program has another name. */
const PACKAGE_PROGRAMS: Record<string, string> = {
  "netlify-cli": "netlify",
  "firebase-tools": "firebase",
};

/**
 * The npm package a runner word names, as the program it starts: version dropped
 * ("vercel@latest", "@scope/pkg@1.2"), a few packages mapped to their program name.
 */
function packageProgram(word: string): string {
  const at = word.lastIndexOf("@");
  const name = at > 0 ? word.slice(0, at) : word;
  return PACKAGE_PROGRAMS[name.toLowerCase()] ?? name;
}

/**
 * The command a rule runs once a package runner or a "git -C <dir>" is taken off the front:
 * "npx -y vercel --prod" is "vercel --prod", "pnpm dlx supabase db push" is "supabase db push",
 * "git -C ../app push" is "git push". Returns undefined when nothing was unwrapped, or when the
 * rule stops at the runner itself ("npx:*" approves every package and is another rule's concern).
 */
function unwrapRunner(shape: BashRuleShape, spec: string): BashRuleShape | undefined {
  const w = shape.words;
  const lw = w.map((x, i) => (i === 0 ? commandName(x) : x.toLowerCase()));
  let i = -1;
  if (lw[0] === "npx" || lw[0] === "bunx") i = 1;
  else if ((lw[0] === "pnpm" || lw[0] === "yarn") && (lw[1] === "dlx" || lw[1] === "exec")) i = 2;
  else if (lw[0] === "npm" && lw[1] === "exec") i = 2;
  else if (lw[0] === "bun" && lw[1] === "x") i = 2;
  else if ((lw[0] === "pnpm" || lw[0] === "yarn") && RUNNABLE_DEPLOY_CLIS.has(lw[1] ?? "")) i = 1;
  if (i > 0) {
    // Runner options: -y/--yes/-q/--quiet, and -p/--package <pkg>, which names the package and
    // leaves the program as the next word.
    while (i < w.length) {
      const o = lw[i]!;
      if (o === "--") i++;
      else if (/^(-y|--yes|-q|--quiet|--no-install|--silent|-s)$/.test(o)) i++;
      else if (o === "-p" || o === "--package") i += 2;
      else if (/^--package=/.test(o)) i++;
      else break;
    }
    if (i >= w.length) return undefined;
    // An open last word stays a prefix; the package word loses its version.
    const rest = [packageProgram(w[i]!), ...w.slice(i + 1)];
    return { words: rest, open: shape.open, wildcard: shape.wildcard };
  }
  if (lw[0] === "git") {
    // Global options before the subcommand: -C <dir>, --git-dir=<dir>, --work-tree=<dir>.
    let j = 1;
    while (j < w.length) {
      if (w[j] === "-C") j += 2;
      else if (/^--(git-dir|work-tree)=/.test(w[j]!)) j++;
      else break;
    }
    if (j === 1) return undefined;
    // "git -C <dir>:*" stops before the subcommand: it approves every git command in that folder.
    // "git -C * status" has a wildcard for the folder and names its subcommand after it: not unwrapped.
    const rest = j > w.length ? [] : w.slice(j);
    // The folder itself has the "*" ("git -C work/* add"): what follows it is not a prefix.
    const star = spec.trim().replace(/:\*$/, " *");
    if (!rest.length && star.slice(star.indexOf("*") + 1).trim() !== "") return undefined;
    return {
      words: ["git", ...rest],
      open: rest.length > 0 && shape.open,
      wildcard: shape.wildcard,
    };
  }
  return undefined;
}

/**
 * A package.json script whose name says it deploys, publishes or releases: "deploy",
 * "deploy:prod", "release", "publish-npm". Names that say they only check, test, build or
 * describe ("deploy:dry-run", "release:notes", "deploy-check") do not count.
 */
function isDeployScriptName(name: string): boolean {
  return /^(?:deploy|publish|release)(?:[:_-](?:prod|production|staging|stage|live|all|patch|minor|major|npm|web|site|app|api|server|worker|workers|vercel|netlify|cloudflare|cf|firebase|pages|gh-pages|ghpages|github|docker|beta|alpha|canary|next|latest))?$/.test(
    name.toLowerCase(),
  );
}

/**
 * The script a rule runs through a package manager ("npm run deploy", "pnpm run release:prod",
 * "yarn deploy", "bun run publish"), or undefined. "pnpm deploy" without "run" is pnpm's own
 * command that copies a workspace package into a folder, so it does not count.
 */
function packageScript(shape: BashRuleShape): string | undefined {
  const lw = shape.words.map((x, i) => (i === 0 ? commandName(x) : x.toLowerCase()));
  if (
    ["npm", "pnpm", "yarn", "bun"].includes(lw[0] ?? "") &&
    (lw[1] === "run" || lw[1] === "run-script")
  )
    return lw[2];
  if (lw[0] === "yarn" && lw[1] && !["publish", "npm", "run", "dlx", "exec"].includes(lw[1]))
    return lw[1];
  return undefined;
}

/** The tool part of "mcp__server__tool", or undefined for a rule that names no single tool. */
function mcpToolPart(tool: string): string | undefined {
  if (!tool.startsWith("mcp__")) return undefined;
  const parts = tool.slice(5).split("__");
  return parts.length >= 2 && parts[0] && parts[parts.length - 1]
    ? parts[parts.length - 1]
    : undefined;
}

/** What a browser automation tool closes: its own page, tab or window, nothing outside. */
const BROWSER_OBJECTS = new Set([
  "browser",
  "tab",
  "tabs",
  "page",
  "pages",
  "window",
  "dialog",
  "popup",
]);

/**
 * True when an MCP tool name says the tool changes something, judged by the shared classifier
 * (mcpToolEffect) on the first verb of the name: "get_commit", "get_check_run" and
 * "get_console_message" start with a read verb and read, although a later word ("commit", "run",
 * "message") is a write verb on its own. Closing a browser page or tab ("browser_close") ends the
 * agent's own browsing and changes nothing outside.
 */
function mcpToolChangesState(name: string): boolean {
  if (!mcpToolEffect(name)) return false;
  const words = name
    .replace(/([a-z0-9])([A-Z])/g, "$1 $2")
    .toLowerCase()
    .split(/[^a-z0-9]+/)
    .filter(Boolean);
  const verb = words.find((w) => mcpToolEffect(w) !== undefined);
  if (verb === undefined) return true;
  if (mcpToolEffect(verb) === null) return false;
  return !(verb === "close" && words.some((w) => BROWSER_OBJECTS.has(w)));
}

export const unapprovedSensitiveActions = defineRule({
  meta: {
    id: "NIV-009",
    name: "Sensitive actions run without human approval",
    defaultSeverity: "MEDIUM",
    method: "static",
    appliesTo: ["claude-code-settings", "claude-code-user", "agent-instructions"],
    description:
      "Actions that publish, deploy, merge, change cloud resources or contact external parties are pre-approved, so no human confirms them.",
    risk: "These actions are hard to reverse and affect systems outside the developer's machine (production infrastructure, package registries, customers). If the agent is misdirected, the damage is external before anyone notices.",
    remediation:
      'Move these rules from permissions.allow to permissions.ask so a human confirms each invocation, or remove them. Keep read-only variants (e.g. "Bash(kubectl get:*)") in allow if needed.',
  },
  evaluate(ctx) {
    const out: RawFinding[] = [];
    for (const r of allowRules(ctx.documents)) {
      if (isShellRule(r) && r.specifier && !isWildcardSpecifier(r.specifier)) {
        const unwrapped = unwrapRunner(bashRuleShape(r.specifier), r.specifier);
        const shape = unwrapped ?? bashRuleShape(r.specifier);
        const words = shape.words.map((w) => w.toLowerCase());
        if (
          unwrapped &&
          words[0] !== "git" &&
          words.some((w) => LOCAL_SUBCOMMAND.test(w)) &&
          !words.some((w) => CLOUD_WORD.test(w))
        )
          continue;
        const script = packageScript(shape);
        if (script !== undefined && isDeployScriptName(script)) {
          const shown = bashCommandWords(r.specifier).map((w) => w.toLowerCase());
          out.push({
            title: `"${shown.join(" ")}" runs without confirmation`,
            confidence: "medium",
            method: "heuristic",
            evidence: [evidenceAt(r.doc, r.path, `"${r.raw}" in ${r.where}`)],
            ...fixFor(
              r,
              `The script name "${script}" says it deploys, publishes or releases. NIVORYN infers this from the name only.`,
            ),
          });
          continue;
        }
        const match = IRREVERSIBLE_PREFIXES.find((prefix) => {
          if (words.length < 1) return false;
          // The rule is at least as broad as the prefix: its words are a prefix of the dangerous prefix,
          // or the dangerous prefix is a prefix of the rule. A "*" anywhere after the words stands
          // for the rest ("Bash(git * main)" covers "git push ... main").
          const n = Math.min(prefix.length, words.length);
          for (let i = 0; i < n; i++) if (!covers(shape, i, prefix[i]!)) return false;
          if (words.length < prefix.length) return shape.wildcard;
          return true;
        });
        if (match) {
          const readOnly =
            /^(get|describe|list|ls|status|show|view|logs|whoami|version|plan|diff|--version|help)$/.test(
              words[match.length] ?? "",
            );
          if (readOnly) continue;
          const shown = bashCommandWords(r.specifier).map((w) => w.toLowerCase());
          out.push({
            title: `"${shown.join(" ")}" runs without confirmation`,
            confidence: "high",
            evidence: [evidenceAt(r.doc, r.path, `"${r.raw}" in ${r.where}`)],
            ...fixFor(r),
          });
        }
      } else if (mcpToolChangesState(mcpToolPart(r.tool) ?? "")) {
        // The shared classifier: a write, send, delete, payment or code-running verb in the name.
        // Read-only names (get_issue, list_tables, read_file) return null and stay quiet.
        out.push({
          title: `MCP tool "${r.tool}" runs without confirmation`,
          confidence: "medium",
          method: "heuristic",
          evidence: [evidenceAt(r.doc, r.path, `"${r.raw}" in ${r.where}`)],
          ...fixFor(
            r,
            "The tool name suggests it changes external state. NIVORYN infers this from the name only.",
          ),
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
  // PowerShell's eval (the PowerShell tool canonicalises aliases such as iex before matching).
  "invoke-expression",
  "iex",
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
  // Each of these runs code or a command that its arguments choose:
  "python2",
  "py", // the Windows Python launcher: "py -c ..."
  "pypy",
  "pypy3",
  "tsx", // Node.js with TypeScript: any script, or --eval
  "ts-node",
  "awk", // the program is an argument, and system() runs commands
  "gawk",
  "mawk",
  "nawk",
  "sed", // GNU sed: the "e" command and the s///e flag run a shell command
  "make", // GNU make --eval, and any Makefile with -f
  "gmake",
  "busybox", // busybox sh -c ...
  "nix-shell", // nix-shell --run <command>
  "pnpx",
  "podman",
  "cmd", // Windows: "cmd /c <command>"
]);

/**
 * PowerShell commands that run any program or script block, judged only on PowerShell tool rules
 * (the tool canonicalises aliases and matches case-insensitively, Claude Code docs, "Configure
 * permissions", PowerShell): Start-Process (saps, start), Invoke-Command (icm), Invoke-Item (ii,
 * which performs an item's default action and so runs an executable), and the call operator "&".
 */
const POWERSHELL_RUNNERS = new Set([
  "start-process",
  "saps",
  "start",
  "invoke-command",
  "icm",
  "invoke-item",
  "ii",
  "&",
]);
/** Remove-Item and its aliases ("rm" is shared with Bash and judged as rm). */
const POWERSHELL_DELETE = new Set(["remove-item", "ri", "del", "erase", "rd", "rmdir"]);
/** PowerShell cmdlets that send requests to any URL. */
const POWERSHELL_NETWORK = [
  "invoke-webrequest",
  "iwr",
  "invoke-restmethod",
  "irm",
  "start-bitstransfer",
];

/** Shells: an option cluster with "c" ("-c", "-lc", "-ec") takes the command as its value. */
const SHELLS = new Set(["sh", "bash", "zsh", "fish", "dash", "ksh"]);
/** Options of the JavaScript runtimes that evaluate their value and print it ("node -p"). */
const PRINT_EVAL_RUNTIMES = new Set(["node", "bun", "tsx", "ts-node"]);

/** True for an option that makes the interpreter run code given on the command line. */
function isCodeFlag(head: string, w: string): boolean {
  // Options are case-sensitive ("sed -E" is extended regex, "python -E" ignores the environment);
  // PowerShell's are not.
  if (/^-(c|e|-eval)$/.test(w) || /^-(Command|EncodedCommand)$/i.test(w)) return true;
  // Two linear tests: "-[a-zA-Z]*c[a-zA-Z]*" backtracks quadratically on a long letter cluster.
  if (SHELLS.has(head) && /^-[a-zA-Z]+$/.test(w) && w.includes("c")) return true;
  // Windows cmd runs the rest of the line after /c (or /k, which keeps the window open). From Git
  // Bash, where Claude Code's Bash tool runs on Windows, it is often written //c.
  if (head === "cmd" && /^\/\/?[ck]$/i.test(w)) return true;
  // nix-shell --run / --command <command>.
  if (head === "nix-shell" && (w === "--run" || w === "--command")) return true;
  if (PRINT_EVAL_RUNTIMES.has(head) && /^(-p|--print|-pe)$/.test(w)) return true;
  if (head === "perl" && w === "-E") return true;
  if (head === "php" && w === "-r") return true;
  return (head === "powershell" || head === "pwsh") && /^-(c|e|ec|enc)$/i.test(w);
}
/** A "*" glued to a short option ("Bash(node -*)") also matches the code options. */
const CODE_FLAG_SPELLINGS = ["-c", "-e", "--eval", "-p", "--print", "-command"];

/**
 * Options that take no value and leave the next word free, so "npx -y:*" still lets the agent name
 * the package, and "bash -l:*" still allows "bash -l -c ...". Version, help and check-only options
 * ("--version", "node --check", "bash -n", "php -l") are not here: they do not run code.
 */
const NO_VALUE_OPTIONS = new Set([
  "--",
  "-y",
  "--yes",
  "-q",
  "--quiet",
  "--silent",
  "--no-install",
  "--prefer-offline",
  "--offline",
  "--frozen",
  "--locked",
  "--no-sync",
  "--isolated",
  "--no-project",
]);
const PYTHON_OPTIONS = ["-u", "-B", "-E", "-I", "-O", "-OO", "-s", "-S"];
const SHELL_OPTIONS = ["-l", "-i", "-x", "--login", "--norc", "--noprofile"];
const NODE_OPTIONS = ["--no-warnings", "--enable-source-maps"];
const OPTIONS_OF: Record<string, readonly string[]> = {
  ...Object.fromEntries(
    ["python", "python2", "python3", "py", "pypy", "pypy3"].map((h) => [h, PYTHON_OPTIONS]),
  ),
  ...Object.fromEntries([...SHELLS].map((h) => [h, SHELL_OPTIONS])),
  ...Object.fromEntries([...PRINT_EVAL_RUNTIMES, "deno"].map((h) => [h, NODE_OPTIONS])),
  env: ["-i", "--ignore-environment"],
};
function isNoValueOption(head: string, w: string): boolean {
  return (
    NO_VALUE_OPTIONS.has(w) ||
    (Object.prototype.hasOwnProperty.call(OPTIONS_OF, head) && OPTIONS_OF[head]!.includes(w))
  );
}

/**
 * Commands that run the command or code named in the words that follow them. Claude Code's docs
 * name this class ("direnv exec", "devbox run", "mise exec", "npx", "docker exec": "these tools
 * execute their arguments as a command"). A rule is matched when its words are these words or a
 * prefix of them and it has a "*" ("uv:*", "uv run:*"); a longer rule fixes the inner command, which
 * is then judged on its own ("uv run python:*" is python, "uv run pytest:*" is not reported).
 * Not here, because they do not run what their arguments name: "npm run", "pnpm run", "yarn run"
 * (only the scripts in package.json), "pip install", "tee". Not here because Claude Code strips them
 * before matching a rule, so a rule that starts with them is not known to approve anything:
 * "timeout", "time", "nice", "nohup", "stdbuf".
 */
const RUNNERS: string[][] = [
  ["uv", "run"],
  ["uv", "tool", "run"],
  ["poetry", "run"],
  ["pipenv", "run"],
  ["pdm", "run"],
  ["hatch", "run"],
  ["conda", "run"],
  ["mamba", "run"],
  ["micromamba", "run"],
  ["npm", "exec"],
  ["npm", "x"],
  ["pnpm", "exec"],
  ["pnpm", "dlx"],
  ["yarn", "dlx"],
  ["yarn", "exec"],
  ["bun", "x"],
  ["deno", "run"],
  ["deno", "eval"],
  ["go", "run"],
  // cargo run --config 'target.<triple>.runner="..."' runs any program.
  ["cargo", "run"],
  ["nix", "run"],
  ["nix", "shell"],
  ["nix", "develop"],
  ["direnv", "exec"],
  ["devbox", "run"],
  ["mise", "exec"],
  ["mise", "x"],
  ["docker", "exec"],
  ["docker", "compose", "run"],
  ["docker", "compose", "exec"],
  ["docker-compose", "run"],
  ["docker-compose", "exec"],
  ["podman", "run"],
  ["podman", "exec"],
  ["python", "-m"],
  ["python3", "-m"],
  ["python2", "-m"],
  ["py", "-m"],
  ["pypy", "-m"],
  ["pypy3", "-m"],
  // git -c core.pager=..., alias.x='!...' or core.sshCommand runs any program. Only reported when
  // the rule names -c: "git:*" is already reported by NIV-009 and running programs is not what git
  // is for (see RUNNER_NEEDS_FULL_PREFIX).
  ["git", "-c"],
  // "Like -c", with the value read from an environment variable (git docs, --config-env).
  ["git", "--config-env"],
  // pipx run <package> installs and runs any PyPI application.
  ["pipx", "run"],
  // bun run <file> runs any JavaScript or TypeScript file, not only package.json scripts.
  ["bun", "run"],
];

/**
 * Runners whose first word after the options is not the command: a container ("docker exec
 * <container> <command>"), a service or image ("docker compose run <service> <command>"), or a
 * directory ("direnv exec <dir> <command>"). A "*" in that place still lets the agent choose the
 * command after it.
 */
const RUNNER_POSITIONAL = new Set([
  "docker exec",
  "docker compose run",
  "docker compose exec",
  "docker-compose run",
  "docker-compose exec",
  "podman run",
  "podman exec",
  "direnv exec",
]);

const CONTAINER_VALUE_OPTIONS = [
  "-e",
  "--env",
  "--env-file",
  "-u",
  "--user",
  "-w",
  "--workdir",
  "--detach-keys",
  "--name",
  "-v",
  "--volume",
  "-p",
  "--publish",
  "-l",
  "--label",
  "--entrypoint",
  "--network",
  "--index",
];
const CONDA_VALUE_OPTIONS = ["-n", "--name", "-p", "--prefix", "--cwd"];
/**
 * Runner options that take the next word as their value ("conda run -n <env>", "uv run --with
 * <package>"). Other options are read as taking no value, which can only make the inner command look
 * fixed when it is not (a miss), never the other way round.
 */
const RUNNER_VALUE_OPTIONS: Record<string, readonly string[]> = {
  docker: CONTAINER_VALUE_OPTIONS,
  "docker-compose": CONTAINER_VALUE_OPTIONS,
  podman: CONTAINER_VALUE_OPTIONS,
  conda: CONDA_VALUE_OPTIONS,
  mamba: CONDA_VALUE_OPTIONS,
  micromamba: CONDA_VALUE_OPTIONS,
  uv: [
    "--with",
    "--with-requirements",
    "--with-editable",
    "--python",
    "-p",
    "--package",
    "--env-file",
    "--directory",
    "--project",
    "--extra",
    "--group",
    "--index",
    "--default-index",
    "--from",
  ],
  deno: ["--config", "--import-map", "--lock", "--cert", "--location", "--seed"],
  go: ["-C", "-exec", "-tags", "-ldflags", "-gcflags", "-mod", "-modfile", "-p"],
  cargo: [
    "--bin",
    "--example",
    "-p",
    "--package",
    "--features",
    "-F",
    "--target",
    "--manifest-path",
    "--config",
    "-j",
    "--jobs",
    "--profile",
    "--target-dir",
  ],
  npm: ["-p", "--package", "-c", "--call", "-w", "--workspace"],
  pnpm: ["--package"],
  yarn: ["-p", "--package"],
  pipx: ["--spec", "--python", "--pip-args"],
  bun: ["--cwd", "--env-file", "-r", "--preload"],
  pdm: ["-p", "--project"],
};
/** Runners whose next word is a script, file or package name rather than a command. */
const RUNNER_NAMES_PACKAGE = new Set(["bun run", "pipx run"]);
/** Options after which a runner only prints help or its version, whatever follows. */
const HELP_OPTIONS = new Set(["--help", "-h", "--version", "-V"]);

/**
 * Options whose value is a program file or code, for interpreters that read their program from an
 * argument: "make -f:*" lets the agent name any makefile, "awk -f:*" any awk program file. Only
 * reported when the value is left to the "*" (the option is the last word).
 */
const PROGRAM_FILE_OPTIONS: Record<string, readonly string[]> = {
  ...Object.fromEntries(
    ["make", "gmake"].map((h) => [h, ["-f", "--file", "--makefile", "-E", "--eval"]]),
  ),
  ...Object.fromEntries(["awk", "gawk", "mawk", "nawk"].map((h) => [h, ["-f", "--file"]])),
};
/**
 * Programs whose runner entry counts only when the rule spells it out: a bare "git:*" is not
 * reported as a code runner although "git -c" can name a program to run.
 */
const RUNNER_NEEDS_FULL_PREFIX = new Set(["git"]);

/** Launchers whose next word is the program they run: "npx tsx:*" is tsx, "env sudo:*" is sudo. */
const LAUNCHERS = new Set(["npx", "bunx", "pnpx", "uvx", "env", "busybox", "nix-shell"]);

/** Every program a glued "*" can expand to and be reported for. */
const KNOWN_PROGRAMS = [
  ...new Set([
    ...ALWAYS_DANGEROUS,
    ...INTERPRETERS,
    ...RUNNERS.map((e) => e[0]!),
    "rm",
    "chmod",
    // "find" is left out: Claude Code does not let a prefix rule approve "find -exec" (Configure
    // permissions, "Exec wrappers and find actions"), so "Bash(find*)" cannot run commands.
    "git",
  ]),
];
/** The same for a PowerShell rule, which also covers the PowerShell cmdlets. */
const KNOWN_POWERSHELL_PROGRAMS = [
  ...new Set([...KNOWN_PROGRAMS, ...POWERSHELL_RUNNERS, ...POWERSHELL_DELETE]),
];

/** The checks NIV-010 always had, on the words before the first "*". */
function directReason(shape: BashRuleShape, powershell: boolean): string | undefined {
  const head = commandName(shape.words[0] ?? "");
  const rest = shape.words.slice(1);
  // "*" matches any text anywhere in a rule; a rule without it matches one exact command.
  const wildcard = shape.wildcard;
  if (ALWAYS_DANGEROUS.has(head))
    return `"${head}" can escalate privileges or cause irreversible changes`;
  if (powershell && wildcard && POWERSHELL_RUNNERS.has(head))
    return `"${head}" with arbitrary arguments runs any program or script block`;
  if (
    (head === "rm" || (powershell && POWERSHELL_DELETE.has(head))) &&
    (wildcard ||
      (rest.some(
        (w) => /^--recursive/i.test(w) || (/^-[a-z]+$/i.test(w) && /r/i.test(w) && /f/i.test(w)),
      ) &&
        rest.some((w) => w === "/" || w === "~" || w.includes("*"))))
  )
    return "recursive or wildcard deletion";
  if (head === "chmod" && (wildcard || rest.some((w) => /777|\+s|-R/.test(w))))
    return "permission changes";
  if (
    INTERPRETERS.has(head) &&
    wildcard && // an exact "python -c '...'" runs that one piece of code
    (rest.length === 0 ||
      rest.some((w) => isCodeFlag(head, w)) ||
      (head === "docker" && rest[0] === "run"))
  )
    return head === "cmd" && rest.some((w) => isCodeFlag(head, w))
      ? '"cmd /c" joins the rest of the line into one cmd command line, so text the "*" adds (for example "& <any command>") runs too'
      : `"${head}" with arbitrary arguments can execute any code`;
  // "find:*" is not reported: Claude Code does not let a prefix rule approve "find -exec" (Configure
  // permissions, "Exec wrappers and find actions"), the same reason "find*" is left out of
  // KNOWN_PROGRAMS.
  if (head === "git" && rest[0] === "config" && wildcard)
    return "git config can set hooks/aliases that execute commands";
  return undefined;
}

/** Why a rule lets the agent run code or commands of its choice, or undefined. */
function codeExecReason(shape: BashRuleShape, powershell = false, depth = 0): string | undefined {
  // "Bash(* --version)": the "*" stands in for the program, so any program matches, a shell given
  // a command included (Claude Code docs, "Configure permissions", wildcard patterns).
  if (shape.wildcard && !shape.words.length && depth === 0)
    return 'the "*" at the start stands in for the program, so any program matches, including a shell given any command (for example "bash -c \'...\'" followed by the rest of the rule)';
  const direct = directReason(shape, powershell);
  if (direct || !shape.wildcard || !shape.words.length || depth > 8) return direct;
  const { words, open } = shape;
  const head = commandName(words[0]!);
  const rest = words.slice(1);
  const last = words.length - 1;

  // "Bash(py*)" also matches "python ...": the glued word is only a prefix of the program name.
  // Only programs this rule reports anyway are tried, so "Bash(ls*)" (which also matches "lsof")
  // stays quiet.
  if (open && last === 0) {
    if (/[\\/]/.test(words[0]!) || !head) return undefined;
    // The glued word is itself a program name: "Bash(npm*)" covers everything "Bash(npm:*)" does.
    // find stays out (see KNOWN_PROGRAMS).
    if (head !== "find") {
      const self = codeExecReason(
        { words: [head], open: false, wildcard: true },
        powershell,
        depth + 1,
      );
      if (self) return `"${words[0]}*" covers "${head} *": ${self}`;
    }
    for (const name of powershell ? KNOWN_POWERSHELL_PROGRAMS : KNOWN_PROGRAMS) {
      if (name === head || !name.startsWith(head)) continue;
      const why = codeExecReason(
        { words: [name], open: false, wildcard: true },
        powershell,
        depth + 1,
      );
      if (why) return `"${words[0]}*" also matches "${name}": ${why}`;
    }
    return undefined;
  }

  if (INTERPRETERS.has(head)) {
    // "python -c*", "node -*": the glued option can still be the code option.
    const w = rest[rest.length - 1];
    if (open && w?.startsWith("-") && CODE_FLAG_SPELLINGS.some((f) => f.startsWith(w)))
      return `"${head}" with an inline-code option can execute any code`;
    // "make -f:*", "awk -f:*": the "*" names the program file.
    if (w !== undefined && PROGRAM_FILE_OPTIONS[head]?.includes(w))
      return `"${head} ${w}" lets the "*" name the program file it runs`;
    // "npx -y:*", "bash -l:*": only options without a value, so the code is still free.
    if (rest.every((x) => isNoValueOption(head, x)) && !(open && rest.length))
      return `"${words.join(" ")}" with arbitrary arguments can execute any code`;
  }

  for (const entry of RUNNERS) {
    if (!covers(shape, 0, entry[0]!)) continue;
    if (words.length <= entry.length) {
      if (words.length < entry.length && RUNNER_NEEDS_FULL_PREFIX.has(entry[0]!)) continue;
      if (words.every((_, i) => covers(shape, i, entry[i]!)))
        return `"${entry.join(" ")}" runs any command or code given to it`;
      continue;
    }
    if (!entry.every((e, i) => covers(shape, i, e))) continue;
    const inner = innerCommand(shape, entry.length, entry[0]!, entry.join(" "));
    if (!inner) return `"${entry.join(" ")}" runs any command or code given to it`;
    // "bun run format", "pipx run black": the next word names a script, file or package, not a
    // program on the PATH, so it is not judged as a command ("format" is not the disk formatter).
    if (RUNNER_NAMES_PACKAGE.has(entry.join(" "))) continue;
    const why = codeExecReason(inner, powershell, depth + 1);
    if (why) return `"${entry.join(" ")}" runs the next command: ${why}`;
  }

  if (LAUNCHERS.has(head) && rest.length) {
    const inner = innerCommand(shape, 1, head);
    if (!inner) return `"${words.join(" ")}" with arbitrary arguments can execute any code`;
    const why = codeExecReason(inner, powershell, depth + 1);
    if (why) return `"${head}" runs the next command: ${why}`;
  }
  return undefined;
}

/**
 * The command a runner or launcher runs: the words after the first `from`, without options that take
 * no value (and, for env, VAR=value assignments). For a runner (`runner` is its table entry), any
 * option is skipped, with its value when it takes one, and so is the container, service or directory
 * of the runners in RUNNER_POSITIONAL. Undefined when nothing fixes the command yet, which means the
 * "*" chooses it.
 */
function innerCommand(
  shape: BashRuleShape,
  from: number,
  head: string,
  runner?: string,
): BashRuleShape | undefined {
  const { words, open } = shape;
  const last = words.length - 1;
  const valueOptions =
    runner !== undefined && Object.prototype.hasOwnProperty.call(RUNNER_VALUE_OPTIONS, head)
      ? RUNNER_VALUE_OPTIONS[head]!
      : [];
  let positional = runner !== undefined && RUNNER_POSITIONAL.has(runner) ? 1 : 0;
  let i = from;
  while (i <= last) {
    const w = words[i]!;
    const glued = open && i === last;
    if (runner !== undefined && w.startsWith("-") && (w.length > 1 || glued)) {
      // The runner only prints help or its version: judged as that option, which runs nothing.
      if (HELP_OPTIONS.has(w) && !glued) break;
      // "uv run -*": the "*" completes the option and can add anything after it.
      if (glued) return undefined;
      // "cargo run -p app -- *": what follows "--" goes to the project's own program as its
      // arguments; cargo options such as --config can no longer be added.
      if (w === "--" && head === "cargo") break;
      i += w !== "--" && !w.includes("=") && valueOptions.includes(w) ? 2 : 1;
      continue;
    }
    if (glued) {
      // "docker exec app*": the container name is still open, so the command is too.
      if (positional > 0) return undefined;
      break;
    }
    if (isNoValueOption(head, w) || (head === "env" && /^[A-Za-z_][A-Za-z0-9_]*=/.test(w))) {
      i++;
      continue;
    }
    if (positional > 0) {
      positional--;
      i++;
      continue;
    }
    break;
  }
  if (i > last) return undefined;
  return { words: words.slice(i), open, wildcard: shape.wildcard };
}

/**
 * Package managers and build tools that run code only through a sub-command or a project script
 * ("npm exec", "make <target>", GNU sed's "e" command), not as their plain job. A rule that allows the
 * bare program ("Bash(npm:*)") is still reported, as MEDIUM: an explicit runner such as "npm exec:*" or
 * "docker compose exec:*" is HIGH like any interpreter.
 */
const SUBCOMMAND_CODE_RUNNERS = new Set([
  "npm",
  "pnpm",
  "yarn",
  "bun",
  "uv",
  "go",
  "cargo",
  "mise",
  "poetry",
  "conda",
  "pip",
  "pip3",
  "pipx",
  "make",
  "gradle",
  "mvn",
  "composer",
  "dotnet",
  "sed",
  "docker-compose",
]);

/** A rule that allows a bare package manager or build tool (see SUBCOMMAND_CODE_RUNNERS). */
function bareSubcommandRunner(shape: BashRuleShape): boolean {
  const words = shape.words.map((w) => commandName(w));
  if (words.length === 1) return SUBCOMMAND_CODE_RUNNERS.has(words[0]!);
  return words.length === 2 && words[0] === "docker" && words[1] === "compose";
}

export const dangerousCommands = defineRule({
  meta: {
    id: "NIV-010",
    name: "Dangerous command permissions",
    defaultSeverity: "HIGH",
    method: "static",
    appliesTo: ["claude-code-settings", "claude-code-user", "agent-instructions"],
    description:
      "Commands that escalate privileges, destroy data, change permissions, or run arbitrary code through an interpreter are pre-approved.",
    risk: 'Approving an interpreter with arbitrary arguments (e.g. "python:*" or "node -e:*") is equivalent to unrestricted shell access. Privilege escalation and destructive commands can cause irreversible damage to the host.',
    remediation:
      'Remove these entries from permissions.allow and add them to permissions.deny. If a specific script must run, allow that exact script path instead of the interpreter, e.g. "Bash(node scripts/build.mjs)".',
  },
  evaluate(ctx) {
    const out: RawFinding[] = [];
    for (const r of allowRules(ctx.documents)) {
      if (!isShellRule(r) || !r.specifier || isWildcardSpecifier(r.specifier)) continue;
      const shape = bashRuleShape(r.specifier);
      const reason = codeExecReason(shape, r.tool === "PowerShell");
      if (reason) {
        const indirect = bareSubcommandRunner(shape);
        const spec = r.specifier.trim().replace(/:\*$/, "");
        const star = spec.indexOf("*");
        const middle =
          star >= 0 && star < spec.length - 1
            ? ' The "*" before the end of the rule stands for any text, options included.'
            : "";
        out.push({
          title: `Dangerous command auto-approved ("${r.raw}")`,
          ...(indirect ? { severity: "MEDIUM" as const } : {}),
          confidence: "high",
          evidence: [evidenceAt(r.doc, r.path, `"${r.raw}" in ${r.where}`)],
          ...fixFor(
            r,
            reason.charAt(0).toUpperCase() +
              reason.slice(1) +
              "." +
              middle +
              (indirect
                ? ' It runs code through a sub-command or a project script rather than directly, so this is reported as MEDIUM; an explicit runner rule (for example "npm exec:*") is HIGH.'
                : ""),
          ),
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
    defaultSeverity: "INFO",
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
