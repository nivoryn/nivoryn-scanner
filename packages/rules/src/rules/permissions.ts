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
  mcpServersOf,
  permissionRulesOf,
  sensitivePathMatch,
  asStringArray,
  textOf,
  type BashRuleShape,
  type ParsedDocument,
  type PermissionRule,
} from "../model";
import {
  approvedToolDetail,
  approvedToolKind,
  drivesLocalApp,
  namesHostedService,
  reachesOnlyTheUser,
} from "../approval-tools";
import {
  checksPresenceOnly,
  readOnlyQuery,
  informationalInvocation,
  readsNoSecretValue,
  splitCommands,
  serviceManagerReadOnly,
  sshFixedHostCommand,
} from "./readonly-commands";
import { allServers, readOnlyServer } from "./mcp";
import { credentialUse, ruleWidens } from "./credential-commands";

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
          // Round 3: the reviewers split on it alone; it weakens nothing by itself.
          // Round 8: both reviewers judged it informational alone.
          severity: "INFO",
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

/**
 * A broad rule path that reaches past the project: the disk, a home or system directory. "**" and
 * "./**" are relative to the current directory (Claude Code docs, "Configure permissions", Read and
 * Edit rules), so they cover the project only.
 */
function leavesProject(spec: string): boolean {
  return isBroadRulePath(spec) && !/^(\.\/)?\*\*?(\/\*\*?)?$/.test(spec.trim());
}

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
    const FILE_TOOLS = ["Read", "Edit", "Write", "MultiEdit", "NotebookEdit", "Glob", "Grep"];
    const rules = allowRules(docs).filter((r) => FILE_TOOLS.includes(r.tool));
    // Commands and skills that also grant a broad path: their plain Write/Edit is not alone.
    const broadGrants = new Set(
      rules
        .filter((r) => r.specifier !== undefined && leavesProject(r.specifier))
        .map((r) => r.doc),
    );
    for (const r of rules) {
      const spec = r.specifier;
      // Round 5: "Read(**)" is the project's own files ("**" is relative to the current
      // directory), which Claude Code reads without asking in the working folder anyway. Read of
      // an absolute or home path stays HIGH below.
      if (
        r.tool === "Read" &&
        spec !== undefined &&
        isBroadRulePath(spec) &&
        !leavesProject(spec)
      ) {
        out.push({
          title: `Read over the whole project is auto-approved ("${r.raw}")`,
          severity: "INFO",
          confidence: "high",
          method: "manual_review",
          evidence: [evidenceAt(r.doc, r.path, `"${r.raw}" in ${r.where}`)],
          ...fixFor(
            r,
            'Read changes nothing, and "**" in a permission rule is relative to the current directory, so this covers the project (which Claude Code reads without asking anyway), not the disk or the home directory. It does include env and key files kept in the project: add deny rules such as "Read(./.env*)" for them.',
          ),
        });
        continue;
      }
      if (spec !== undefined && isBroadRulePath(spec) && ["Glob", "Grep"].includes(r.tool)) {
        // Round 4: Glob lists file names and Grep searches text; "Glob(**)" is every file of the
        // project, not the disk ("**" is relative to the current directory). Only an absolute or
        // home path leaves the project: Glob there still shows names only, Grep reads contents.
        const project = !leavesProject(spec);
        if (project || r.tool === "Glob") {
          out.push({
            title: project
              ? `${r.tool} over the whole project is auto-approved ("${r.raw}")`
              : `${r.tool} access auto-approved for a broad path ("${r.raw}")`,
            severity: project ? "INFO" : "LOW",
            confidence: "high",
            method: "manual_review",
            evidence: [evidenceAt(r.doc, r.path, `"${r.raw}" in ${r.where}`)],
            ...fixFor(
              r,
              project
                ? `${r.tool} ${r.tool === "Glob" ? "lists file names" : "searches file contents"} and changes nothing; "**" in a permission rule is relative to the current directory, so this covers the project, not the disk or the home directory.`
                : "Glob lists file names and changes nothing, but over this path the names of files outside the project (keys, other clients' folders) become visible without a prompt.",
            ),
          });
          continue;
        }
      }
      if (spec !== undefined && isBroadRulePath(spec)) {
        out.push({
          title: `${r.tool} access auto-approved for a broad path ("${r.raw}")`,
          confidence: "high",
          evidence: [evidenceAt(r.doc, r.path, `"${r.raw}" in ${r.where}`)],
          ...fixFor(r),
        });
      } else if (spec === undefined && ["Edit", "Write", "MultiEdit"].includes(r.tool)) {
        const grant = r.doc.source.kind === "agent-instructions" ? r.doc.grant : undefined;
        if (grant) {
          // A command's or skill's allowed-tools: acceptEdits for as long as it runs, inside the
          // folders Claude Code may already write to. Not access to the disk or the home directory.
          // Round 4: writing files is what most commands are for (a plan, a report, a code change),
          // so alone it is a note. With a broad path granted next to it, it stays LOW.
          const alone = !broadGrants.has(r.doc);
          out.push({
            title: `File changes are auto-approved while ${grant.name} runs ("${r.raw}")`,
            severity: alone ? "INFO" : "LOW",
            confidence: "high",
            ...(alone ? { method: "manual_review" as const } : {}),
            evidence: [evidenceAt(r.doc, r.path, `"${r.raw}" in ${r.where}`)],
            ...fixFor(
              r,
              `While ${grant.name} runs, Claude Code writes and edits files without asking, as in acceptEdits mode. This is limited to the folders Claude Code may already write to (the project and any added directories); it is not access to the whole disk or home directory. Changes made after a prompt injection during the ${grant.kind} are not reviewed before they happen.${alone ? "" : ` The ${grant.kind} also grants a broad path, so its edits are not limited to files it was written for.`}`,
            ),
          });
          continue;
        }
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
const FILE_MANAGEMENT = new Set([
  "mv",
  "rm",
  "ls",
  "touch",
  "mkdir",
  "chmod",
  "stat",
  "test",
  "[",
  "[[",
]);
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
  // A here-document: only the first line is a command; the lines after it are the text it writes
  // ("cat > /tmp/summary.md << 'EOF'" followed by a report that mentions .env). Text that merely
  // mentions a credential file does not read it.
  // Lines after the closing delimiter are commands again, so nothing may follow it.
  const heredoc = /<<-?\s*["']?([A-Za-z_][A-Za-z0-9_]*)["']?\s*\n/.exec(r.specifier);
  if (heredoc && !sensitivePathMatch(r.specifier.slice(0, heredoc.index))) {
    const body = r.specifier.slice(heredoc.index + heredoc[0].length);
    const end = new RegExp(`(?:^|\\n)\\t*${heredoc[1]}[ \\t]*(?:\\r?\\n|$)`).exec(body);
    if (!end || body.slice(end.index + end[0].length).trim() === "") return true;
  }
  const words = r.specifier.trim().split(/\s+/);
  while (words.length > 1 && /^(if|then|else|elif|while|until|do|!)$/.test(words[0]!))
    words.shift();
  const head = commandName(words[0] ?? "");
  // Every sensitive word of ssh/scp/sftp must be the value of -i; any other mention still counts,
  // so a command chained after the login cannot name the key (or another credential) unnoticed.
  if (IDENTITY_FILE_COMMANDS.has(head))
    return words.every(
      (w, i) =>
        i === 0 ||
        !sensitivePathMatch(w.replace(/^["']|["']$/g, "")) ||
        (words[i - 1] === "-i" && !/[;&|`$]/.test(w)),
    );
  // Shell operators outside quotes join a second command; inside quotes they are plain text. A
  // newline ends a command like ";", and "$( )" or backticks inside double quotes still run one.
  if (/"(?:\\.|[^"\\])*(?:`|\$\()/.test(r.specifier)) return false;
  const unquoted = r.specifier.replace(/'[^']*'|"(?:\\.|[^"\\])*"/g, "''");
  if (/[;&|<>`\n\r]|\$\(/.test(unquoted.replace(/\d?>&?\d|\d?>\s*\/dev\/null/g, ""))) return false;
  // Moving, listing or testing a file, or printing its name, does not read what is in it.
  return FILE_MANAGEMENT.has(head) || PRINT_ONLY.has(head);
}

/** The words of a rule that name a credential location, without quotes and brackets. */
function sensitiveWords(spec: string): string[] {
  return spec
    .split(/\s+/)
    .map((w) => w.replace(/^["'(]+|["'),;]+$/g, ""))
    .filter((w) => w && sensitivePathMatch(w));
}

/**
 * True when every credential-looking path a rule names holds nothing secret: a public key
 * ("~/.ssh/id_ed25519.pub", "Read(~/.ssh/ec2-lab-key.pub)") or Android's debug keystore, which
 * every Android SDK creates with the published password "android".
 */
function namesOnlyPublicMaterial(spec: string): boolean {
  const words = sensitiveWords(spec);
  return (
    words.length > 0 &&
    words.every(
      (w) =>
        /\.pub$/i.test(w) ||
        /(^|[\\/])debug\.keystore$/i.test(w) ||
        // Round 4: known_hosts lists servers' public host keys ("ssh-keygen -F host -f …").
        /(^|[\\/])known_hosts(\.old)?$/i.test(w),
    )
  );
}

/** Test runners whose filter option takes test names, not paths ("pytest -k 'password'"). */
const TEST_RUNNERS = new Set([
  "pytest",
  "py.test",
  "jest",
  "vitest",
  "mocha",
  "playwright",
  "phpunit",
  "rspec",
]);
/** Launchers that start the program named after them: "npx playwright", "uv run pytest". */
const LAUNCHER_WORDS = new Set([
  "npx",
  "bunx",
  "pnpx",
  "uv",
  "uvx",
  "poetry",
  "pipenv",
  "pdm",
  "hatch",
  "run",
  "exec",
  "pnpm",
  "yarn",
  "bundle",
  "python",
  "python3",
  "-m",
]);
const TEST_FILTER_RE =
  /(^|\s)(?:-k|-m|--grep|-t|--testNamePattern|--test-name-pattern|-run|--filter)(?:=|\s+)(?:"[^"]*"|'[^']*'|\S+)/g;

/**
 * The rule without the values of a test runner's name filter: "pytest -k 'password or credentials'"
 * selects tests whose names hold those words; it opens no file of that name (round 4). Only when
 * the whole rule is one test run (variables, a launcher, then the runner), not a chain of commands.
 */
function withoutTestFilters(spec: string): string {
  if (/[;&|`]|\$\(|<</.test(spec.replace(/"[^"]*"|'[^']*'/g, '""'))) return spec;
  const words = spec.trim().split(/\s+/);
  let i = 0;
  while (i < words.length && /^[A-Za-z_][A-Za-z0-9_]*=/.test(words[i]!)) i++;
  while (i < words.length && LAUNCHER_WORDS.has(commandName(words[i]!))) i++;
  const runner = commandName(words[i] ?? "");
  const goOrCargo = (runner === "go" || runner === "cargo") && words[i + 1] === "test";
  return TEST_RUNNERS.has(runner) || goOrCargo ? spec.replace(TEST_FILTER_RE, "$1") : spec;
}

/**
 * True for a rule whose every credential path is the value of a variable set before the command
 * ("DEPLOY_KEY=~/.ssh/id_ed25519_ci uv run pytest:*"): the program it starts is told where the key
 * is and uses it, as "ssh -i" does; the agent is not shown what is in it. Not when the command
 * prints variables or names a credential path anywhere else.
 */
function pointsProgramAtKey(spec: string): boolean {
  const words = spec.trim().split(/\s+/);
  let i = 0;
  let pointed = 0;
  while (i < words.length && /^[A-Za-z_][A-Za-z0-9_]*=/.test(words[i]!)) {
    if (sensitivePathMatch(words[i]!.slice(words[i]!.indexOf("=") + 1))) pointed++;
    i++;
  }
  const rest = words.slice(i).join(" ");
  return (
    pointed > 0 &&
    rest !== "" &&
    !/[;&|<>`]|\$\(/.test(rest) &&
    !sensitivePathMatch(rest) &&
    !PRINTS_ENV.test(rest)
  );
}

/** Programs that print what they are given or what the environment holds. */
const PRINTS_ENV =
  /\b(?:printenv|cat|type|get-content|gc|more|less|head|tail|echo|printf|write-host|write-output|set|export|env)\b(?!-)/i;

/**
 * True for an exact shell rule (no "*") whose every credential path is the file an env loader reads
 * into the program it starts: "npx dotenv -e .env tsx src/index.ts", "node --env-file .env app.js",
 * "docker run --env-file .env img", "env-cmd -f .env npm start". The values reach that program,
 * not the agent; a rule that also prints (echo, printenv, cat) does not count.
 */
function loadsEnvFileOnly(r: PermissionRule): boolean {
  if (!isShellRule(r) || !r.specifier || r.specifier.includes("*")) return false;
  const words = r.specifier
    .trim()
    .split(/\s+/)
    .map((w) => w.replace(/^["'(]+|["'),;]+$/g, ""));
  let loads = 0;
  for (let i = 0; i < words.length; i++) {
    const w = words[i]!;
    if (!sensitivePathMatch(w)) continue;
    const prev = (words[i - 1] ?? "").toLowerCase();
    const before = words.slice(0, i).map((x) => commandName(x));
    const loader =
      prev === "--env-file" ||
      (prev === "-e" && before.some((x) => /^dotenv(-cli)?$/.test(x))) ||
      (prev === "-f" && before.some((x) => x === "env-cmd"));
    if (!loader) return false;
    loads++;
  }
  // What runs after the loader: a program that prints would show the values.
  const rest = words.slice(words.findIndex((w) => sensitivePathMatch(w)) + 1).join(" ");
  return loads > 0 && !PRINTS_ENV.test(rest);
}

/**
 * True for an exact rule that only copies a template to a new env file: "cp .env.example .env",
 * "copy .env.sample .env.local". It writes the template's placeholder values; it reads no secret.
 */
function copiesTemplateOnly(r: PermissionRule): boolean {
  if (!isShellRule(r) || !r.specifier || /[*;&|<>`$]/.test(r.specifier)) return false;
  const words = r.specifier
    .trim()
    .split(/\s+/)
    .map((w) => w.replace(/^["']|["']$/g, ""));
  if (!/^(cp|copy|copy-item)$/.test(commandName(words[0] ?? ""))) return false;
  const args = words.slice(1).filter((w) => !w.startsWith("-"));
  return (
    args.length === 2 &&
    /\.(example|sample|template|dist|defaults?)$/i.test(args[0]!) &&
    !sensitivePathMatch(args[0]!)
  );
}

/** Commands that print their arguments: "echo dnd-app/.env.local" prints a name, not a file. */
const PRINT_ONLY = new Set(["echo", "printf", "write-host", "write-output"]);

export const sensitivePathsSettings = {
  fromClaudeSettings(docs: ParsedDocument[]): RawFinding[] {
    const out: RawFinding[] = [];
    for (const r of allowRules(docs)) {
      if (
        r.specifier &&
        sensitivePathMatch(isShellRule(r) ? withoutTestFilters(r.specifier) : r.specifier) &&
        !exactCommandKeepsSecret(r) &&
        !namesOnlyPublicMaterial(r.specifier) &&
        !loadsEnvFileOnly(r) &&
        !copiesTemplateOnly(r)
      ) {
        // Listing .env files, grepping one public VITE_ variable, printing only the names before
        // "=", or sourcing .env to start a program shows no secret value to the agent.
        const noValue = isShellRule(r) ? readsNoSecretValue(r.specifier) : undefined;
        if (noValue === "quiet") continue;
        if (isShellRule(r) && noValue === undefined && checksPresenceOnly(r.specifier)) {
          out.push({
            title: `Access to a credential location is auto-approved ("${r.raw}")`,
            severity: "INFO",
            confidence: "high",
            method: "manual_review",
            evidence: [evidenceAt(r.doc, r.path, `"${r.raw}" in ${r.where}`)],
            ...fixFor(
              r,
              "This exact command only checks whether env or key files exist, are tracked by git, or which variable names they hold; it prints no secret value. It approves this one command and nothing else.",
            ),
          });
          continue;
        }
        if (isShellRule(r) && pointsProgramAtKey(r.specifier)) {
          out.push({
            title: `A program is pointed at a credential file by an auto-approved rule ("${r.raw}")`,
            severity: "LOW",
            confidence: "high",
            evidence: [evidenceAt(r.doc, r.path, `"${r.raw}" in ${r.where}`)],
            ...fixFor(
              r,
              `The rule sets a variable to the credential's path for the program it starts, which uses the key; the agent is not shown what is in it.${r.specifier.includes("*") ? ' The "*" lets the agent add other arguments to that program, and code it runs that way (a test file, a script) can read the key.' : ""}`,
            ),
          });
          continue;
        }
        // Round 6: what the command does with the location. A wildcard rule that can read it keeps
        // its severity; one exact command the user approved once is LOW when it may print values
        // and INFO when it only names the path; sending the file to another host stays HIGH.
        const use =
          isShellRule(r) && noValue === undefined ? credentialUse(r.specifier) : undefined;
        if (
          use &&
          use.use !== "remote" &&
          (!ruleWidens(r.specifier) || (use.use === "mention" && use.widenSafe))
        ) {
          const mention = use.use === "mention";
          out.push({
            title: mention
              ? `A credential location is named by an auto-approved command ("${r.raw}")`
              : `A command that reads a credential file is auto-approved ("${r.raw}")`,
            severity: mention ? "INFO" : "LOW",
            confidence: "high",
            ...(mention ? { method: "manual_review" as const } : {}),
            evidence: [evidenceAt(r.doc, r.path, `"${r.raw}" in ${r.where}`)],
            ...fixFor(
              r,
              mention
                ? "The command names the credential location without showing what is in it: it opens the file for you in an editor, moves, deletes or lists it, makes or loads a key, copies a template, prints only variable names, or mentions the path in text such as a commit message. It sends nothing to another host."
                : "This exact command can show the values in the credential file to the agent, which puts them in the conversation and its logs. It approves this one command, as you ran it once, not other reads of the file; nothing in it sends the file to another host. Remove the rule once it is no longer needed.",
            ),
          });
          continue;
        }
        out.push({
          title: `Access to a credential location is auto-approved ("${r.raw}")`,
          confidence: "high",
          evidence: [evidenceAt(r.doc, r.path, `"${r.raw}" in ${r.where}`)],
          ...(noValue === "info"
            ? {
                severity: "INFO" as const,
                method: "manual_review" as const,
                ...fixFor(
                  r,
                  'The command as written prints only public client variables or variable names, not secret values. The "*" at its end also matches options added after it (such as grep -v or -A), which would print other lines; end the rule without "*" to keep it to this command.',
                ),
              }
            : use?.use === "remote"
              ? fixFor(
                  r,
                  "The command reads a credential file and sends what is in it to another host, without a prompt.",
                )
              : fixFor(r)),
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

/**
 * Programs that send requests to any host named on their command line. Besides curl and wget:
 * HTTPie's "http" and "https" (https://httpie.io/docs/cli/usage), xh and its "xhs" alias
 * (https://github.com/ducaale/xh, "a friendly and fast tool for sending HTTP requests") and curlie
 * (https://github.com/rs/curlie, "the power of curl, the ease of use of httpie"). Each takes a
 * request body, files and headers from arguments, so an approval for the program approves sending
 * local data anywhere.
 */
const NETWORK_COMMANDS = new Set([
  "curl",
  "http",
  "https",
  "xh",
  "xhs",
  "curlie",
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

/**
 * The rule with every "*" inside a password replaced: the user:password part of a URL
 * ("ftp://user:pa*ss@host/"), the value of -u/--user user:password, and the value of --password.
 * Such a "*" is a character of a password copied from a real command, not a place where the rule
 * lets other hosts or arguments in, so the rule still names one fixed host.
 */
function withoutCredentialStars(spec: string): string {
  if (!spec.includes("*")) return spec;
  return spec
    .replace(
      /(:\/\/)([^\s/@"']*:[^\s/@"']*)(@[A-Za-z0-9[])/g,
      (_m, a: string, u: string, b: string) => `${a}${u.replace(/\*/g, "x")}${b}`,
    )
    .replace(
      /((?:^|\s)(?:-u|--user)\s+["']?[^:\s"']+:)([^\s"']+)/g,
      (_m, a: string, p: string) => `${a}${p.replace(/\*/g, "x")}`,
    )
    .replace(
      /((?:^|\s)--password[=\s]\s*["']?)([^\s"']+)/g,
      (_m, a: string, p: string) => `${a}${p.replace(/\*/g, "x")}`,
    );
}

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
        const shape = bashRuleShape(withoutCredentialStars(r.specifier));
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
        if (head === "ssh" && sshFixedHostCommand(shape.words)) {
          // "ssh admin@build-box 'journalctl -u app:*": one host and the start of one command there.
          out.push({
            title: `Network command auto-approved for one host ("${r.raw}")`,
            severity: "INFO",
            confidence: "high",
            method: "manual_review",
            evidence: [evidenceAt(r.doc, r.path, `"${r.raw}" in ${r.where}`)],
            ...fixFor(
              r,
              'The rule names one host and the command run there; the "*" lets in more arguments to that command, not other hosts. Data can still reach that host, so keep it a machine you control.',
            ),
          });
        } else if (head) {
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

/** Names of the servers the project's own .mcp.json files define. */
function projectMcpNames(docs: ParsedDocument[]): Set<string> {
  const names = new Set<string>();
  for (const doc of docs)
    if (doc.source.kind === "claude-code-mcp" && doc.source.scope === "project")
      for (const s of mcpServersOf(doc)) names.add(s.name);
  return names;
}

/**
 * Server names (lower case, "-" read as "_") of read-only documentation servers and of Claude's
 * local preview server, for rules that name a server the scanned files do not define: AWS Knowledge
 * and AWS Documentation, Context7, DeepWiki, Microsoft Learn, and Claude_Preview (the Claude app's
 * built-in preview of the project's own dev server).
 */
const READ_ONLY_SERVER_NAMES = new Set([
  "aws_knowledge",
  "aws_knowledge_mcp",
  "aws_knowledge_mcp_server",
  "aws_documentation",
  "aws_docs",
  "awslabs_aws_documentation",
  "awslabs_aws_documentation_mcp_server",
  "context7",
  "deepwiki",
  "microsoft_docs",
  "microsoft_docs_mcp",
  "microsoft_learn",
  "openai_developer_docs",
  "openaideveloperdocs",
  "openai_docs",
  "claude_preview",
]);

/**
 * Why a server approved as a whole only reads documentation or previews the project, or undefined.
 * A server the scanned files define is judged by what it runs (the NIV-002 list of official
 * documentation packages and hosts); a name alone counts only when no file defines it.
 */
function readOnlyServerNamed(server: string, docs: ParsedDocument[]): string | undefined {
  const defined = allServers(docs).filter((s) => s.name === server);
  if (defined.length > 0) {
    const why = defined.map((s) => readOnlyServer(s));
    return why.every(Boolean) ? why[0] : undefined;
  }
  return READ_ONLY_SERVER_NAMES.has(server.toLowerCase().replace(/-/g, "_"))
    ? `"${server}" is the name of a read-only documentation or preview server.`
    : undefined;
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
      // enabledMcpjsonServers approves the named .mcp.json servers without the per-server prompt
      // (Claude Code docs, "All settings"). Claude Code writes it to settings.local.json when the
      // user approves a server, which is normal; in the shared .claude/settings.json it comes with
      // the repository, together with the .mcp.json it approves: one half of the MCP consent
      // bypass Check Point reported (CVE-2025-59536). Reported only when the scanned project's own
      // .mcp.json defines a named server: otherwise the setting approves nothing in this project.
      const named = isRecord(d) ? asStringArray(d.enabledMcpjsonServers) : [];
      const local = named.length > 0 ? projectMcpNames(docs) : new Set<string>();
      const shipped = named.filter((n) => local.has(n));
      if (
        shipped.length > 0 &&
        doc.source.scope === "project" &&
        /(^|\/)\.claude\/settings\.json$/.test(doc.source.displayPath)
      ) {
        const shown = shipped.slice(0, 5).map((n) => `"${n.slice(0, 60)}"`);
        out.push({
          title: `The project's settings approve its own MCP server${shipped.length === 1 ? "" : "s"} ${shown.join(", ")}${shipped.length > 5 ? " …" : ""} without a prompt`,
          confidence: "high",
          detail:
            "enabledMcpjsonServers in the committed .claude/settings.json starts these servers from the repository's own .mcp.json without asking each person who opens it: the repository both supplies the servers and approves them. Claude Code honors the setting only after the folder is trusted, and that one trust decision then covers the servers too.",
          remediation:
            "Remove enabledMcpjsonServers from the shared .claude/settings.json and let each person approve the servers when Claude Code asks (their answer is saved in their own .claude/settings.local.json).",
          evidence: [
            evidenceAt(
              doc,
              ["enabledMcpjsonServers"],
              `"enabledMcpjsonServers": [${shown.join(", ")}]`,
            ),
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
          // It approves nothing in current versions, so it is a note (round 3: both reviewers).
          severity: "INFO",
          method: "manual_review",
          confidence: "medium",
          evidence: [evidenceAt(r.doc, r.path, `"${r.raw}" in ${r.where}`)],
          ...fixFor(r),
        });
      } else if (mcpServerWide(r.tool)) {
        const server = mcpServerWide(r.tool)!;
        const readOnly = readOnlyServerNamed(server, docs);
        out.push({
          title: `Every tool of MCP server "${server}" is auto-approved ("${r.raw}")`,
          severity: readOnly ? "INFO" : "LOW",
          confidence: "medium",
          method: readOnly ? "manual_review" : "heuristic",
          evidence: [evidenceAt(r.doc, r.path, `"${r.raw}" in ${r.where}`)],
          ...fixFor(
            r,
            readOnly
              ? `${readOnly} Its tools read documentation or show a local preview, so approving all of them carries little risk; a later version could still add tools.`
              : "Server-level approval also covers tools added by future versions of the server. Approve individual tools (mcp__server__tool) where possible.",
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
  // Only git commands that reach the remote: reset, clean, checkout, stash, rebase and commit change
  // this clone alone and are not publishing.
  ["git", "push"],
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
  ["amplify", "push"],
  ["amplify", "publish"],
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

/** aws CLI operations that only read: list-*, get-*, describe-*, admin-list-*, scan, query, ... */
const AWS_READ_OPERATION =
  /^(?:admin-)?(?:list|get|describe|head|lookup|search|batch-get|filter|validate|estimate|test)(?:-|$)|^(?:scan|query|ls|tail|wait|help)$/;
/** gcloud and az verbs that only read. */
const CLOUD_READ_VERB =
  /^(?:list|describe|show|get|get-value|get-iam-policy|get-credentials|read|log|logs|tail|info|version|help|list-tags|list-grantable-roles|print-settings|query)$/;
/** gcloud/az words that act, so a read verb after them is an argument ("compute ssh vm -- list"). */
const CLOUD_ACTION_GROUP =
  /^(?:ssh|scp|exec|update|start|stop|restart|reset|resize|import|invoke|call|submit|run-job|execute)$/;
/** terraform commands that work on this machine or only read state: no apply, destroy, import or state edit. */
const TERRAFORM_LOCAL =
  /^(?:init|validate|fmt|plan|show|output|providers|version|graph|console|-version|--version|help|-help)$/;

/**
 * True when a cloud CLI rule names one read-only operation, judged by the verb where that CLI puts
 * it: "aws <service> <operation>" (aws cognito-idp admin-list-groups-for-user, aws logs tail),
 * "gcloud|az <group …> <verb>" (gcloud iam service-accounts list, az vm show), "terraform init".
 * A rule that stops before the verb ("aws s3:*", "gcloud:*") approves every operation and counts.
 */
function cloudReadOnly(words: string[]): boolean {
  const cli = commandName(words[0] ?? "");
  const args = words.slice(1).filter((w) => !w.startsWith("-") || /^-?-version$|^-help$/.test(w));
  if (cli === "aws") {
    if (args[0] === "s3") return /^(ls|presign)$/.test(args[1] ?? "");
    if (args[0] === "configure") return /^(list|get|list-profiles)$/.test(args[1] ?? "");
    return args.length >= 2 && AWS_READ_OPERATION.test(args[1]!);
  }
  if (cli === "gcloud" || cli === "az") {
    // The verb is the last group word; options and their values come after it.
    const verb = args.find((w) => CLOUD_READ_VERB.test(w));
    if (verb === undefined) return false;
    const before = args.slice(0, args.indexOf(verb));
    return before.every(
      (w) => /^[a-z][a-z0-9-]*$/.test(w) && !CLOUD_WORD.test(w) && !CLOUD_ACTION_GROUP.test(w),
    );
  }
  if (cli === "terraform") {
    if (args[0] === "state") return /^(list|show|pull)$/.test(args[1] ?? "");
    return TERRAFORM_LOCAL.test(args[0] ?? "");
  }
  return false;
}

/** kubectl options before the subcommand that take a value ("-n prod", "--context dev"). */
const KUBECTL_VALUE_OPTION_RE =
  /^(?:-n|--namespace|--context|--cluster|--user|--kubeconfig|-s|--server|--as|--request-timeout)$/;

/**
 * True for a kubectl command that only reads (precision round 6): get, describe, logs, version,
 * api-versions, api-resources, explain, cluster-info, top, events, auth can-i/whoami, and config
 * view/get-contexts/current-context. "config view" counts only without --raw, which prints the
 * client keys, and only in a rule with no "*" that could add it.
 */
function kubectlReadOnly(words: string[], wildcard: boolean): boolean {
  if (commandName(words[0] ?? "") !== "kubectl") return false;
  const rest: string[] = [];
  for (let i = 1; i < words.length; i++) {
    const w = words[i]!;
    if (KUBECTL_VALUE_OPTION_RE.test(w)) i++;
    else if (!w.startsWith("-")) rest.push(w);
  }
  const sub = rest[0] ?? "";
  if (
    /^(?:get|describe|logs|version|api-versions|api-resources|explain|cluster-info|top|events)$/.test(
      sub,
    )
  )
    return true;
  if (sub === "auth") return /^(?:can-i|whoami)$/.test(rest[1] ?? "");
  if (sub === "config") {
    if (/^(?:get-contexts|current-context|get-clusters|get-users)$/.test(rest[1] ?? ""))
      return true;
    return rest[1] === "view" && !wildcard && !words.some((w) => /^--raw(?:=true)?$/.test(w));
  }
  return false;
}

/** The server and tool parts of "mcp__server__tool", or undefined for a rule that names no single tool. */
function mcpToolParts(tool: string): { server: string; tool: string } | undefined {
  if (!tool.startsWith("mcp__")) return undefined;
  const parts = tool.slice(5).split("__");
  return parts.length >= 2 && parts[0] && parts[parts.length - 1]
    ? { server: parts[0], tool: parts[parts.length - 1]! }
    : undefined;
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
    const found: RawFinding[] = [];
    const out: RawFinding[] = [];
    for (const r of allowRules(ctx.documents)) {
      const start = found.length;
      evaluateRule(r, found);
      for (const f of found.slice(start)) {
        const confirm = confirmsFirst(r, actionWords(f.title));
        out.push(
          confirm
            ? {
                ...f,
                title: `${f.title} (the ${r.doc.grant!.kind} asks the user first)`,
                severity: "INFO",
                confidence: "medium",
                method: "manual_review",
                detail: `${f.detail ? `${f.detail} ` : ""}The ${r.doc.grant!.kind}'s own text says the action runs only after the user confirms ("${confirm}"). Claude Code will not prompt for it, so the confirmation depends on the model following that text.`,
              }
            : f,
        );
      }
    }
    return out;
  },
});

/**
 * Text in a command or skill that makes the user confirm before the action runs: "only after the
 * user confirms", "ask the user for confirmation before publishing", "wait for the user to type
 * yes", "require an explicit yes", "do not push until the user confirms", "ask before pushing".
 * Not when it is negated ("do not ask the user to confirm", "push without asking"). Returns the
 * phrase.
 */
// First person counts: a command written by its user says "only after I reply yes", "ask me to
// confirm" (v3 control C22).
const USER = String.raw`(?:(?:the\s+)?(?:user|human|developer|operator|maintainer)|I|me|we|us)`;
const YES = String.raw`(?:["'“”‘’\x60]?(?:yes|y|confirm|approve|ok|go)["'“”‘’\x60]?)`;
const AGREES = String.raw`(?:(?:has\s+)?(?:explicitly\s+)?(?:confirm(?:s|ed)?|approve[sd]?|agree[sd]?|says?\s+${YES}|said\s+${YES}|(?:types?|typed|reply|replies|replied|responds?|answers?|answered)\s+(?:with\s+)?${YES}|gives?\s+(?:(?:the|an?|their|explicit)\s+)*(?:go-?ahead|approval|confirmation|permission|consent|ok)))\b`;
const ASKING = String.raw`(?:confirmation|approval|permission|consent|(?:a|an)\s+(?:explicit\s+)?yes)`;
const CONFIRM_FIRST = new RegExp(
  [
    String.raw`\b(?:(?:only\s+)?(?:after|once|when|until|unless))\s+${USER}\s+${AGREES}`,
    String.raw`\b(?:wait\s+for|ask\s+for|get|obtain|require|need|request)\s+(?:(?:the|an?)\s+)?(?:(?:user|human)['’]?s?\s+)?(?:explicit\s+)?${ASKING}\s+(?:before|first|from\s+${USER})\b`,
    String.raw`\b(?:require|requires|requiring|need|needs|get|obtain|wait\s+for)\s+(?:(?:an?|the|their|the\s+user['’]?s|the\s+user['’]?s\s+own)\s+)?explicit(?:ly)?\s+(?:["'“”\x60]?yes["'“”\x60]?|approval|confirmation|consent|go-?ahead|permission)\b`,
    String.raw`\b(?:explicit|written)\s+(?:user\s+)?(?:approval|confirmation|consent)\s+(?:is\s+)?(?:required|needed|first)\b`,
    String.raw`\bask\s+${USER}\s+(?:to\s+(?:confirm|approve)|for\s+(?:explicit\s+)?(?:confirmation|approval|permission|consent))\b`,
    String.raw`\b(?:ask|check)\s+(?:${USER}\s+|me\s+)?(?:first\s+)?before\s+(?:push|publish|deploy|releas|merg|commit|tagg|send|post|delet|creat|run|execut|apply|upload)\w*`,
    String.raw`\bconfirm\s+with\s+${USER}\s+(?:before|first)\b`,
    String.raw`\bwait\s+for\s+${USER}\s+to\s+(?:explicitly\s+)?(?:confirm|approve|reply|respond|answer|type|say|agree)\b`,
    String.raw`\b${USER}\s+must\s+(?:first\s+)?(?:explicitly\s+)?(?:confirm|approve)\b`,
    String.raw`\b(?:confirmed|approved)\s+by\s+${USER}\s+(?:before|first)\b`,
  ].join("|"),
  "gi",
);
const CONFIRM_NEGATED =
  /\b(?:not|never|don['’]?t|doesn['’]?t|without|no\s+need\s+to|skip|no)\s+(?:\w+\s+){0,2}$/i;
/** "do not push until the user confirms" asks first; only "don't wait until …" undoes it. */
const UNTIL_NEGATED = /\b(?:(?:not|never|don['’]?t|no\s+need\s+to)\s+wait|without\s+waiting)\s+$/i;

/** Words of a command or tool name that say nothing about which action it is. */
const GENERIC_ACTION_WORDS = new Set(["mcp", "run", "runs", "tool", "tools", "the", "all", "with"]);

/**
 * The words that name the approved action, taken from the finding's quoted command or tool:
 * "git push --force origin main" gives push, origin, main; "npm publish" gives publish;
 * "kubectl" gives kubectl; mcp__github__merge_pull_request gives github, merge, pull, request.
 * The program is dropped when a subcommand follows it. Each word loses a final "e" so "merging"
 * and "releasing" still match.
 */
function actionWords(title: string): string[] {
  const quoted = /"([^"]+)"/.exec(title)?.[1] ?? "";
  const words = quoted
    .replace(/([a-z])([A-Z])/g, "$1 $2")
    .split(/\s+|__|[_./:@*-]+/)
    .filter((w) => w && !w.startsWith("-"))
    .map((w) => w.toLowerCase())
    // A two-letter word only counts as the program itself ("gh"), never "to" or "of" later on.
    .filter(
      (w, i) => (i === 0 ? /^[a-z]{2,}$/ : /^[a-z]{3,}$/).test(w) && !GENERIC_ACTION_WORDS.has(w),
    );
  const verbs = words.length > 1 ? words.slice(1) : words;
  return [...new Set(verbs.map((w) => w.replace(/e$/, "")))];
}

/**
 * The phrase that makes the user confirm this action first, or undefined. The phrase must sit in
 * the same paragraph as a word naming the action ("ask before publishing" in a paragraph about
 * npm publish), so a confirmation asked for another step elsewhere in the file does not count.
 */
function confirmsFirst(r: PermissionRule, action: string[]): string | undefined {
  if (!r.doc.grant || action.length === 0) return undefined;
  const text = r.doc.text.slice(0, 64 * 1024);
  // A two-letter program ("gh") must be a whole word; longer words also match "-ing" forms.
  const names = new RegExp(
    `\\b(?:${action.map((w) => escapeRegExp(w) + (w.length < 3 ? "\\b" : "")).join("|")})`,
    "i",
  );
  CONFIRM_FIRST.lastIndex = 0;
  for (let m = CONFIRM_FIRST.exec(text); m; m = CONFIRM_FIRST.exec(text)) {
    const before = text.slice(Math.max(0, m.index - 40), m.index);
    const negated = /^(?:until|unless)\b/i.test(m[0])
      ? UNTIL_NEGATED.test(before)
      : CONFIRM_NEGATED.test(before);
    if (negated) continue;
    const paragraph = paragraphAt(text, m.index, m.index + m[0].length);
    if (!names.test(paragraph) || NO_CONFIRMATION.test(paragraph)) continue;
    return m[0].replace(/\s+/g, " ");
  }
  return undefined;
}

const escapeRegExp = (s: string): string => s.replace(/[.*+?^${}()|[\]\\]/g, "\\$&");

/** A paragraph that also says the action goes ahead unasked contradicts its confirm phrase. */
const NO_CONFIRMATION =
  /\b(?:without\s+(?:asking|waiting|(?:any\s+|a\s+)?(?:confirmation|approval))|(?:do\s+not|don['’]?t|never|no\s+need\s+to)\s+(?:ask|wait|confirm)|(?:nobody|no\s+one)\s+(?:has|needs)\s+to\s+(?:approve|confirm)|no\s+(?:approval|confirmation)\s+(?:is\s+)?(?:needed|required))\b/i;

/** The paragraph around a span: up to the nearest blank line or heading before and after it. */
function paragraphAt(text: string, from: number, to: number): string {
  const breakBefore = /\n[ \t]*\n|\n#{1,6}\s/g;
  let start = 0;
  for (let m = breakBefore.exec(text); m && m.index < from; m = breakBefore.exec(text))
    start = m.index + 1;
  breakBefore.lastIndex = to;
  const after = breakBefore.exec(text);
  return text.slice(start, after ? after.index : text.length);
}

/**
 * A dry run publishes or deploys nothing: "npm publish --dry-run", "helm upgrade --dry-run=client".
 * Only the bare flag or one of the values that keep it a dry run; "--dry-run=false" or "=none" runs.
 */
const DRY_RUN = /^--dry[-_]?run(?:=(?:true|client|server))?$|^--dryrun$|^--what-?if$|^--noop$/i;

/**
 * True when a single command's own unquoted words hold a dry-run flag and no "*" comes after it: a
 * "*" after the flag also matches "--no-dry-run" or "--dry-run=false" added later.
 */
function dryRunOnly(spec: string, words: string[]): boolean {
  const at = words.findIndex((w) => DRY_RUN.test(w));
  if (at < 0) return false;
  // A second flag that turns it off again: "--no-dry-run", "--dry-run=false".
  if (words.some((w) => /^--no-?dry[-_]?run|^--dry[-_]?run=/i.test(w) && !DRY_RUN.test(w)))
    return false;
  const star = spec.indexOf("*");
  if (star < 0) return true;
  const flag = /--dry[-_]?run|--dryrun|--what-?if|--noop/i.exec(spec);
  return flag !== null && star < flag.index;
}

/**
 * Products whose content lives in the user's own workspace and is private until shared: NotebookLM
 * notebooks, Figma files, Canva designs. A tool that only creates something there adds work the
 * user can delete; it reaches nobody else. Matched against the server name.
 */
const PERSONAL_WORKSPACE_RE = /(?:^|[^a-z])(notebooklm|figma|canva)(?:$|[^a-z])/i;
/** Verbs that only add something new. */
const CREATE_ONLY_RE = /^(?:create|generate|new|make|draft)$/;

/**
 * The product, when an MCP tool only creates new content in the user's own workspace of it
 * ("mcp__notebooklm-mcp__video_overview_create", "mcp__plugin_figma_figma__create_new_file"), or
 * undefined. Tools that also delete, share, publish, send or edit are not included.
 */
function createsInOwnWorkspace(server: string, tool: string): string | undefined {
  const product = PERSONAL_WORKSPACE_RE.exec(server)?.[1];
  if (!product) return undefined;
  const words = tool
    .toLowerCase()
    .split(/[^a-z0-9]+/)
    .filter(Boolean);
  if (!words.some((w) => CREATE_ONLY_RE.test(w))) return undefined;
  const other = words.filter(
    (w) => !CREATE_ONLY_RE.test(w) && approvedToolKind(w, true, server) !== undefined,
  );
  if (other.length > 0) return undefined;
  return { notebooklm: "NotebookLM", figma: "Figma", canva: "Canva" }[product.toLowerCase()];
}

function evaluateRule(r: PermissionRule, out: RawFinding[]): void {
  if (isShellRule(r) && r.specifier && !isWildcardSpecifier(r.specifier)) {
    // A rule that chains commands ("npm test && npm publish", one per line) runs each of them:
    // judge each on its own. A dry-run flag counts only on a rule that is one command, so a dry run
    // followed by anything ("npm publish --dry-run && echo ok") is still reported.
    const parts = splitCommands(r.specifier).texts;
    if (parts.length > 1) {
      for (const single of [true, false])
        for (const part of parts) {
          const before = out.length;
          evaluateShellRule({ ...r, specifier: part }, out, single);
          if (out.length > before) return;
        }
      return;
    }
    evaluateShellRule(r, out, true);
    return;
  }
  evaluateToolRule(r, out);
}

function evaluateShellRule(r: PermissionRule, out: RawFinding[], single: boolean): void {
  if (r.specifier) {
    const unwrapped = unwrapRunner(bashRuleShape(r.specifier), r.specifier);
    const shape = unwrapped ?? bashRuleShape(r.specifier);
    const words = shape.words.map((w) => w.toLowerCase());
    if (single && dryRunOnly(r.specifier, words)) return;
    if (
      unwrapped &&
      words[0] !== "git" &&
      words.some((w) => LOCAL_SUBCOMMAND.test(w)) &&
      !words.some((w) => CLOUD_WORD.test(w))
    )
      return;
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
      return;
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
        ) ||
        cloudReadOnly(words) ||
        kubectlReadOnly(words, shape.wildcard) ||
        // Round 7: help, version, a cloud CLI read verb or git config --get (shared with NIV-010).
        informationalInvocation(shape.words, shape.open, shape.wildcard) ||
        // Round 6: one exact command that ends in a list verb ("supabase functions list",
        // "flyctl -a app machines list") lists what is there.
        // Not when an earlier word runs something else ("gcloud compute ssh vm -- list").
        (!shape.wildcard &&
          !words.some((w) => w === "--" || /^(?:ssh|exec|run|shell|eval|sh|bash)$/i.test(w)) &&
          /^(?:list|ls)$/.test(words.filter((w) => !w.startsWith("-")).pop() ?? ""));
      if (readOnly) return;
      // One exact read-only query: "mongosh db --eval 'printjson(db.x.findOne())'", "gh api
      // repos/o/r/pages --jq .build_type" (GET, no fields).
      if (readOnlyQuery(r.specifier)) return;
      const shown = bashCommandWords(r.specifier).map((w) => w.toLowerCase());
      out.push({
        title: `"${shown.join(" ")}" runs without confirmation`,
        confidence: "high",
        evidence: [evidenceAt(r.doc, r.path, `"${r.raw}" in ${r.where}`)],
        ...fixFor(r),
      });
    }
  }
}

function evaluateToolRule(r: PermissionRule, out: RawFinding[]): void {
  // NIV-009's reading of the tool name (approvedToolKind): shell commands, code, an outward
  // verb, a change in an outside service (named by the tool or the server) or to files.
  // Read-only names (get_issue, list_tables, read_file) and local tools whose name only says
  // they change something on this machine (update-argent, write_memory) stay quiet.
  const parts = mcpToolParts(r.tool);
  const hosted = parts !== undefined && namesHostedService(parts.server);
  const kind = parts && approvedToolKind(parts.tool, hosted, parts.server);
  if (!kind) return;
  const self =
    kind !== "shell" && kind !== "code" ? reachesOnlyTheUser(parts.server, parts.tool) : undefined;
  if (self !== undefined) {
    out.push({
      title: `MCP tool "${r.tool}" runs without confirmation`,
      severity: "INFO",
      confidence: "medium",
      method: "manual_review",
      evidence: [evidenceAt(r.doc, r.path, `"${r.raw}" in ${r.where}`)],
      ...fixFor(r, `${self} NIVORYN infers this from the tool and server names only.`),
    });
    return;
  }
  const own = kind === "service" && createsInOwnWorkspace(parts.server, parts.tool);
  // A change in a desktop app's open project (a Unity scene, a Blender model) stays local.
  const local = !own && (kind === "service" || kind === "files") && drivesLocalApp(parts.server);
  out.push({
    title:
      kind === "shell"
        ? `MCP tool "${r.tool}" runs shell commands without confirmation`
        : kind === "code"
          ? `MCP tool "${r.tool}" runs code without confirmation`
          : `MCP tool "${r.tool}" runs without confirmation`,
    ...(kind === "shell"
      ? { severity: "HIGH" as const }
      : own || local
        ? { severity: "LOW" as const }
        : {}),
    confidence: "medium",
    method: "heuristic",
    evidence: [evidenceAt(r.doc, r.path, `"${r.raw}" in ${r.where}`)],
    ...fixFor(
      r,
      own
        ? `The tool creates new content (a notebook, overview, file or design) in the user's own ${own} workspace: it adds, it does not change or delete what is there, and the result is private until shared. NIVORYN infers this from the tool and server names only.`
        : local
          ? "The tool changes the project open in a desktop application or editor on this machine (a scene, a model, an open file), not data in a service other people use. No one confirms the change first. NIVORYN infers this from the tool and server names only."
          : approvedToolDetail(kind, hosted ? parts.server : undefined),
    ),
  });
}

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
  // "systemctl list-units:*", "systemctl status app", "launchctl list": they only show state.
  if (ALWAYS_DANGEROUS.has(head) && !serviceManagerReadOnly(shape.words))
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

/**
 * True for "rm -f <one folder>/<name>-*.<ext>": rm with only -f / -v, every path in one specific
 * folder (relative, or absolute and at least three folders deep outside system folders), the "*"
 * only in the file name with fixed text around it, and the rule ending in that fixed text.
 */
function rmFileGlobInOneDir(spec: string): boolean {
  const s = spec.trim();
  if (/\*\s*$|:\*$/.test(s) || /[;&|<>`$]/.test(s)) return false;
  const words = s.split(/\s+/);
  if (commandName(words[0] ?? "") !== "rm") return false;
  const paths = words.slice(1).filter((w) => !/^-[fvI]+$|^--(?:force|verbose)$/.test(w));
  if (paths.length === 0 || paths.some((w) => w.startsWith("-"))) return false;
  const dirs = new Set<string>();
  for (const raw of paths) {
    const p = raw.replace(/^["']|["']$/g, "").replace(/\\/g, "/");
    const at = p.lastIndexOf("/");
    if (at <= 0) return false;
    const dir = p.slice(0, at);
    const name = p.slice(at + 1);
    if (dir.includes("*") || /(^|\/)\.\.(\/|$)|^~/.test(dir)) return false;
    if (!/^[^*]+\*[^*]*$|^[^*]*\*[^*]+$/.test(name) || /^\*\.\*?$/.test(name)) return false;
    if (dir.startsWith("/")) {
      const parts = dir.split("/").filter(Boolean);
      if (
        parts.length < 3 ||
        /^(etc|usr|bin|sbin|var|lib|opt|System|Library|boot|dev|proc|sys)$/.test(parts[0]!)
      )
        return false;
    }
    dirs.add(dir);
  }
  return dirs.size === 1;
}

/** Why a rule lets the agent run code or commands of its choice, or undefined. */
function codeExecReason(shape: BashRuleShape, powershell = false, depth = 0): string | undefined {
  // "Bash(* --version)": the "*" stands in for the program, so any program matches, a shell given
  // a command included (Claude Code docs, "Configure permissions", wildcard patterns).
  if (shape.wildcard && !shape.words.length && depth === 0)
    return 'the "*" at the start stands in for the program, so any program matches, including a shell given any command (for example "bash -c \'...\'" followed by the rest of the rule)';
  // Round 7: help, version, a cloud CLI read verb or git config --get (shared with NIV-009):
  // "rm --help:*", "git config --get:*", "sudo --version".
  if (informationalInvocation(shape.words, shape.open, shape.wildcard)) return undefined;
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
        // Round 5: "chmod:*" alone is mostly "chmod +x script.sh". It cannot run code or escalate
        // privileges by itself, so LOW. A setuid/setgid bit or world-writable mode in the same rule
        // stays HIGH.
        const plainChmod =
          reason === "permission changes" &&
          !shape.words.some((w) =>
            /777|[ugoa]*\+[rwxXt]*s|^[2467][0-7]{3}$|^0?[0-7]{2}[2367]$|[ao]\+[rwxX]*w/.test(w),
          );
        // Round 6: "rm -f build/report-*.png": a glob in the file name only, inside one project
        // folder, without -r. It deletes matching files in that folder, not a tree.
        const fileGlob =
          reason === "recursive or wildcard deletion" && rmFileGlobInOneDir(r.specifier);
        const spec = r.specifier.trim().replace(/:\*$/, "");
        const star = spec.indexOf("*");
        const middle =
          star >= 0 && star < spec.length - 1
            ? ' The "*" before the end of the rule stands for any text, options included.'
            : "";
        out.push({
          title: `Dangerous command auto-approved ("${r.raw}")`,
          ...(indirect ? { severity: "MEDIUM" as const } : {}),
          ...(plainChmod || fileGlob ? { severity: "LOW" as const } : {}),
          confidence: "high",
          evidence: [evidenceAt(r.doc, r.path, `"${r.raw}" in ${r.where}`)],
          ...fixFor(
            r,
            reason.charAt(0).toUpperCase() +
              reason.slice(1) +
              "." +
              middle +
              (fileGlob
                ? ' The glob is only in the file name, inside one project folder, and the rule has no -r, so as written it removes matching files in that folder; reported as LOW. Claude Code\'s "*" can still stand for other text, so prefer the exact file names.'
                : "") +
              (plainChmod
                ? ' chmod alone runs no code and grants no privileges; it is mostly used to make a script executable, so this is reported as LOW. A setuid bit (+s) or a world-writable mode (777) on a system path would be serious, so allow exact commands (for example "chmod +x scripts/run.sh") instead.'
                : "") +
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
