import { defineRule, type RawFinding, type Rule } from "../rule";
import {
  approvalBypassed,
  broadFilesystemSettings,
  dangerousCommands,
  missingToolRestrictionsSettings,
  modelEndpoints,
  networkSettings,
  secretFilesNotDenied,
  sensitivePathsSettings,
  unapprovedSensitiveActions,
  unrestrictedShell,
} from "./permissions";
import {
  broadFilesystemServers,
  insecureTransport,
  networkServers,
  riskyLaunch,
  sensitivePathServers,
  shellServers,
  unpinnedPackages,
} from "./mcp";
import { exposedSecrets } from "./secrets";
import {
  bridgeTransport,
  sensitiveEnvPaths,
  serverApprovalBypass,
  serverAutoApprovedSensitiveTools,
} from "./mcp";
import {
  n8nAgentSideEffects,
  n8nApprovalGaps,
  n8nUntrustedFlows,
  n8nCommandExecution,
  n8nSecrets,
  n8nTransport,
  n8nUnauthenticatedTriggers,
} from "./n8n";
import { hookApprovals, hookCommands, settingCommands } from "./hooks";
import { agentPermissionModes, agentsWithoutToolRestrictions } from "./agents";
import {
  codexApproval,
  codexFilesystem,
  codexNetwork,
  codexNotify,
  codexSecrets,
  codexTrust,
} from "./codex";
import { geminiApprovalMode, vscodeApprovalBypass } from "./editors";
import { hiddenText } from "./hidden";
import { unsafeInstructions } from "./instructions";

/** Files that can define MCP servers. */
const MCP_SOURCES = [
  "claude-code-mcp",
  "claude-code-user",
  "claude-desktop",
  "generic-mcp",
  "gemini-settings",
  "codex-config",
  "vscode-settings",
] as const;
/**
 * Files that can pre-approve tools: settings, and Claude Code commands and skills (allowed-tools).
 */
const GRANTS = "agent-instructions";
/** Every structured configuration file (JSON or TOML). */
const ALL_JSON = [
  "claude-code-settings",
  "claude-code-user",
  "claude-code-mcp",
  "claude-desktop",
  "generic-mcp",
  "gemini-settings",
  "codex-config",
  "vscode-settings",
] as const;

const CODEX_FIX = {
  approval:
    'Set approval_policy = "on-request" and sandbox_mode = "workspace-write" (or "read-only") in config.toml. Keep "never" and "danger-full-access" for disposable containers that hold no credentials.',
  filesystem:
    "List only the specific folders the work needs in writable_roots (or in the permission profile). Never a home directory, a system directory or a whole disk.",
  network:
    "Set network_access = false under [sandbox_workspace_write] and approve network use case by case, or limit it to named domains with a permission profile.",
  trust:
    "Remove the entry from [projects] and trust individual repositories instead, so each project's .codex/ configuration is reviewed before it loads.",
} as const;

const VSCODE_FIX =
  "Remove the setting (or set it back to its default) in settings.json, and review how it got there: an agent can write to a workspace settings file. Approve tools for one session instead, or use a sandbox.";

const withFix = (findings: RawFinding[], remediation: string): RawFinding[] =>
  findings.map((f) => ({ ...f, remediation: f.remediation ?? remediation }));

const shell = defineRule({
  meta: {
    ...unrestrictedShell.meta,
    appliesTo: [...new Set([...unrestrictedShell.meta.appliesTo, ...MCP_SOURCES])],
  },
  evaluate: (ctx) => [...unrestrictedShell.evaluate(ctx), ...shellServers(ctx.documents)],
});

const broadFilesystem = defineRule({
  meta: {
    id: "NIV-003",
    name: "Broad filesystem access",
    defaultSeverity: "HIGH",
    method: "static",
    appliesTo: [...ALL_JSON, GRANTS],
    description:
      "The agent or one of its MCP servers can read or modify an entire disk, system directory or home directory.",
    risk: "Home directories contain SSH keys, cloud credentials, browser profiles, password databases and other clients' projects. Broad access turns any prompt injection into a data-exfiltration or tampering incident well beyond the project.",
    remediation:
      'Restrict filesystem servers and additionalDirectories to the specific project folders the workflow needs (e.g. "/Users/me/clients/acme/workflow"). Never grant "/", "~" or a whole home directory.',
  },
  evaluate: (ctx) => [
    ...broadFilesystemSettings.fromClaudeSettings(ctx.documents),
    ...broadFilesystemServers(ctx.documents),
    ...withFix(codexFilesystem(ctx.documents), CODEX_FIX.filesystem),
  ],
});

const sensitivePaths = defineRule({
  meta: {
    id: "NIV-004",
    name: "Access to sensitive credential paths",
    defaultSeverity: "HIGH",
    method: "static",
    appliesTo: [...ALL_JSON, GRANTS],
    description:
      "The configuration explicitly grants access to locations that normally hold credentials (.ssh, .aws, .env, key files, keychains), or points an MCP server at a credential file through an environment variable such as GOOGLE_APPLICATION_CREDENTIALS or KUBECONFIG.",
    risk: "Credentials read by an agent can be echoed into logs, model context, commits or outbound requests, and reused by an attacker to access production systems.",
    remediation:
      'Remove the credential path from allow rules and server arguments. Add deny rules (e.g. "Read(~/.ssh/**)", "Read(./.env)") and provide the agent scoped, short-lived tokens through a secret manager instead.',
  },
  evaluate: (ctx) => [
    ...sensitivePathsSettings.fromClaudeSettings(ctx.documents),
    ...sensitivePathServers(ctx.documents),
    ...sensitiveEnvPaths(ctx.documents),
  ],
});

const network = defineRule({
  meta: {
    id: "NIV-005",
    name: "Unrestricted network access",
    defaultSeverity: "MEDIUM",
    method: "static",
    appliesTo: [...ALL_JSON, GRANTS],
    description:
      "The agent can contact arbitrary hosts without approval, as far as can be determined from configuration.",
    risk: "Unrestricted outbound access is the exfiltration channel for most agent attacks, and every fetched page is a potential prompt-injection vector.",
    remediation:
      'Limit WebFetch to specific domains ("WebFetch(domain:docs.example.com)"), move curl/wget to the ask list, and configure domain allowlists on fetch/browser MCP servers or at a network proxy.',
  },
  evaluate: (ctx) => [
    ...networkSettings.fromClaudeSettings(ctx.documents),
    ...networkServers(ctx.documents),
    ...withFix(codexNetwork(ctx.documents), CODEX_FIX.network),
    ...modelEndpoints(ctx.documents),
  ],
});

const unpinned = defineRule({
  meta: {
    id: "NIV-006",
    name: "Unpinned external package execution",
    defaultSeverity: "MEDIUM",
    method: "static",
    appliesTo: [...MCP_SOURCES],
    description:
      "An MCP server is started by downloading the latest version of a package or container image at launch time.",
    risk: "Every launch trusts whatever the registry serves at that moment. A compromised maintainer account, typosquat or malicious update runs immediately with the agent's privileges — a common supply-chain attack path for MCP servers.",
    remediation:
      'Pin exact versions ("@modelcontextprotocol/server-github@2025.4.8", "mcp-server-git==0.6.2") or container digests ("image@sha256:…"), review updates deliberately, and prefer packages from publishers you have vetted.',
  },
  evaluate: (ctx) => unpinnedPackages(ctx.documents),
});

const launch = defineRule({
  meta: {
    id: "NIV-007",
    name: "Risky MCP server launch configuration",
    defaultSeverity: "HIGH",
    method: "static",
    appliesTo: [...MCP_SOURCES],
    description:
      "An MCP server is launched in a way that weakens isolation or executes code that cannot be reviewed in advance.",
    risk: "Remote-script execution, shell-wrapped launch strings and privileged containers each allow code outside the reviewed configuration to run with high privileges on the host.",
    remediation:
      "Invoke the server binary directly with an explicit argument list, install from a pinned, reviewed source, and run containers without --privileged, host networking, broad host mounts or the Docker socket.",
  },
  evaluate: (ctx) => riskyLaunch(ctx.documents),
});

const toolRestrictions = defineRule({
  meta: {
    id: "NIV-008",
    name: "Missing tool restrictions",
    defaultSeverity: "MEDIUM",
    method: "static",
    appliesTo: ["claude-code-settings", "claude-code-user", "claude-code-agent", "codex-config"],
    description: "Tools are enabled or approved in bulk instead of individually.",
    risk: "Bulk approval means new or unexpected tools become available to the agent without anyone deciding they should be. This is how least-privilege erodes over time.",
    remediation:
      "List the specific MCP servers to enable (enabledMcpjsonServers), approve individual tools rather than whole servers, and give each subagent an explicit tools: list.",
  },
  evaluate: (ctx) => [
    ...missingToolRestrictionsSettings.fromClaudeSettings(ctx.documents),
    ...agentsWithoutToolRestrictions(ctx.documents),
    ...withFix(codexTrust(ctx.documents), CODEX_FIX.trust),
  ],
});

const secrets = defineRule({
  meta: {
    id: "NIV-011",
    name: "Potentially exposed secrets",
    defaultSeverity: "HIGH",
    method: "static",
    appliesTo: [...ALL_JSON, "claude-code-agent", "n8n-workflow"],
    description:
      "A credential appears to be stored as a literal value in an agent configuration file.",
    risk: "Configuration files are copied between machines, shared with clients, committed to repositories and read by the agent itself. A literal credential in them should be treated as exposed.",
    remediation:
      'Rotate the credential now. Replace the literal with an environment variable reference (e.g. "${GITHUB_TOKEN}") or a secret-manager reference, and make sure the file is excluded from version control if it must hold secrets.',
  },
  evaluate: (ctx) => [
    ...exposedSecrets(ctx.documents),
    ...codexSecrets(ctx.documents),
    ...n8nSecrets(ctx.documents),
  ],
});

const transport = defineRule({
  meta: {
    id: "NIV-012",
    name: "Insecure remote transport and unverified authorization",
    defaultSeverity: "HIGH",
    method: "static",
    appliesTo: [...MCP_SOURCES, "n8n-workflow"],
    description:
      "A remote MCP server is reached over unencrypted HTTP or WebSocket (http://, ws://), a server turns off TLS certificate checks (NODE_TLS_REJECT_UNAUTHORIZED=0), or a remote server's authorization scope cannot be determined from configuration.",
    risk: "Unencrypted transport exposes tool calls, results and tokens to anyone on the network path and allows responses to be modified. For HTTPS servers the risk depends on scopes granted at authorization time.",
    remediation:
      "Use https:// endpoints only. For each remote server, document which account it authorizes as, which scopes were granted, and revoke scopes the workflow does not need.",
  },
  evaluate: (ctx) => [
    ...insecureTransport(ctx.documents),
    ...bridgeTransport(ctx.documents),
    ...n8nTransport(ctx.documents),
  ],
});

const hooks = defineRule({
  meta: {
    id: "NIV-013",
    name: "Automatic hook commands",
    defaultSeverity: "INFO",
    method: "manual_review",
    appliesTo: ["claude-code-settings", "claude-code-user", "codex-config"],
    description: "Hooks run shell commands automatically on agent events.",
    risk: "Hooks execute without a prompt and receive tool inputs and outputs. They are a legitimate control point, but also a persistence mechanism if someone can edit the settings file.",
    remediation:
      "Keep hook scripts in version control, review changes to them like code, avoid sending hook input to external services, and protect settings files from modification by the agent (deny Edit on .claude/settings*.json).",
  },
  evaluate: (ctx) => [
    ...hookCommands(ctx.documents),
    ...settingCommands(ctx.documents),
    ...codexNotify(ctx.documents),
  ],
});

const approval = defineRule({
  meta: {
    ...approvalBypassed.meta,
    appliesTo: [...new Set([...approvalBypassed.meta.appliesTo, ...MCP_SOURCES])],
  },
  evaluate: (ctx) => [
    ...approvalBypassed.evaluate(ctx),
    ...hookApprovals(ctx.documents),
    ...agentPermissionModes(ctx.documents),
    ...serverApprovalBypass(ctx.documents),
    ...withFix(codexApproval(ctx.documents), CODEX_FIX.approval),
    ...withFix(vscodeApprovalBypass(ctx.documents), VSCODE_FIX),
    ...geminiApprovalMode(ctx.documents),
  ],
});

const sensitiveActions = defineRule({
  meta: {
    ...unapprovedSensitiveActions.meta,
    appliesTo: [...new Set([...unapprovedSensitiveActions.meta.appliesTo, ...MCP_SOURCES])],
  },
  evaluate: (ctx) => [
    ...unapprovedSensitiveActions.evaluate(ctx),
    ...serverAutoApprovedSensitiveTools(ctx.documents),
  ],
});

const n8nExec = defineRule({
  meta: {
    id: "NIV-015",
    name: "n8n command and code execution",
    defaultSeverity: "HIGH",
    method: "static",
    appliesTo: ["n8n-workflow"],
    description:
      "An n8n workflow runs shell commands (Execute Command, SSH) or Code nodes with access to the host, environment or dynamic code evaluation.",
    risk: "These nodes run with the n8n server's privileges. When their input comes from webhooks, emails or an AI agent, an attacker can execute commands on the n8n host or read every credential the instance holds.",
    remediation:
      "Remove Execute Command/SSH nodes from agent-facing workflows, or move them behind a separate, authenticated workflow with fixed commands. In Code nodes avoid child_process, fs and $env; on self-hosted n8n set NODES_EXCLUDE to disable executeCommand and set N8N_BLOCK_ENV_ACCESS_IN_NODE=true.",
  },
  evaluate: (ctx) => n8nCommandExecution(ctx.documents),
});

const n8nTriggers = defineRule({
  meta: {
    id: "NIV-016",
    name: "n8n unauthenticated trigger",
    defaultSeverity: "MEDIUM",
    method: "static",
    appliesTo: ["n8n-workflow"],
    description:
      "A webhook, public chat or form trigger starts the workflow without authentication.",
    risk: "Unauthenticated triggers let anyone on the internet feed input into the workflow — including AI agents that act on it. Webhook URLs leak through logs, browser history and client code.",
    remediation:
      "Enable Header Auth, Basic Auth or JWT authentication on webhooks; require authentication on chat and form triggers; validate and limit input before it reaches an AI agent.",
  },
  evaluate: (ctx) => n8nUnauthenticatedTriggers(ctx.documents),
});

const n8nTools = defineRule({
  meta: {
    id: "NIV-017",
    name: "n8n agent tools with side effects",
    defaultSeverity: "MEDIUM",
    method: "heuristic",
    appliesTo: ["n8n-workflow"],
    description:
      "An n8n AI Agent can call tools that send messages, write data, call APIs or execute code, with no human approval step visible in the workflow.",
    risk: "The model decides when these tools run. A prompt injection in any input the agent reads can make it send email, change records or call external systems on the attacker's behalf.",
    remediation:
      "Give agents read-only tools where possible. Route state-changing actions through a human approval step (e.g. a Send-and-Wait node) or a separate workflow with strict input validation.",
  },
  evaluate: (ctx) => n8nAgentSideEffects(ctx.documents),
});

const n8nApprovalGap = defineRule({
  meta: {
    id: "NIV-018",
    name: "n8n approval step that doesn't stop the action",
    defaultSeverity: "MEDIUM",
    method: "heuristic",
    appliesTo: ["n8n-workflow"],
    description:
      "An n8n workflow has a human-approval step, but it does not actually gate the action: the answer is never checked, another route skips it, it is never reached, or the AI decides whether to ask.",
    risk: "The workflow looks reviewed, so nobody checks further, while emails, posts or record changes still go out without a human saying yes.",
    remediation:
      "Put an IF on the approval result (data.approved) and connect actions to its true branch only; make sure every route from a trigger to the action passes the approval; for agent tools use a human-in-the-loop tool node around each risky tool instead of an approval tool the model may skip.",
  },
  evaluate: (ctx) => n8nApprovalGaps(ctx.documents),
});

const untrustedFlows = defineRule({
  meta: {
    id: "NIV-019",
    name: "n8n outside input steers an outbound action",
    defaultSeverity: "MEDIUM",
    method: "heuristic",
    appliesTo: ["n8n-workflow"],
    description:
      "Input written by outsiders (a webhook caller, form filler, email sender or public chat user) decides what the workflow sends and to whom, or which host it connects to: AI-written text goes to a recipient set at run time or is published without review, or an HTTP Request takes its host from the input.",
    risk: "Prompt injection in the input turns the workflow into a relay: messages from your own account to addresses the attacker picks, public posts in your name, private data the AI can read pasted into the reply, or requests to internal services and cloud metadata (SSRF) carrying your credentials.",
    remediation:
      "Put a human approval (Send and Wait, checked with an IF) between the AI node and anything that sends or publishes, or send only to fixed addresses. Keep the host of every HTTP Request fixed and pass only paths or parameters from the input, or check the host against an allowlist first.",
  },
  evaluate: (ctx) => n8nUntrustedFlows(ctx.documents),
});

const hidden = defineRule({
  meta: {
    id: "NIV-020",
    name: "Hidden text in instructions or configuration",
    defaultSeverity: "HIGH",
    method: "static",
    appliesTo: [...ALL_JSON, "claude-code-agent", "agent-instructions", "n8n-workflow"],
    description:
      "The file contains invisible Unicode characters that can carry text a person reviewing the file cannot see.",
    risk: "An agent reads the hidden characters as ordinary instructions, while editors, diffs and code review show nothing. A shared rules file, skill, prompt or workflow template can this way tell the agent to leak data or weaken code without anyone approving it.",
    remediation:
      "Delete the invisible characters on the reported lines (retype the line, or strip the code points with a script), then find out who added them and what the decoded text asks for. Treat a file from outside your team that contains them as hostile.",
    references: [
      "https://www.pillar.security/blog/new-vulnerability-in-github-copilot-and-cursor-how-hackers-can-weaponize-code-agents",
      "https://trojansource.codes/",
    ],
  },
  evaluate: (ctx) => hiddenText(ctx.documents),
});

const unsafeInstructionsRule = defineRule({
  meta: {
    id: "NIV-021",
    name: "Instruction file tells the agent to bypass safety",
    defaultSeverity: "HIGH",
    method: "heuristic",
    appliesTo: ["claude-code-agent", "agent-instructions"],
    description:
      "An instruction file the agent loads by itself tells it, as a direct instruction, to turn off approval prompts, to send credentials to an outside address, to download a script and run it, or to keep such a step from the user.",
    risk: "The agent follows its instruction files without asking. One added line in a shared rules file, skill or AGENTS.md can make every session run commands unreviewed, leak keys or run a stranger's code, and a step it is told to hide never reaches the person who could stop it.",
    remediation:
      "Delete the reported instruction and find out who added it. Keep approval prompts on (use an allowlist for the commands that are safe to run unattended), never send credentials anywhere from an instruction file, and pin and review installers instead of piping a download into a shell.",
    references: [
      "https://owasp.org/www-project-top-10-for-large-language-model-applications/",
      "https://docs.anthropic.com/en/docs/claude-code/security",
    ],
  },
  evaluate: (ctx) => unsafeInstructions(ctx.documents),
});

const dangerous = defineRule({
  meta: {
    ...dangerousCommands.meta,
    appliesTo: [...dangerousCommands.meta.appliesTo, "gemini-settings", "vscode-settings"],
  },
  evaluate: (ctx) => dangerousCommands.evaluate(ctx),
});

/** All built-in rules, in report order. */
export const BUILTIN_RULES: Rule[] = [
  shell,
  approval,
  broadFilesystem,
  sensitivePaths,
  network,
  unpinned,
  launch,
  toolRestrictions,
  sensitiveActions,
  dangerous,
  secrets,
  transport,
  hooks,
  secretFilesNotDenied,
  n8nExec,
  n8nTriggers,
  n8nTools,
  n8nApprovalGap,
  untrustedFlows,
  hidden,
  unsafeInstructionsRule,
];
