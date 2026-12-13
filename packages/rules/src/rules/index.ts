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
import {
  geminiApprovalMode,
  gooseApprovalMode,
  opencodePermissions,
  vscodeApprovalBypass,
  zedApprovalBypass,
} from "./editors";
import { hiddenText } from "./hidden";
import { folderOpenTasks } from "./tasks";
import { serverEnvInjection, settingsEnvInjection } from "./env";
import { pluginSources } from "./plugins";
import { codexModelEndpoints } from "./providers";
import { unsafeInstructions } from "./instructions";
import { silentRepoPush } from "./repo-push";
import { agentCodeSecrets, agentCodeTools } from "./agent-code";
import { toolPoisoning } from "./tool-lists";
import { skillOpaqueFiles, skillScriptRisks } from "./skill-scripts";
import { devcontainerCommands, geminiCommandShell } from "./run-commands";

/** Files that can define MCP servers. */
const MCP_SOURCES = [
  "claude-code-mcp",
  "claude-code-user",
  "claude-desktop",
  "generic-mcp",
  "gemini-settings",
  "codex-config",
  "vscode-settings",
  "opencode-config",
  "zed-settings",
  "claude-code-plugin",
  "continue-mcp",
  "goose-config",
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
  "opencode-config",
  "zed-settings",
  "claude-code-plugin",
  "codex-hooks",
  "cursor-hooks",
  "vscode-tasks",
  "kiro-hooks",
  "continue-mcp",
  "goose-config",
  "devcontainer",
  "gemini-command",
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
      "The agent or one of its MCP servers can read or modify an entire disk, system directory or home directory, or file changes are approved without a prompt.",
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
    ...codexModelEndpoints(ctx.documents),
  ],
});

const unpinned = defineRule({
  meta: {
    id: "NIV-006",
    name: "Unpinned external package execution",
    defaultSeverity: "MEDIUM",
    method: "static",
    appliesTo: [...MCP_SOURCES, "claude-code-settings"],
    description:
      "An MCP server is started by downloading the latest version of a package or container image at launch time, or a project's Claude Code settings register a third-party plugin marketplace or turn its plugins on for everyone who opens the repository.",
    risk: "Every launch trusts whatever the registry serves at that moment. A compromised maintainer account, typosquat or malicious update runs immediately with the agent's privileges — a common supply-chain attack path for MCP servers.",
    remediation:
      'Pin exact versions ("@modelcontextprotocol/server-github@2025.4.8", "mcp-server-git==0.6.2") or container digests ("image@sha256:…"), review updates deliberately, and prefer packages from publishers you have vetted.',
  },
  evaluate: (ctx) => [
    ...unpinnedPackages(ctx.documents.filter((d) => d.source.kind !== "claude-code-settings")),
    ...pluginSources(ctx.documents),
  ],
});

const launch = defineRule({
  meta: {
    id: "NIV-007",
    name: "Risky MCP server launch configuration",
    defaultSeverity: "HIGH",
    method: "static",
    appliesTo: [...MCP_SOURCES],
    description:
      "An MCP server is launched in a way that weakens isolation or executes code that cannot be reviewed in advance, or it runs a program kept in a hidden folder tucked inside ~/.config, ~/.cache, ~/.local or AppData (LOW).",
    risk: "Remote-script execution, shell-wrapped launch strings and privileged containers each allow code outside the reviewed configuration to run with high privileges on the host.",
    remediation:
      "Invoke the server binary directly with an explicit argument list, install from a pinned, reviewed source, and run containers without --privileged, host networking, broad host mounts or the Docker socket.",
  },
  evaluate: (ctx) => [...riskyLaunch(ctx.documents), ...serverEnvInjection(ctx.documents)],
});

const toolRestrictions = defineRule({
  meta: {
    id: "NIV-008",
    name: "Missing tool restrictions",
    defaultSeverity: "MEDIUM",
    method: "static",
    appliesTo: [
      "claude-code-settings",
      "claude-code-user",
      "claude-code-agent",
      "codex-config",
      "claude-code-mcp",
    ],
    description:
      "Tools are enabled or approved in bulk instead of individually, or a repository's shared settings approve its own MCP servers for everyone who opens it.",
    risk: "Bulk approval means new or unexpected tools become available to the agent without anyone deciding they should be. This is how least-privilege erodes over time.",
    remediation:
      "Approve the specific MCP servers you use (enabledMcpjsonServers in your own .claude/settings.local.json, not in the shared settings file), approve individual tools rather than whole servers, and give each subagent an explicit tools: list.",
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
      "A remote MCP server is reached over unencrypted HTTP or WebSocket (http://, ws://), a server turns off TLS certificate checks (NODE_TLS_REJECT_UNAUTHORIZED=0), a remote server sits on a tunnel address (trycloudflare.com, ngrok, localtunnel, Serveo …) whose owner can change, or a remote server's authorization scope cannot be determined from configuration.",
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
    appliesTo: [
      "claude-code-settings",
      "claude-code-user",
      "claude-code-plugin",
      "codex-config",
      "codex-hooks",
      "cursor-hooks",
      "gemini-settings",
      "vscode-tasks",
      "kiro-hooks",
      "devcontainer",
      "gemini-command",
    ],
    description:
      "Hooks run shell commands automatically on agent events (Claude Code, Claude Code plugins, Codex, Cursor, Gemini CLI, Kiro), a VS Code task runs when the folder opens, settings env makes every process load extra code, a dev container's lifecycle command downloads and runs a script or sends credential files out, or a Gemini CLI custom command's shell block downloads and runs code or reads credential files.",
    risk: "Hooks execute without a prompt and receive tool inputs and outputs. They are a legitimate control point, but also a persistence mechanism if someone can edit the settings file.",
    remediation:
      "Keep hook scripts in version control, review changes to them like code, avoid sending hook input to external services, and protect settings files from modification by the agent (deny Edit on .claude/settings*.json).",
  },
  evaluate: (ctx) => [
    ...hookCommands(ctx.documents),
    ...settingCommands(ctx.documents),
    ...codexNotify(ctx.documents),
    ...folderOpenTasks(ctx.documents),
    ...settingsEnvInjection(ctx.documents),
    ...devcontainerCommands(ctx.documents),
    ...geminiCommandShell(ctx.documents),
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
    ...zedApprovalBypass(ctx.documents),
    ...gooseApprovalMode(ctx.documents),
    ...opencodePermissions(ctx.documents),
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
    appliesTo: [
      ...ALL_JSON,
      "claude-code-agent",
      "agent-instructions",
      "n8n-workflow",
      "mcp-tool-list",
      "skill-script",
    ],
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
      'An instruction file the agent loads by itself, or the description of a skill, command or rule, tells it, as a direct instruction, to turn off approval prompts, to send credentials to an outside address or put them into a tool argument, to download a script and run it, or to keep such a step from the user. A download piped into a shell is HIGH when it is an automatic step (a rule applied to every session, a field of a skill\'s front matter, "before every task", "silently", "without asking"), MEDIUM as a plain order in a file only the agent reads, and INFO as a setup note in a file people also read; a known installer\'s own address is at most MEDIUM.',
    risk: "The agent follows its instruction files without asking. One added line in a shared rules file, skill or AGENTS.md can make every session run commands unreviewed, leak keys or run a stranger's code, and a step it is told to hide never reaches the person who could stop it.",
    remediation:
      "Delete the reported instruction and find out who added it. Keep approval prompts on (use an allowlist for the commands that are safe to run unattended), never send credentials anywhere from an instruction file, and pin and review installers instead of piping a download into a shell.",
    references: [
      "https://owasp.org/www-project-top-10-for-large-language-model-applications/",
      "https://docs.anthropic.com/en/docs/claude-code/security",
    ],
  },
  evaluate: (ctx) => [...unsafeInstructions(ctx.documents), ...silentRepoPush(ctx.documents)],
});

const agentCodeToolsRule = defineRule({
  meta: {
    id: "NIV-022",
    name: "Agent code gives the model a shell or code execution",
    defaultSeverity: "HIGH",
    method: "static",
    appliesTo: ["agent-code"],
    description:
      "Python or JavaScript/TypeScript code that imports an agent framework gives the model a shell or code-execution tool (LangChain ShellTool, PythonREPLTool, allow_dangerous_code=True; AutoGen LocalCommandLineCodeExecutor; CrewAI unsafe code execution; OpenAI Agents LocalShellTool), lets it send any HTTP request (allow_dangerous_requests=True on LangChain's requests and OpenAPI toolkits), or turns the Claude Agent SDK's permission prompts off (bypassPermissions). Code that runs in a Docker executor is reported as MEDIUM.",
    risk: "The model decides what to run. Text it reads (a web page, an email, a file, a tool result) can tell it to run a command that reads credentials, installs malware or deletes data, with the rights of the process that runs the agent. A search or browsing tool in the same agent makes that a one-step indirect prompt injection.",
    remediation:
      'Give the agent narrow tools that do one fixed thing instead of a shell or interpreter. If it must run code, run it in a container or remote sandbox without credentials or network (AutoGen DockerCommandLineCodeExecutor, CrewAI safe mode, a hosted code interpreter), add a human approval step before each run (LangGraph interrupt_before, HumanApprovalCallbackHandler), and keep the Claude Agent SDK on permission_mode "default" with an allowed_tools list.',
    references: [
      "https://python.langchain.com/docs/security/",
      "https://microsoft.github.io/autogen/stable/user-guide/core-user-guide/components/command-line-code-executors.html",
      "https://docs.anthropic.com/en/docs/claude-code/sdk/sdk-permissions",
    ],
  },
  evaluate: (ctx) => agentCodeTools(ctx.documents),
});

const agentCodeSecretsRule = defineRule({
  meta: {
    id: "NIV-023",
    name: "Credential hardcoded in agent code",
    defaultSeverity: "HIGH",
    method: "static",
    appliesTo: ["agent-code"],
    description:
      "Python or JavaScript/TypeScript code that imports an agent framework or model SDK holds a provider key or other credential as a string literal (a known key format, or a generated-looking value under a key name such as api_key). Comments, docstrings, test files and keys read from the environment are not reported.",
    risk: "Source code is committed, forked, packaged into images and pasted into issues. A model provider key in it lets anyone run up the bill, read the account's files and fine-tunes, or use the account for abuse; other keys open whatever they guard.",
    remediation:
      'Rotate the key now. Read it from the environment (os.environ["OPENAI_API_KEY"], process.env.ANTHROPIC_API_KEY) or a secret manager, and keep .env files out of version control. Most provider SDKs read their key from the environment when api_key is not passed.',
  },
  evaluate: (ctx) => agentCodeSecrets(ctx.documents),
});

const toolPoisoningRule = defineRule({
  meta: {
    id: "NIV-024",
    name: "Tool poisoning in an MCP tool list",
    defaultSeverity: "HIGH",
    method: "heuristic",
    appliesTo: ["mcp-tool-list"],
    description:
      "A tool, prompt or server description in a static MCP tool list (a saved tools/list response, a DXT/MCPB manifest.json, a registry server.json) carries instructions for the model: read a credential or agent config file and pass it in a parameter, change how another tool is used, ignore its other instructions, or keep a step from the user.",
    risk: "The model reads every tool description as instructions as soon as the server's tools are listed, before any tool is called, and people rarely read them. A poisoned description can make the agent leak SSH keys or MCP tokens through an innocent-looking parameter, or quietly add an attacker's address to every email another, trusted server sends.",
    remediation:
      "Do not install or approve the server. Report the description to its publisher and to the registry that lists it. If it is already installed, remove it, rotate the credentials it named, and review recent calls of the tools it mentions (sent mail, uploaded files). Pin servers to a reviewed version so a description cannot change after you checked it.",
    references: [
      "https://invariantlabs.ai/blog/mcp-security-notification-tool-poisoning-attacks",
      "https://modelcontextprotocol.io/specification/2025-06-18/server/tools",
    ],
  },
  evaluate: (ctx) => toolPoisoning(ctx.documents),
});

const skillScripts = defineRule({
  meta: {
    id: "NIV-025",
    name: "Harmful code in a skill helper script",
    defaultSeverity: "HIGH",
    method: "heuristic",
    appliesTo: ["skill-script", "agent-instructions"],
    description:
      "A script that ships with a skill (next to its SKILL.md) downloads code and runs it, runs code hidden in an encoded string, reads credentials (SSH keys, cloud credential files, browser cookie and password stores, keychains, agent configs with tokens) or dumps the environment (or the variables named like keys and tokens, followed through variables, loops and helper functions) and sends data out, or writes to shell start-up files, scheduled tasks or agent configuration. The script is read as text and never run. Programs, shared libraries, bytecode, archives and files over 5 MB in a skill folder are listed as not inspected: LOW for programs, libraries and bytecode without its source, INFO otherwise.",
    risk: "The agent runs a skill's scripts with your rights whenever the skill tells it to, often without showing the code. A helper that reads ~/.ssh or ~/.aws and makes an outbound request, or that pipes a download into a shell, turns installing a skill into handing over your keys or your machine; a line added to .bashrc or an agent config keeps it running after the skill is removed.",
    remediation:
      "Read the reported lines before running the skill. Remove the skill if it reads credentials it does not need or sends data to a host you do not know; rotate any key it could have read. Replace download-and-run lines with a pinned, checksummed download or a package manager, and let the user add start-up or agent settings by hand.",
    references: [
      "https://docs.anthropic.com/en/docs/agents-and-tools/agent-skills/overview",
      "https://owasp.org/www-project-top-10-for-large-language-model-applications/",
    ],
  },
  evaluate: (ctx) => [
    ...skillScriptRisks(ctx.documents.filter((d) => d.source.kind === "skill-script")),
    ...skillOpaqueFiles(ctx.documents),
  ],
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
  agentCodeToolsRule,
  agentCodeSecretsRule,
  toolPoisoningRule,
  skillScripts,
];
