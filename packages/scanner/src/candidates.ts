import { parse as parseJsonc, type ParseError } from "jsonc-parser";
import {
  jsonNestingDepth,
  MAX_JSON_DEPTH,
  type ConfigSource,
  type SourceKind,
} from "@nivoryn/shared";

export interface Candidate {
  relPath: string;
  kind: SourceKind;
  label: string;
  /**
   * The file is listed as a source only when its text mentions a setting NIVORYN evaluates. Used for
   * files that exist in most repositories for unrelated reasons (.vscode/settings.json).
   */
  onlyIfRelevant?: boolean;
}

export const PROJECT_CANDIDATES: Candidate[] = [
  {
    relPath: ".claude/settings.json",
    kind: "claude-code-settings",
    label: "Claude Code project settings",
  },
  {
    relPath: ".claude/settings.local.json",
    kind: "claude-code-settings",
    label: "Claude Code local project settings",
  },
  { relPath: ".mcp.json", kind: "claude-code-mcp", label: "Claude Code project MCP servers" },
  { relPath: "mcp.json", kind: "generic-mcp", label: "Generic MCP configuration" },
  { relPath: ".cursor/mcp.json", kind: "generic-mcp", label: "Cursor project MCP configuration" },
  { relPath: ".vscode/mcp.json", kind: "generic-mcp", label: "VS Code MCP configuration" },
  {
    relPath: ".vscode/settings.json",
    kind: "vscode-settings",
    label: "VS Code workspace settings (agent approvals)",
    onlyIfRelevant: true,
  },
  { relPath: ".codex/config.toml", kind: "codex-config", label: "Codex CLI project configuration" },
  {
    relPath: ".gemini/settings.json",
    kind: "gemini-settings",
    label: "Gemini CLI project settings",
  },
  { relPath: ".roo/mcp.json", kind: "generic-mcp", label: "Roo Code project MCP configuration" },
  {
    relPath: ".kiro/settings/mcp.json",
    kind: "generic-mcp",
    label: "Kiro project MCP configuration",
  },
  // Windsurf: its MCP documentation (docs.windsurf.com/windsurf/cascade/mcp, which now redirects to
  // docs.devin.ai/desktop/cascade/mcp, December 2026) documents a project file .devin/mcp_config.json
  // (committed) and .devin/mcp_config.local.json (local override). .windsurf/mcp_config.json is not
  // documented, but teams commit it next to .windsurf/rules/, so it is read when present. All three
  // use the same "mcpServers" format as ~/.codeium/windsurf/mcp_config.json.
  {
    relPath: ".windsurf/mcp_config.json",
    kind: "generic-mcp",
    label: "Windsurf project MCP configuration",
  },
  {
    relPath: ".devin/mcp_config.json",
    kind: "generic-mcp",
    label: "Windsurf (Devin Desktop) project MCP configuration",
  },
  {
    relPath: ".devin/mcp_config.local.json",
    kind: "generic-mcp",
    label: "Windsurf (Devin Desktop) local project MCP configuration",
  },
  {
    relPath: "claude_desktop_config.json",
    kind: "claude-desktop",
    label: "Claude Desktop configuration (project copy)",
  },
  // Hook files, tasks and further MCP configurations. Each format was checked against the
  // product's own documentation (December 2026):
  // - .vscode/tasks.json, runOptions.runOn "folderOpen": https://code.visualstudio.com/docs/debugtest/tasks
  // - .codex/hooks.json: https://developers.openai.com/codex/hooks
  // - .cursor/hooks.json: https://cursor.com/docs/agent/hooks
  // - .claude-plugin/plugin.json: https://code.claude.com/docs/en/plugins-reference
  // - opencode.json(c), .opencode/opencode.json(c): https://opencode.ai/docs/config/ and
  //   https://opencode.ai/docs/mcp-servers/ (older files: "mcp": { name: {...} }, https://opencode.ai/config.json)
  // - .junie/mcp/mcp.json: https://junie.jetbrains.com/docs/junie-cli-mcp-configuration.html
  // - .amazonq/mcp.json: https://docs.aws.amazon.com/amazonq/latest/qdeveloper-ug/mcp-ide.html
  // - .github/mcp.json: https://docs.github.com/en/copilot/how-tos/copilot-cli/customize-copilot/add-mcp-servers
  // - cline_mcp_settings.json (a copy kept in the project): https://docs.cline.bot/mcp/configuring-mcp-servers
  // - .zed/settings.json context_servers: https://zed.dev/docs/ai/mcp
  {
    relPath: ".vscode/tasks.json",
    kind: "vscode-tasks",
    label: "VS Code tasks (run when the folder opens)",
    onlyIfRelevant: true,
  },
  { relPath: ".codex/hooks.json", kind: "codex-hooks", label: "Codex CLI project hooks" },
  { relPath: ".cursor/hooks.json", kind: "cursor-hooks", label: "Cursor project hooks" },
  {
    relPath: ".claude-plugin/plugin.json",
    kind: "claude-code-plugin",
    label: "Claude Code plugin manifest",
  },
  { relPath: "opencode.json", kind: "opencode-config", label: "opencode project configuration" },
  { relPath: "opencode.jsonc", kind: "opencode-config", label: "opencode project configuration" },
  {
    relPath: ".opencode/opencode.json",
    kind: "opencode-config",
    label: "opencode project configuration",
  },
  {
    relPath: ".opencode/opencode.jsonc",
    kind: "opencode-config",
    label: "opencode project configuration",
  },
  { relPath: ".junie/mcp/mcp.json", kind: "generic-mcp", label: "Junie project MCP configuration" },
  {
    relPath: ".amazonq/mcp.json",
    kind: "generic-mcp",
    label: "Amazon Q project MCP configuration",
  },
  {
    relPath: ".github/mcp.json",
    kind: "generic-mcp",
    label: "GitHub Copilot CLI project MCP configuration",
  },
  {
    relPath: "cline_mcp_settings.json",
    kind: "generic-mcp",
    label: "Cline MCP settings (project copy)",
  },
  {
    relPath: ".zed/settings.json",
    kind: "zed-settings",
    label: "Zed project settings (MCP servers, agent tool approval)",
    onlyIfRelevant: true,
  },
  // Dev containers: the specification's locations, in order of precedence, are
  // .devcontainer/devcontainer.json, .devcontainer.json and .devcontainer/<folder>/devcontainer.json
  // (one level deep, listed in discovery). https://containers.dev/implementors/spec/
  {
    relPath: ".devcontainer/devcontainer.json",
    kind: "devcontainer",
    label: "Dev container definition",
  },
  { relPath: ".devcontainer.json", kind: "devcontainer", label: "Dev container definition" },
];

/**
 * Folders whose files are configuration of one kind, listed like instruction folders (one level
 * deep, or `depth` levels), each format checked against the product's documentation (December
 * 2026):
 * - Kiro hooks, .kiro/hooks/<id>.json: https://kiro.dev/docs/hooks/
 * - Gemini CLI custom commands, .gemini/commands/**\/*.toml (sub-folders are namespaces):
 *   https://geminicli.com/docs/cli/custom-commands/
 * - Continue MCP servers, .continue/mcpServers/ (YAML blocks, or JSON copied from other clients):
 *   https://docs.continue.dev/customize/deep-dives/mcp
 */
export const CONFIG_DIRS: {
  dir: string;
  exts: string[];
  kind: SourceKind;
  label: string;
  depth?: number;
}[] = [
  { dir: ".kiro/hooks", exts: [".json"], kind: "kiro-hooks", label: "Kiro hook" },
  {
    dir: ".gemini/commands",
    exts: [".toml"],
    kind: "gemini-command",
    label: "Gemini CLI custom command",
    depth: 4,
  },
  {
    dir: ".continue/mcpServers",
    exts: [".yaml"],
    kind: "continue-mcp",
    label: "Continue MCP server block",
  },
  {
    dir: ".continue/mcpServers",
    exts: [".json"],
    kind: "generic-mcp",
    label: "Continue MCP server file",
  },
];

/** Folders below .devcontainer/ that may each hold a devcontainer.json (one level deep). */
export const DEVCONTAINER_DIR = ".devcontainer";

/**
 * Folders whose sub-folders may each hold a Claude Code plugin (a folder with a .claude-plugin/
 * folder): the project's top-level folders and plugins/*, the layout of a plugin marketplace.
 * The project root itself is covered by PROJECT_CANDIDATES (.claude-plugin/plugin.json, .mcp.json)
 * plus hooks/hooks.json when .claude-plugin/ exists.
 */
export const PLUGIN_PARENT_DIRS = ["", "plugins"];
/** At most this many plugin folders are read from one parent folder. */
export const MAX_PLUGINS_PER_DIR = 100;

/**
 * Instruction files a coding agent loads into its context by itself. They are read as plain text
 * and checked for hidden characters (NIV-020) and for instructions that bypass safety (NIV-021);
 * nothing in them is executed or followed.
 */
export const INSTRUCTION_FILES: { relPath: string; label: string }[] = [
  { relPath: "AGENTS.md", label: "Agent instructions (AGENTS.md)" },
  { relPath: "AGENTS.override.md", label: "Agent instructions (AGENTS.override.md)" },
  { relPath: "CLAUDE.md", label: "Claude Code instructions (CLAUDE.md)" },
  { relPath: "CLAUDE.local.md", label: "Claude Code local instructions" },
  { relPath: ".claude/CLAUDE.md", label: "Claude Code instructions (.claude/CLAUDE.md)" },
  { relPath: "GEMINI.md", label: "Gemini CLI instructions (GEMINI.md)" },
  { relPath: ".cursorrules", label: "Cursor rules (.cursorrules)" },
  { relPath: ".windsurfrules", label: "Windsurf rules (.windsurfrules)" },
  { relPath: ".clinerules", label: "Cline rules (.clinerules)" },
  { relPath: ".github/copilot-instructions.md", label: "GitHub Copilot instructions" },
];

/**
 * Levels of .claude/commands/ that are read (1 is the folder alone). Claude Code reads commands in
 * sub-folders too: .claude/commands/frontend/component.md is /frontend:component (Claude Code docs,
 * "Extend Claude with skills", how a skill gets its command name).
 */
export const COMMAND_FOLDER_DEPTH = 4;

/**
 * Folders listed for instruction files with the given extensions: one level deep, or `depth` levels
 * when set.
 */
export const INSTRUCTION_DIRS: { dir: string; exts: string[]; label: string; depth?: number }[] = [
  { dir: ".cursor/rules", exts: [".mdc", ".md"], label: "Cursor rule" },
  { dir: ".github/instructions", exts: [".md"], label: "GitHub Copilot instructions file" },
  { dir: ".github/prompts", exts: [".md"], label: "GitHub Copilot prompt file" },
  {
    dir: ".claude/commands",
    exts: [".md"],
    label: "Claude Code command",
    depth: COMMAND_FOLDER_DEPTH,
  },
  { dir: ".claude/rules", exts: [".md"], label: "Claude Code rule" },
  { dir: ".windsurf/rules", exts: [".md"], label: "Windsurf rule" },
  { dir: ".clinerules", exts: [".md"], label: "Cline rule" },
  { dir: ".roo/rules", exts: [".md"], label: "Roo Code rule" },
  { dir: ".kiro/steering", exts: [".md"], label: "Kiro steering file" },
];

/**
 * Folders whose sub-folders each hold one SKILL.md: Claude Code's own, and the shared folders that
 * Codex (`.agents/skills`, https://developers.openai.com/codex/skills) and GitHub Copilot
 * (`.github/skills`, https://code.visualstudio.com/docs/agents/reference/agent-skills-reference)
 * read; VS Code reads all three.
 */
export const SKILL_DIRS = [".claude/skills", ".agents/skills", ".github/skills"];
/** The same in the home folder (read with --include-user-config); Copilot's is ~/.copilot/skills. */
export const USER_SKILL_DIRS = [".claude/skills", ".agents/skills", ".copilot/skills"];
/** The product label of a skill folder ("Claude Code skill", "GitHub Copilot skill" …). */
export function skillLabel(dir: string): string {
  if (dir.startsWith(".claude/")) return "Claude Code skill";
  if (dir.startsWith(".github/") || dir.startsWith(".copilot/")) return "GitHub Copilot skill";
  return "Shared agent skill";
}
/** A skills folder in a path: .claude/skills, .agents/skills, .github/skills, .copilot/skills. */
const SKILLS_FOLDER = /(?:^|\/)(\.(?:claude|agents|github|copilot)\/skills)\/[^/]+\//;

/**
 * Files in a skill folder whose content cannot be read as text: programs, shared libraries,
 * bytecode, archives and very large files. They are listed (never run, never unpacked) so a report
 * says they were not inspected instead of treating the skill as clean. Same depth as the scripts;
 * __pycache__ is entered here, dependency folders are not.
 */
export const SKILL_INVENTORY_MAX_FILES = 2000;
export const SKILL_INVENTORY_LARGE_BYTES = 5 * 1024 * 1024;

/**
 * Helper scripts next to a SKILL.md: these extensions, in the skill folder and its sub-folders
 * (SKILL_SCRIPT_DEPTH levels, the skill folder being 1), at most SKILL_SCRIPT_MAX_FILES per skill.
 * Read as text and never run. Dependency and build folders and minified files are not read.
 */
export const SKILL_SCRIPT_EXTS = [
  ".sh",
  ".bash",
  ".zsh",
  ".py",
  ".js",
  ".mjs",
  ".cjs",
  ".ts",
  ".mts",
  ".cts",
  ".ps1",
];
export const SKILL_SCRIPT_DEPTH = 3;
export const SKILL_SCRIPT_MAX_FILES = 50;
export const SKILL_SCRIPT_SKIP_DIRS = new Set([
  "node_modules",
  ".git",
  "venv",
  ".venv",
  "env",
  "__pycache__",
  "site-packages",
  "dist",
  "build",
  "vendor",
  "third_party",
  "third-party",
]);
export function isSkillScriptName(name: string): boolean {
  const n = name.toLowerCase();
  if (n.endsWith(".d.ts") || /\.min\.[mc]?js$/.test(n)) return false;
  return SKILL_SCRIPT_EXTS.some((e) => n.endsWith(e));
}

/**
 * Folders probed for static MCP tool lists (saved tools/list responses, DXT/MCPB manifest.json,
 * registry server.json): every .json file in them, TOOL_LIST_DEPTH levels deep. Root JSON files are
 * probed already (with the n8n exports). A file counts only if its content has the shape of a
 * tool list; any other JSON is ignored silently.
 */
export const TOOL_LIST_DIRS = [
  "mcp-tools",
  "mcp",
  ".mcp",
  "mcp-server",
  "tools",
  "server",
  ".smithery",
  "dxt",
  "mcpb",
  "extension",
];
export const TOOL_LIST_DEPTH = 2;
/**
 * Elsewhere in the project, JSON files whose name mentions tools, a manifest, a server or MCP are
 * probed too (tools-list.json, mcp_tools.json, packages/x/manifest.json …), TOOL_LIST_WALK_DEPTH
 * levels deep (the root being 1), in at most TOOL_LIST_MAX_DIRS folders. Hidden folders other than
 * the ones below, and dependency and build folders, are not entered.
 */
export const TOOL_LIST_NAME = /(?:tool|manifest|server|mcp)[^/\\]*\.json$/i;
export const TOOL_LIST_WALK_DEPTH = 4;
export const TOOL_LIST_MAX_DIRS = 20000;
export const TOOL_LIST_HIDDEN_DIRS = new Set([".smithery", ".mcp", ".well-known", ".lovable"]);
export const TOOL_LIST_MAX_FILES = 200;

/** At most this many files are read from one instruction folder; the rest are reported as skipped. */
export const MAX_FILES_PER_INSTRUCTION_DIR = 100;

/** True when a settings.json mentions an agent setting NIVORYN evaluates. */
export function mentionsAgentSettings(text: string): boolean {
  return /"(chat\.[A-Za-z.]+|github\.copilot\.[A-Za-z.]+|mcp)"\s*:/.test(text);
}

/**
 * True when a file listed only if relevant holds something NIVORYN evaluates: agent settings in a
 * VS Code settings.json, a task that runs when the folder opens, MCP servers in Zed settings.
 */
export function isRelevantText(kind: SourceKind, text: string): boolean {
  // Fast path on the raw text, then the parsed keys and values: a key written with an escape
  // ("chat\u002etools…") or with a comment before its colon is the same key to the client.
  if (kind === "vscode-tasks") {
    if (/"folderOpen"/.test(text)) return true;
  } else if (kind === "zed-settings") {
    if (/"(context_servers|always_allow_tool_actions|tool_permissions)"\s*:/.test(text))
      return true;
  } else if (mentionsAgentSettings(text)) return true;
  // Too deep to walk: kept, so the parser reports it instead of the file being dropped silently.
  if (jsonNestingDepth(text) > MAX_JSON_DEPTH) return true;
  const errors: ParseError[] = [];
  const data: unknown = parseJsonc(text, errors, { allowTrailingComma: true });
  const keyTest =
    kind === "zed-settings"
      ? (k: string) =>
          k === "context_servers" || k === "always_allow_tool_actions" || k === "tool_permissions"
      : kind === "vscode-tasks"
        ? () => false
        : (k: string) => AGENT_SETTING_KEY.test(k);
  const valueTest = kind === "vscode-tasks" ? (v: string) => v === "folderOpen" : () => false;
  const stack: unknown[] = [data];
  while (stack.length > 0) {
    const node = stack.pop();
    if (typeof node === "string") {
      if (valueTest(node)) return true;
    } else if (Array.isArray(node)) {
      for (const item of node) stack.push(item);
    } else if (node !== null && typeof node === "object") {
      for (const [k, v] of Object.entries(node)) {
        if (keyTest(k)) return true;
        stack.push(v);
      }
    }
  }
  return false;
}

const AGENT_SETTING_KEY = /^(chat\.[A-Za-z.]+|github\.copilot\.[A-Za-z.]+|mcp)$/;

/** Classify a file by its path alone, mirroring disk discovery. Used for uploads and --file. */
export function classifyVirtualPath(path: string): Pick<ConfigSource, "kind" | "label"> | null {
  const p = path.replace(/\\/g, "/").replace(/^\.\//, "");
  const name = p.split("/").pop() ?? "";
  for (const c of PROJECT_CANDIDATES)
    if (p === c.relPath || p.endsWith(`/${c.relPath}`)) return { kind: c.kind, label: c.label };
  if (/(^|\/)\.claude\/agents\/[^/]+\.md$/.test(p))
    return { kind: "claude-code-agent", label: "Claude Code subagent definition" };
  for (const f of INSTRUCTION_FILES)
    if (p === f.relPath || p.endsWith(`/${f.relPath}`))
      return { kind: "agent-instructions", label: f.label };
  if (name.endsWith(".md") && /(^|\/)\.claude\/commands\/./.test(p))
    return { kind: "agent-instructions", label: "Claude Code command" };
  for (const d of INSTRUCTION_DIRS)
    if (
      new RegExp(`(^|/)${d.dir.replace(/[.]/g, "\\.")}/[^/]+$`).test(p) &&
      d.exts.some((e) => name.endsWith(e))
    )
      return { kind: "agent-instructions", label: d.label };
  const skill = SKILLS_FOLDER.exec(p);
  if (skill && /(?:^|\/)\.[a-z]+\/skills\/[^/]+\/SKILL\.md$/.test(p))
    return { kind: "agent-instructions", label: skillLabel(skill[1]!) };
  if (/(^|\/)\.devcontainer\.json$|(^|\/)\.devcontainer\/([^/]+\/)?devcontainer\.json$/.test(p))
    return { kind: "devcontainer", label: "Dev container definition" };
  if (/(^|\/)\.kiro\/hooks\/[^/]+\.json$/.test(p))
    return { kind: "kiro-hooks", label: "Kiro hook" };
  if (/(^|\/)\.gemini\/commands\/.+\.toml$/.test(p))
    return { kind: "gemini-command", label: "Gemini CLI custom command" };
  if (/(^|\/)\.continue\/mcpServers\/[^/]+\.yaml$/.test(p))
    return { kind: "continue-mcp", label: "Continue MCP server block" };
  if (/(^|\/)\.continue\/mcpServers\/[^/]+\.json$/.test(p))
    return { kind: "generic-mcp", label: "Continue MCP server file" };
  if (/(^|\/)goose\/config\.yaml$/.test(p))
    return { kind: "goose-config", label: "Goose configuration (extensions)" };
  if (/(^|\/)\.?codex\/[A-Za-z0-9_-]+\.config\.toml$/.test(p))
    return { kind: "codex-config", label: "Codex CLI profile file" };
  if (/(^|\/)hooks\/hooks\.json$/.test(p))
    return { kind: "claude-code-plugin", label: "Claude Code plugin hooks" };
  if (name === "tasks.json" && /(^|\/)\.vscode\//.test(p))
    return { kind: "vscode-tasks", label: "VS Code tasks" };
  if (skill && isSkillScriptName(name))
    return { kind: "skill-script", label: `${skillLabel(skill[1]!)} script` };
  if (name === ".claude.json")
    return { kind: "claude-code-user", label: "Claude Code user state (MCP servers)" };
  if (name === "settings.json" && p.includes(".claude/"))
    return { kind: "claude-code-settings", label: "Claude Code settings" };
  if (name === "settings.json" && p.includes(".gemini/"))
    return { kind: "gemini-settings", label: "Gemini CLI settings" };
  if (name === "settings.json" && /(^|\/)(\.vscode|Code( - Insiders)?\/User)\//.test(p))
    return { kind: "vscode-settings", label: "VS Code settings (agent approvals)" };
  if (name === "claude_desktop_config.json")
    return { kind: "claude-desktop", label: "Claude Desktop configuration" };
  if (/(^|\/)(mcp|mcp_config|\.mcp)\.json$/.test(p))
    return { kind: "generic-mcp", label: "MCP configuration" };
  if (name === "config.toml") return { kind: "codex-config", label: "Codex CLI configuration" };
  if (name.endsWith(".json")) return { kind: "n8n-workflow", label: "n8n workflow export" };
  return null;
}

export const SUPPORTED_SOURCES_DESCRIPTION = [
  "Claude Code: .claude/settings.json, .claude/settings.local.json, .mcp.json, .claude/agents/*.md",
  "Claude Code (user, opt-in): ~/.claude/settings.json, ~/.claude.json, ~/.claude/agents/*.md",
  "Claude Desktop: claude_desktop_config.json (project copy; OS location with --include-user-config)",
  "Codex CLI: .codex/config.toml, .codex/hooks.json (user, opt-in: ~/.codex/config.toml, ~/.codex/hooks.json, ~/.codex/<name>.config.toml profile files; legacy [profiles.<name>] tables are reported as notes, since Codex 0.134 and later ignore them)",
  "Gemini CLI: .gemini/settings.json (its hooks included) and the !{...} shell blocks of custom commands in .gemini/commands/ (user, opt-in: ~/.gemini/settings.json, ~/.gemini/commands/)",
  "Cursor: .cursor/mcp.json, .cursor/hooks.json (user, opt-in: ~/.cursor/mcp.json, ~/.cursor/hooks.json)",
  "Claude Code plugins: .claude-plugin/plugin.json, hooks/hooks.json and .mcp.json of a plugin at the project root, in a top-level folder or in plugins/*/; extraKnownMarketplaces and enabledPlugins in project settings (user, opt-in: installed plugins in ~/.claude/plugins/cache/, their hooks, MCP servers, commands and skills)",
  "opencode: opencode.json, opencode.jsonc, .opencode/opencode.json(c) (user, opt-in: ~/.config/opencode/opencode.json)",
  "Zed: .zed/settings.json when it defines context_servers or agent tool approval (user, opt-in: ~/.config/zed/settings.json on macOS and Linux)",
  "VS Code tasks: .vscode/tasks.json when a task runs on folder open",
  "VS Code: .vscode/mcp.json, and .vscode/settings.json when it holds agent settings (user, opt-in: the VS Code user settings.json)",
  "Generic MCP: mcp.json, .cursor/mcp.json, .windsurf/mcp_config.json, .devin/mcp_config.json, .devin/mcp_config.local.json, .roo/mcp.json, .kiro/settings/mcp.json, .junie/mcp/mcp.json, .amazonq/mcp.json, .github/mcp.json, cline_mcp_settings.json (user, opt-in: ~/.cursor/mcp.json, ~/.codeium/windsurf/mcp_config.json, ~/.kiro/settings/mcp.json, ~/.junie/mcp/mcp.json, ~/.aws/amazonq/mcp.json, ~/.config/devin/mcp_config.json)",
  "Kiro hooks: .kiro/hooks/*.json (user, opt-in: ~/.kiro/hooks/)",
  "Continue: .continue/mcpServers/*.yaml and *.json",
  "Goose (user, opt-in): ~/.config/goose/config.yaml extensions and GOOSE_MODE",
  "Dev containers: .devcontainer/devcontainer.json, .devcontainer.json, .devcontainer/*/devcontainer.json (lifecycle commands)",
  "Instruction files (checked for hidden characters): AGENTS.md, CLAUDE.md, GEMINI.md, .cursorrules, .windsurfrules, .clinerules, .github/copilot-instructions.md, .cursor/rules/, .github/instructions/, .github/prompts/, .claude/commands/ (and sub-folders), .claude/rules/, .claude/skills/*/SKILL.md, .agents/skills/*/SKILL.md, .github/skills/*/SKILL.md, .windsurf/rules/, .roo/rules/, .kiro/steering/, and files that CLAUDE.md, CLAUDE.local.md, .claude/CLAUDE.md, AGENTS.md or .claude/rules/ import with @path (inside the project; from the home directory with --include-user-config)",
  "Claude Code commands and skills: the tools their allowed-tools frontmatter pre-approves are checked like permissions.allow rules",
  "Agent code: Python, JavaScript and TypeScript files (.py, .js, .mjs, .cjs, .ts, .mts, .cts) that import an agent framework or model SDK (LangChain, LangGraph, CrewAI, AutoGen, OpenAI Agents SDK, Claude Agent SDK, LlamaIndex, smolagents, OpenAI, Anthropic, Google, Groq, Mistral …), up to 8 folder levels deep; dependency, build, virtual-environment, hidden and test folders and test files are skipped",
  "Skill scripts: .sh, .py, .js, .ts and .ps1 files in a skill folder beside its SKILL.md (up to two sub-folder levels, 50 files per skill), read as text and never run; programs, shared libraries, bytecode, archives and files over 5 MB in a skill folder are listed as not inspected (never run or unpacked)",
  "MCP tool lists: JSON with the shape of a tools/list response, a DXT/MCPB manifest.json with tools, or a registry server.json, in the project root, mcp-tools/, mcp/, .mcp/, mcp-server/, tools/, server/, .smithery/, dxt/, mcpb/, extension/ (one sub-folder level), and JSON files named like *tool*, *manifest*, *server* or *mcp* up to three folder levels below the root",
  "n8n: exported workflow JSON in the project root, in workflows/, n8n/, .n8n/ and up to two levels of sub-folders (at most 500 files), or files passed with --file",
];
