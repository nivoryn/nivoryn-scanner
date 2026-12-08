import type { ConfigSource, SourceKind } from "@nivoryn/shared";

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
  {
    relPath: "claude_desktop_config.json",
    kind: "claude-desktop",
    label: "Claude Desktop configuration (project copy)",
  },
];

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

/** Folders whose sub-folders each hold one SKILL.md. */
export const SKILL_DIRS = [".claude/skills"];

/** At most this many files are read from one instruction folder; the rest are reported as skipped. */
export const MAX_FILES_PER_INSTRUCTION_DIR = 100;

/** True when a settings.json mentions an agent setting NIVORYN evaluates. */
export function mentionsAgentSettings(text: string): boolean {
  return /"(chat\.[A-Za-z.]+|github\.copilot\.[A-Za-z.]+|mcp)"\s*:/.test(text);
}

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
  if (/(^|\/)\.claude\/skills\/[^/]+\/SKILL\.md$/.test(p))
    return { kind: "agent-instructions", label: "Claude Code skill" };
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
  "Codex CLI: .codex/config.toml (user, opt-in: ~/.codex/config.toml)",
  "Gemini CLI: .gemini/settings.json (user, opt-in: ~/.gemini/settings.json)",
  "VS Code: .vscode/mcp.json, and .vscode/settings.json when it holds agent settings (user, opt-in: the VS Code user settings.json)",
  "Generic MCP: mcp.json, .cursor/mcp.json, .roo/mcp.json, .kiro/settings/mcp.json (user, opt-in: ~/.cursor/mcp.json, ~/.codeium/windsurf/mcp_config.json, ~/.kiro/settings/mcp.json)",
  "Instruction files (checked for hidden characters): AGENTS.md, CLAUDE.md, GEMINI.md, .cursorrules, .windsurfrules, .clinerules, .github/copilot-instructions.md, .cursor/rules/, .github/instructions/, .github/prompts/, .claude/commands/ (and sub-folders), .claude/rules/, .claude/skills/*/SKILL.md, .windsurf/rules/, .roo/rules/, .kiro/steering/, and files that CLAUDE.md, CLAUDE.local.md, .claude/CLAUDE.md, AGENTS.md or .claude/rules/ import with @path (inside the project; from the home directory with --include-user-config)",
  "Claude Code commands and skills: the tools their allowed-tools frontmatter pre-approves are checked like permissions.allow rules",
  "n8n: exported workflow JSON in the project root, in workflows/, n8n/, .n8n/ and up to two levels of sub-folders (at most 500 files), or files passed with --file",
];
