import { lstat, readdir, realpath, stat } from "node:fs/promises";
import { homedir, platform } from "node:os";
import { join, relative, sep } from "node:path";
import type { ConfigSource, SourceKind } from "@nivoryn/shared";
import {
  classifyVirtualPath,
  COMMAND_FOLDER_DEPTH,
  INSTRUCTION_DIRS,
  INSTRUCTION_FILES,
  MAX_FILES_PER_INSTRUCTION_DIR,
  PROJECT_CANDIDATES,
  SKILL_DIRS,
} from "./candidates";

export { PROJECT_CANDIDATES, SUPPORTED_SOURCES_DESCRIPTION } from "./candidates";

/**
 * Explicit list of supported configuration files.
 * NIVORYN never walks the filesystem recursively: it only checks these exact paths
 * (plus one directory listing of agent definition folders).
 */
export const AGENT_DIRS_PROJECT = [".claude/agents"];

/**
 * Directories probed for exported n8n workflows (*.json). A file is only treated as a source if its
 * content has the n8n workflow shape; other JSON files are ignored silently. The project root is
 * read one level deep; the workflow folders up to N8N_FOLDER_DEPTH levels (per-environment
 * sub-folders, `n8n/workflows/`), at most N8N_FOLDER_MAX_FILES files in all.
 * The name of a file never excludes it: `n8n import:workflow --separate` imports every .json.
 */
export const N8N_ROOT_DIR = "";
export const N8N_DIRS = ["workflows", "n8n", ".n8n"];
export const N8N_FOLDER_DEPTH = 3;
export const N8N_FOLDER_MAX_FILES = 500;
/** Lock files are large and never workflows; reading them would only cost time. */
const N8N_SKIP = /^(package-lock|npm-shrinkwrap)\.json$/i;

export interface DiscoveredFile {
  absPath: string;
  source: ConfigSource;
  /** True for files that are only included if their content matches the expected shape. */
  probe?: boolean;
  /** True for files that are only listed when their text mentions a setting NIVORYN evaluates. */
  onlyIfRelevant?: boolean;
  /** Set when the entry stands for files that were not read (a folder with too many files). */
  skipped?: string;
}

export interface DiscoveryOptions {
  root: string;
  includeUserConfig: boolean;
  home?: string;
  /**
   * Files passed explicitly with --file. A file with a recognised name (config.toml, AGENTS.md,
   * .mcp.json …) is evaluated as that format; any other file as an n8n workflow export.
   */
  extraFiles?: string[];
  os?: NodeJS.Platform;
  env?: NodeJS.ProcessEnv;
}

export function userCandidates(
  home: string,
  os: NodeJS.Platform,
  env: NodeJS.ProcessEnv,
): { absPath: string; kind: SourceKind; label: string }[] {
  const list: { absPath: string; kind: SourceKind; label: string }[] = [
    {
      absPath: join(home, ".claude", "settings.json"),
      kind: "claude-code-user",
      label: "Claude Code user settings",
    },
    {
      absPath: join(home, ".claude.json"),
      kind: "claude-code-user",
      label: "Claude Code user state (MCP servers)",
    },
    {
      absPath: join(home, ".gemini", "settings.json"),
      kind: "gemini-settings",
      label: "Gemini CLI user settings",
    },
    {
      absPath: join(env.CODEX_HOME || join(home, ".codex"), "config.toml"),
      kind: "codex-config",
      label: "Codex CLI user configuration",
    },
    {
      absPath: join(home, ".kiro", "settings", "mcp.json"),
      kind: "generic-mcp",
      label: "Kiro user MCP configuration",
    },
    {
      absPath: join(home, ".codeium", "windsurf", "mcp_config.json"),
      kind: "generic-mcp",
      label: "Windsurf user MCP configuration",
    },
    {
      absPath: join(home, ".cursor", "mcp.json"),
      kind: "generic-mcp",
      label: "Cursor user MCP configuration",
    },
  ];
  // Per-user application data: where Claude Desktop and VS Code keep their settings.
  const appData =
    os === "darwin"
      ? join(home, "Library", "Application Support")
      : os === "win32"
        ? (env.APPDATA ?? join(home, "AppData", "Roaming"))
        : (env.XDG_CONFIG_HOME ?? join(home, ".config"));
  list.push({
    absPath: join(appData, "Claude", "claude_desktop_config.json"),
    kind: "claude-desktop",
    label: "Claude Desktop configuration",
  });
  for (const product of ["Code", "Code - Insiders"]) {
    list.push({
      absPath: join(appData, product, "User", "settings.json"),
      kind: "vscode-settings",
      label: `VS Code user settings (${product})`,
    });
    list.push({
      absPath: join(appData, product, "User", "mcp.json"),
      kind: "generic-mcp",
      label: `VS Code user MCP configuration (${product})`,
    });
  }
  return list;
}

export function displayPath(absPath: string, root: string, home: string): string {
  const rel = relative(root, absPath);
  if (rel && !rel.startsWith("..") && !rel.startsWith(sep) && !/^[A-Za-z]:/.test(rel))
    return rel.split(sep).join("/");
  if (home && absPath.startsWith(home))
    return "~" + absPath.slice(home.length).split(sep).join("/");
  return absPath;
}

export type PathState = { kind: "file" } | { kind: "none" } | { kind: "skip"; reason: string };

const OUTSIDE_PROJECT =
  "Symbolic link to a file outside the project; not followed. Pass the file with --file to scan it.";

/**
 * What a candidate path is, without reading it. A project file must really be inside the project:
 * a symbolic link (of the file or of a folder on its path) that leads outside is not followed, so
 * a repository cannot make the scanner read the user's own files or a device. Anything that is
 * not a regular file is not opened (a FIFO or a device could block the scan).
 */
export async function pathState(
  p: string,
  rootReal: string | null,
  outsideReason: string = OUTSIDE_PROJECT,
): Promise<PathState> {
  let st;
  try {
    st = await lstat(p);
  } catch {
    return { kind: "none" };
  }
  if (st.isDirectory()) return { kind: "none" };
  let real: string;
  try {
    real = await realpath(p);
  } catch {
    return { kind: "skip", reason: "Broken symbolic link; not evaluated." };
  }
  if (rootReal !== null && real !== rootReal && !real.startsWith(rootReal + sep)) {
    return { kind: "skip", reason: outsideReason };
  }
  let target;
  try {
    target = await stat(real);
  } catch {
    return { kind: "skip", reason: "Broken symbolic link; not evaluated." };
  }
  if (target.isDirectory()) return { kind: "none" };
  if (!target.isFile())
    return { kind: "skip", reason: "Not a regular file (pipe, socket or device); not read." };
  return { kind: "file" };
}

async function isFile(p: string): Promise<boolean> {
  try {
    return (await stat(p)).isFile();
  } catch {
    return false;
  }
}

/** Entries of one folder with this extension that are not folders (links and special files included). */
async function listFiles(dir: string, ext: string): Promise<string[]> {
  try {
    const entries = await readdir(dir, { withFileTypes: true });
    return entries
      .filter((e) => !e.isDirectory() && e.name.endsWith(ext))
      .map((e) => join(dir, e.name))
      .sort();
  } catch {
    return [];
  }
}

/**
 * Files with one of these extensions in a folder and its sub-folders, `depth` levels in all (1 is the
 * folder alone). The folder's own files come first, then each sub-folder's in name order. Folders
 * reached through a symbolic link are not entered. At most `limit` files are returned; `total` counts
 * the files seen, and no further sub-folder is entered once there are more than `limit`
 * (`more`: there may be others).
 */
async function listTree(dir: string, exts: string[], depth: number, limit: number) {
  const files: string[] = [];
  let total = 0;
  let more = false;
  const walk = async (d: string, level: number): Promise<void> => {
    const own = (await Promise.all(exts.map((ext) => listFiles(d, ext)))).flat();
    for (const p of [...new Set(own)].sort()) {
      total++;
      if (files.length < limit) files.push(p);
    }
    if (level >= depth) return;
    for (const sub of await listDirs(d)) {
      if (total > limit) {
        more = true;
        return;
      }
      await walk(sub, level + 1);
    }
  };
  await walk(dir, 1);
  return { files, total, more };
}

async function listDirs(dir: string): Promise<string[]> {
  try {
    const entries = await readdir(dir, { withFileTypes: true });
    return entries
      .filter((e) => e.isDirectory())
      .map((e) => join(dir, e.name))
      .sort();
  } catch {
    return [];
  }
}

export async function discover(opts: DiscoveryOptions): Promise<DiscoveredFile[]> {
  const home = opts.home ?? homedir();
  const out: DiscoveredFile[] = [];
  const rootReal = await realpath(opts.root).catch(() => opts.root);
  const add = (absPath: string, kind: SourceKind, label: string, scope: "project" | "user") => {
    if (out.some((f) => f.absPath === absPath)) return;
    out.push({
      absPath,
      source: { displayPath: displayPath(absPath, opts.root, home), kind, label, scope },
    });
  };
  /**
   * Add a candidate after checking what it is. Project files must stay inside the project; user
   * files (opted in with --include-user-config) may be links to dotfile folders. Returns the entry.
   */
  const consider = async (
    absPath: string,
    kind: SourceKind,
    label: string,
    scope: "project" | "user",
    extra: Partial<Pick<DiscoveredFile, "probe" | "onlyIfRelevant">> = {},
  ): Promise<DiscoveredFile | undefined> => {
    if (out.some((f) => f.absPath === absPath)) return undefined;
    const state = await pathState(absPath, scope === "project" ? rootReal : null);
    if (state.kind === "none") return undefined;
    add(absPath, kind, label, scope);
    const entry = out[out.length - 1]!;
    Object.assign(entry, extra);
    if (state.kind === "skip") entry.skipped = state.reason;
    return entry;
  };
  for (const c of PROJECT_CANDIDATES) {
    await consider(join(opts.root, c.relPath), c.kind, c.label, "project", {
      ...(c.onlyIfRelevant ? { onlyIfRelevant: true } : {}),
    });
  }
  for (const d of AGENT_DIRS_PROJECT) {
    for (const p of await listFiles(join(opts.root, d), ".md"))
      await consider(p, "claude-code-agent", "Claude Code subagent definition", "project");
  }
  // Instruction files: fixed names plus a listing of each rules folder (commands: a few levels).
  const addInstructions = async (base: string, scope: "project" | "user") => {
    for (const d of INSTRUCTION_DIRS) {
      const { files, total, more } = await listTree(
        join(base, d.dir),
        d.exts,
        d.depth ?? 1,
        MAX_FILES_PER_INSTRUCTION_DIR,
      );
      for (const p of files) await consider(p, "agent-instructions", d.label, scope);
      if (total > MAX_FILES_PER_INSTRUCTION_DIR) {
        const dirPath = join(base, d.dir);
        out.push({
          absPath: dirPath,
          source: {
            displayPath: `${displayPath(dirPath, opts.root, home)}/`,
            kind: "agent-instructions",
            label: d.label,
            scope,
          },
          skipped: `Folder holds ${more ? "at least " : ""}${total} files; only the first ${MAX_FILES_PER_INSTRUCTION_DIR} were evaluated.`,
        });
      }
    }
    for (const d of SKILL_DIRS) {
      const skills = await listDirs(join(base, d));
      for (const dir of skills.slice(0, MAX_FILES_PER_INSTRUCTION_DIR)) {
        await consider(join(dir, "SKILL.md"), "agent-instructions", "Claude Code skill", scope);
      }
      if (skills.length > MAX_FILES_PER_INSTRUCTION_DIR) {
        const dirPath = join(base, d);
        out.push({
          absPath: dirPath,
          source: {
            displayPath: `${displayPath(dirPath, opts.root, home)}/`,
            kind: "agent-instructions",
            label: "Claude Code skill",
            scope,
          },
          skipped: `Folder holds ${skills.length} skills; only the first ${MAX_FILES_PER_INSTRUCTION_DIR} were evaluated.`,
        });
      }
    }
  };
  for (const f of INSTRUCTION_FILES)
    await consider(join(opts.root, f.relPath), "agent-instructions", f.label, "project");
  await addInstructions(opts.root, "project");
  const probeWorkflow = async (p: string) => {
    const name = p.split(/[\\/]/).pop() ?? "";
    if (N8N_SKIP.test(name) || out.some((f) => f.absPath === p)) return;
    await consider(p, "n8n-workflow", "n8n workflow export", "project", { probe: true });
  };
  for (const p of await listFiles(join(opts.root, N8N_ROOT_DIR), ".json")) await probeWorkflow(p);
  // Workflow folders: a few levels deep, folders reached through links are not entered.
  let budget = N8N_FOLDER_MAX_FILES;
  const walk = async (dir: string, level: number): Promise<void> => {
    for (const p of await listFiles(dir, ".json")) {
      if (budget <= 0) break;
      budget--;
      await probeWorkflow(p);
    }
    if (level >= N8N_FOLDER_DEPTH) return;
    for (const sub of await listDirs(dir)) if (budget > 0) await walk(sub, level + 1);
  };
  for (const d of N8N_DIRS) await walk(join(opts.root, d), 1);
  if (budget <= 0)
    out.push({
      absPath: join(opts.root, "workflows"),
      source: {
        displayPath: "workflows/",
        kind: "n8n-workflow",
        label: "n8n workflow export",
        scope: "project",
      },
      skipped: `The workflow folders hold more than ${N8N_FOLDER_MAX_FILES} JSON files; only the first ${N8N_FOLDER_MAX_FILES} were evaluated. Pass the others with --file.`,
    });
  for (const extra of opts.extraFiles ?? []) {
    if (await isFile(extra)) {
      const existing = out.find((f) => f.absPath === extra);
      if (existing) {
        existing.probe = false;
        existing.onlyIfRelevant = false;
        continue;
      }
      // A recognised name is evaluated as that format; anything else is taken as an n8n export.
      const cls = classifyVirtualPath(extra);
      if (cls && cls.kind !== "n8n-workflow")
        add(extra, cls.kind, `${cls.label} (explicit)`, "project");
      else if (/\.toml$/i.test(extra))
        add(extra, "codex-config", "Codex CLI configuration (explicit)", "project");
      else if (/\.(md|mdc)$/i.test(extra))
        add(extra, "agent-instructions", "Agent instructions (explicit)", "project");
      else add(extra, "n8n-workflow", "n8n workflow export (explicit)", "project");
    }
  }
  if (opts.includeUserConfig) {
    const env = opts.env ?? process.env;
    for (const c of userCandidates(home, opts.os ?? platform(), env))
      await consider(c.absPath, c.kind, c.label, "user");
    for (const p of await listFiles(join(home, ".claude", "agents"), ".md"))
      await consider(p, "claude-code-agent", "Claude Code user subagent definition", "user");
    // User-level instruction files of the three command-line agents.
    const userInstructions: [string, string][] = [
      [join(home, ".claude", "CLAUDE.md"), "Claude Code user instructions"],
      [join(env.CODEX_HOME || join(home, ".codex"), "AGENTS.md"), "Codex CLI user instructions"],
      [join(home, ".gemini", "GEMINI.md"), "Gemini CLI user instructions"],
    ];
    for (const [p, label] of userInstructions)
      await consider(p, "agent-instructions", label, "user");
    const userCommands = await listTree(
      join(home, ".claude", "commands"),
      [".md"],
      COMMAND_FOLDER_DEPTH,
      MAX_FILES_PER_INSTRUCTION_DIR,
    );
    for (const p of userCommands.files)
      await consider(p, "agent-instructions", "Claude Code user command", "user");
    for (const dir of (await listDirs(join(home, ".claude", "skills"))).slice(
      0,
      MAX_FILES_PER_INSTRUCTION_DIR,
    )) {
      await consider(join(dir, "SKILL.md"), "agent-instructions", "Claude Code user skill", "user");
    }
  }
  return out;
}
