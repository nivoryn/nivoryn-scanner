import { lstat, open, readdir, realpath, stat } from "node:fs/promises";
import { homedir, platform } from "node:os";
import { isAbsolute, join, relative, sep } from "node:path";
import type { ConfigSource, SourceKind } from "@nivoryn/shared";
import {
  classifyVirtualPath,
  COMMAND_FOLDER_DEPTH,
  CONFIG_DIRS,
  DEVCONTAINER_DIR,
  INSTRUCTION_DIRS,
  INSTRUCTION_FILES,
  isSkillScriptName,
  MAX_FILES_PER_INSTRUCTION_DIR,
  MAX_PLUGINS_PER_DIR,
  PLUGIN_PARENT_DIRS,
  PROJECT_CANDIDATES,
  SKILL_DIRS,
  SKILL_INVENTORY_LARGE_BYTES,
  SKILL_INVENTORY_MAX_FILES,
  skillLabel,
  USER_SKILL_DIRS,
  SKILL_SCRIPT_DEPTH,
  SKILL_SCRIPT_MAX_FILES,
  SKILL_SCRIPT_SKIP_DIRS,
  TOOL_LIST_DEPTH,
  TOOL_LIST_DIRS,
  TOOL_LIST_HIDDEN_DIRS,
  TOOL_LIST_MAX_DIRS,
  TOOL_LIST_MAX_FILES,
  TOOL_LIST_NAME,
  TOOL_LIST_WALK_DEPTH,
} from "./candidates";
import { findAgentCode } from "./agent-code";
import { isN8nWorkflowData, isToolListData, languageOf, type SkillFile } from "@nivoryn/rules";
import { decodeText, parseJsonDocument } from "./parse";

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
  /** For a SKILL.md: files in its folder that cannot be read as text (listed, never run). */
  skillFiles?: SkillFile[];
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
    {
      absPath: join(env.CODEX_HOME || join(home, ".codex"), "hooks.json"),
      kind: "codex-hooks",
      label: "Codex CLI user hooks",
    },
    {
      absPath: join(home, ".cursor", "hooks.json"),
      kind: "cursor-hooks",
      label: "Cursor user hooks",
    },
    {
      absPath: join(home, ".junie", "mcp", "mcp.json"),
      kind: "generic-mcp",
      label: "Junie user MCP configuration",
    },
    {
      absPath: join(home, ".aws", "amazonq", "mcp.json"),
      kind: "generic-mcp",
      label: "Amazon Q user MCP configuration",
    },
    {
      absPath: join(home, ".config", "opencode", "opencode.json"),
      kind: "opencode-config",
      label: "opencode user configuration",
    },
    {
      absPath: join(home, ".config", "opencode", "opencode.jsonc"),
      kind: "opencode-config",
      label: "opencode user configuration",
    },
    // Devin (Windsurf) user MCP file, "not shared": https://docs.devin.ai/desktop/cascade/mcp
    {
      absPath: join(home, ".config", "devin", "mcp_config.json"),
      kind: "generic-mcp",
      label: "Devin user MCP configuration",
    },
  ];
  // Zed: ~/.config/zed/settings.json (Zed docs, "Configuring Zed": https://zed.dev/docs/configuring-zed),
  // for context_servers and agent tool approval. The docs give no Windows location, so none is read.
  if (os !== "win32")
    list.push({
      absPath: join(home, ".config", "zed", "settings.json"),
      kind: "zed-settings",
      label: "Zed user settings",
    });
  // Goose: ~/.config/goose/config.yaml on macOS and Linux, %APPDATA%\Block\goose\config\config.yaml
  // on Windows (goose docs, "Configuration Overview": https://goose-docs.ai/docs/guides/config-files).
  list.push({
    absPath:
      os === "win32"
        ? join(
            env.APPDATA || join(home, "AppData", "Roaming"),
            "Block",
            "goose",
            "config",
            "config.yaml",
          )
        : join(home, ".config", "goose", "config.yaml"),
    kind: "goose-config",
    label: "Goose user configuration (extensions)",
  });
  // Per-user application data: where Claude Desktop and VS Code keep their settings.
  const appData =
    os === "darwin"
      ? join(home, "Library", "Application Support")
      : os === "win32"
        ? env.APPDATA || join(home, "AppData", "Roaming")
        : env.XDG_CONFIG_HOME || join(home, ".config");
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
  // Outside the project only when the first segment is "..": "..w.json" is a file in the project.
  const outside = rel === ".." || rel.startsWith(`..${sep}`) || rel.startsWith("../");
  if (rel && !outside && !isAbsolute(rel) && !rel.startsWith(sep) && !/^[A-Za-z]:/.test(rel))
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

/**
 * Skill folders in a skills folder: real folders, and symbolic links to a folder that stays inside
 * `bound` (the project, or the home folder for user skills). A link that leads outside is returned
 * in `outside`, to be reported as not evaluated; a broken link is ignored.
 */
async function listSkillDirs(
  dir: string,
  bound: string,
): Promise<{ dirs: string[]; outside: string[] }> {
  let entries;
  try {
    entries = await readdir(dir, { withFileTypes: true });
  } catch {
    return { dirs: [], outside: [] };
  }
  const dirs: string[] = [];
  const outside: string[] = [];
  for (const e of entries) {
    const p = join(dir, e.name);
    if (e.isDirectory()) dirs.push(p);
    else if (e.isSymbolicLink()) {
      const real = await realpath(p).catch(() => null);
      if (real === null || !(await isRealDir(real))) continue;
      if (real === bound || real.startsWith(bound + sep)) dirs.push(p);
      else outside.push(p);
    }
  }
  return { dirs: dirs.sort(), outside: outside.sort() };
}

async function isRealDir(p: string): Promise<boolean> {
  try {
    return (await stat(p)).isDirectory();
  } catch {
    return false;
  }
}

const SKILL_LINK_OUTSIDE =
  "Symbolic link to a skill folder outside the project; not followed. Pass its SKILL.md with --file to scan it.";
const USER_SKILL_LINK_OUTSIDE =
  "Symbolic link to a skill folder outside the home folder; not followed. Pass its SKILL.md with --file to scan it.";

type Consider = (
  absPath: string,
  kind: SourceKind,
  label: string,
  scope: "project" | "user",
) => Promise<DiscoveredFile | undefined>;

async function isDir(p: string): Promise<boolean> {
  try {
    return (await lstat(p)).isDirectory();
  } catch {
    return false;
  }
}

/**
 * Claude Code plugins kept in the project: the root, each top-level folder and each folder in
 * plugins/ that has a .claude-plugin/ folder (Claude Code docs, "Plugin manifest reference",
 * standard layout). Their manifest, hooks/hooks.json and .mcp.json are read like project files.
 */
async function addPlugins(root: string, consider: Consider): Promise<void> {
  const roots: string[] = [];
  if (await isDir(join(root, ".claude-plugin"))) roots.push(root);
  for (const parent of PLUGIN_PARENT_DIRS) {
    const dirs = (await listDirs(join(root, parent))).filter(
      (d) => !(d.split(sep).pop() ?? "").startsWith("."),
    );
    let n = 0;
    for (const d of dirs) {
      if (n >= MAX_PLUGINS_PER_DIR) break;
      if (await isDir(join(d, ".claude-plugin"))) {
        roots.push(d);
        n++;
      }
    }
  }
  for (const r of roots) {
    await consider(
      join(r, ".claude-plugin", "plugin.json"),
      "claude-code-plugin",
      "Claude Code plugin manifest",
      "project",
    );
    await consider(
      join(r, "hooks", "hooks.json"),
      "claude-code-plugin",
      "Claude Code plugin hooks",
      "project",
    );
    await consider(
      join(r, ".mcp.json"),
      "claude-code-mcp",
      "Claude Code plugin MCP servers",
      "project",
    );
  }
}

/**
 * Script files of one skill folder: its own files, then each sub-folder's, `depth` levels in all.
 * Dependency and build folders are not entered, nor folders reached through a symbolic link.
 */
async function listSkillScripts(dir: string): Promise<{ files: string[]; total: number }> {
  const files: string[] = [];
  let total = 0;
  const walk = async (d: string, level: number): Promise<void> => {
    let entries;
    try {
      entries = await readdir(d, { withFileTypes: true });
    } catch {
      return;
    }
    entries.sort((a, b) => (a.name < b.name ? -1 : a.name > b.name ? 1 : 0));
    for (const e of entries) {
      if (e.isDirectory() || !isSkillScriptName(e.name)) continue;
      total++;
      if (files.length < SKILL_SCRIPT_MAX_FILES) files.push(join(d, e.name));
    }
    if (level >= SKILL_SCRIPT_DEPTH) return;
    for (const e of entries) {
      if (total > SKILL_SCRIPT_MAX_FILES) return;
      if (e.isDirectory() && !SKILL_SCRIPT_SKIP_DIRS.has(e.name.toLowerCase()))
        await walk(join(d, e.name), level + 1);
    }
  };
  await walk(dir, 1);
  return { files, total };
}

const PROGRAM_EXT = /\.(?:exe|com|scr|msi|bin|app|elf|out)$/i;
const LIBRARY_EXT = /\.(?:dll|so|dylib|node|pyd)$|\.so\.\d+(?:\.\d+)*$/i;
const BYTECODE_EXT = /\.(?:pyc|pyo|class)$/i;
const ARCHIVE_EXT =
  /\.(?:zip|jar|war|whl|egg|tar|tgz|gz|bz2|xz|zst|7z|rar|cab|nupkg|vsix|crx|apk|dmg|iso|docx|docm|xlsx|xlsm|pptx|pptm)$/i;

/**
 * What a skill-folder file is, from its first bytes (magic numbers) and then its name; undefined
 * for files that are read as text or are ordinary assets (images, fonts, documents).
 */
function opaqueKind(
  name: string,
  head: Buffer,
  bytes: number,
): Pick<SkillFile, "type" | "what"> | undefined {
  const b = (i: number) => head[i] ?? -1;
  const at = (i: number, s: string) => head.subarray(i, i + s.length).toString("latin1") === s;
  if (BYTECODE_EXT.test(name))
    return /\.class$/i.test(name)
      ? { type: "bytecode", what: "Java bytecode" }
      : { type: "bytecode", what: "Python bytecode" };
  if (at(0, "MZ")) {
    const lib = LIBRARY_EXT.test(name);
    return {
      type: lib ? "library" : "program",
      what: `Windows ${lib ? "library" : "program"} (PE)`,
    };
  }
  if (at(0, "\x7fELF")) {
    const lib = LIBRARY_EXT.test(name);
    return {
      type: lib ? "library" : "program",
      what: `Linux ${lib ? "library" : "program"} (ELF)`,
    };
  }
  const machO = [0xfeedface, 0xfeedfacf, 0xcefaedfe, 0xcffaedfe];
  if (head.length >= 4 && machO.includes(head.readUInt32BE(0))) {
    const lib = LIBRARY_EXT.test(name);
    return {
      type: lib ? "library" : "program",
      what: `macOS ${lib ? "library" : "program"} (Mach-O)`,
    };
  }
  if (head.length >= 4 && head.readUInt32BE(0) === 0xcafebabe && !/\.class$/i.test(name))
    return { type: "program", what: "macOS universal program (Mach-O)" };
  if (at(0, "\0asm")) return { type: "wasm", what: "WebAssembly module" };
  if (at(0, "PK\x03\x04") || at(0, "PK\x05\x06"))
    return {
      type: "archive",
      what: /\.(?:docx|xlsx|pptx|docm|xlsm|pptm)$/i.test(name)
        ? "Office document (ZIP container)"
        : "ZIP archive",
    };
  if (b(0) === 0x1f && b(1) === 0x8b) return { type: "archive", what: "gzip archive" };
  if (at(0, "7z\xbc\xaf\x27\x1c")) return { type: "archive", what: "7-Zip archive" };
  if (at(0, "Rar!")) return { type: "archive", what: "RAR archive" };
  if (at(0, "\xfd7zXZ\0")) return { type: "archive", what: "xz archive" };
  if (at(0, "BZh") && /\.(?:bz2|tbz2?)$/i.test(name))
    return { type: "archive", what: "bzip2 archive" };
  if (at(257, "ustar")) return { type: "archive", what: "tar archive" };
  if (LIBRARY_EXT.test(name)) return { type: "library", what: "shared library (by its name)" };
  if (PROGRAM_EXT.test(name)) return { type: "program", what: "program (by its name)" };
  if (/\.wasm$/i.test(name)) return { type: "wasm", what: "WebAssembly module (by its name)" };
  if (ARCHIVE_EXT.test(name)) return { type: "archive", what: "archive (by its name)" };
  if (bytes > SKILL_INVENTORY_LARGE_BYTES) return { type: "large", what: "large file" };
  return undefined;
}

/**
 * Files of one skill folder that cannot be read as text, `SKILL_SCRIPT_DEPTH` levels deep. Only the
 * first bytes of each file are read, to tell what it is; nothing is run or unpacked. Links are not
 * followed. __pycache__ is entered (a .pyc there runs on import); dependency folders are not.
 */
async function listSkillOpaque(
  dir: string,
  display: (abs: string) => string,
): Promise<{ files: SkillFile[]; more: boolean }> {
  const files: SkillFile[] = [];
  const sources = new Set<string>();
  const pyc: { file: SkillFile; dir: string; stem: string }[] = [];
  let seen = 0;
  let more = false;
  const walk = async (d: string, level: number): Promise<void> => {
    let entries;
    try {
      entries = await readdir(d, { withFileTypes: true });
    } catch {
      return;
    }
    entries.sort((a, b) => (a.name < b.name ? -1 : a.name > b.name ? 1 : 0));
    for (const e of entries) {
      if (!e.isFile()) continue;
      if (/\.py$/i.test(e.name)) sources.add(join(d, e.name.slice(0, -3)));
      if (/\.java$/i.test(e.name)) sources.add(join(d, e.name.slice(0, -5)));
      if (++seen > SKILL_INVENTORY_MAX_FILES) {
        more = true;
        return;
      }
      const p = join(d, e.name);
      let head = Buffer.alloc(0);
      let bytes = 0;
      let fh;
      try {
        fh = await open(p, "r");
        bytes = (await fh.stat()).size;
        const buf = Buffer.alloc(264);
        const { bytesRead } = await fh.read(buf, 0, buf.length, 0);
        head = buf.subarray(0, bytesRead);
      } catch {
        continue;
      } finally {
        await fh?.close();
      }
      const kind = opaqueKind(e.name, head, bytes);
      // A script or SKILL.md over the size limit is already reported as not evaluated (NIV-000).
      if (!kind || (kind.type === "large" && (isSkillScriptName(e.name) || e.name === "SKILL.md")))
        continue;
      const file: SkillFile = { path: display(p), ...kind, bytes };
      files.push(file);
      if (kind.type === "bytecode") {
        // __pycache__/tool.cpython-312.pyc comes from ../tool.py; tool.pyc from tool.py.
        const inCache = d.split(sep).pop() === "__pycache__";
        const stem = e.name.replace(
          /(?:\.cpython-\d+|\.pypy\d*[-\w]*)?(?:\.opt-\d)?\.(?:pyc|pyo|class)$/i,
          "",
        );
        pyc.push({ file, dir: inCache ? join(d, "..") : d, stem });
      }
    }
    if (level >= SKILL_SCRIPT_DEPTH || more) return;
    for (const e of entries) {
      if (more) return;
      const name = e.name.toLowerCase();
      if (e.isDirectory() && (name === "__pycache__" || !SKILL_SCRIPT_SKIP_DIRS.has(name)))
        await walk(join(d, e.name), level + 1);
    }
  };
  await walk(dir, 1);
  for (const p of pyc) if (sources.has(join(p.dir, p.stem))) p.file.hasSource = true;
  return { files, more };
}

/** Largest file read to decide whether a JSON file is a tool list (the scan reads no larger file). */
const TOOL_LIST_PROBE_BYTES = 5 * 1024 * 1024;

/**
 * True when a JSON file has the shape the scan evaluates as an MCP tool list (and not an n8n
 * export). A file too large to evaluate counts too: it is reported, so it uses a place.
 */
async function looksLikeToolList(p: string): Promise<boolean> {
  let fh;
  try {
    fh = await open(p, "r");
  } catch {
    return false;
  }
  try {
    const st = await fh.stat();
    if (!st.isFile()) return false;
    if (st.size > TOOL_LIST_PROBE_BYTES) return true;
    const text = decodeText(await fh.readFile());
    const source: ConfigSource = {
      displayPath: p,
      kind: "mcp-tool-list",
      label: "MCP tool list",
      scope: "project",
    };
    const parsed = parseJsonDocument(source, text.replace(/^\uFEFF/, ""), { allowArray: true });
    return parsed.ok && !isN8nWorkflowData(parsed.doc.data) && isToolListData(parsed.doc.data);
  } catch {
    return false;
  } finally {
    await fh.close();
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
  await addPlugins(opts.root, consider);
  // .devcontainer/<folder>/devcontainer.json, one level deep (Dev Container specification).
  for (const dir of (await listDirs(join(opts.root, DEVCONTAINER_DIR))).slice(
    0,
    MAX_FILES_PER_INSTRUCTION_DIR,
  ))
    await consider(
      join(dir, "devcontainer.json"),
      "devcontainer",
      "Dev container definition",
      "project",
    );
  for (const d of AGENT_DIRS_PROJECT) {
    for (const p of await listFiles(join(opts.root, d), ".md"))
      await consider(p, "claude-code-agent", "Claude Code subagent definition", "project");
  }
  /** A skill folder that is a link leading outside: reported, not read. */
  const reportSkillLink = (
    link: string,
    scope: "project" | "user",
    reason: string,
    label: string,
  ) => {
    if (out.some((f) => f.absPath === link)) return;
    out.push({
      absPath: link,
      source: {
        displayPath: `${displayPath(link, opts.root, home)}/`,
        kind: "agent-instructions",
        label,
        scope,
      },
      skipped: reason,
    });
  };
  /**
   * The skills in one skills folder: each SKILL.md, the helper scripts beside it, and the files in
   * its folder that cannot be read as text (attached to the SKILL.md, reported as not inspected).
   */
  const addSkillFolder = async (
    base: string,
    d: string,
    scope: "project" | "user",
    bound: string,
  ) => {
    const label = `${skillLabel(d).replace(/ skill$/, "")}${scope === "user" ? " user" : ""} skill`;
    const listed = await listSkillDirs(join(base, d), bound);
    const skills = listed.dirs;
    for (const link of listed.outside)
      reportSkillLink(
        link,
        scope,
        scope === "user" ? USER_SKILL_LINK_OUTSIDE : SKILL_LINK_OUTSIDE,
        label,
      );
    for (const dir of skills.slice(0, MAX_FILES_PER_INSTRUCTION_DIR)) {
      const skill = await consider(join(dir, "SKILL.md"), "agent-instructions", label, scope);
      if (!skill) continue;
      await addSkillScripts(dir, scope, `${label} script`);
      if (skill.skipped) continue;
      const inv = await listSkillOpaque(dir, (p) => displayPath(p, opts.root, home));
      if (inv.files.length > 0) skill.skillFiles = inv.files;
      if (inv.more)
        out.push({
          absPath: join(dir, "*"),
          source: {
            displayPath: `${displayPath(dir, opts.root, home)}/`,
            kind: "agent-instructions",
            label,
            scope,
          },
          skipped: `Skill folder holds more than ${SKILL_INVENTORY_MAX_FILES} files; the rest were not checked for programs, bytecode or archives.`,
        });
    }
    if (skills.length > MAX_FILES_PER_INSTRUCTION_DIR) {
      const dirPath = join(base, d);
      out.push({
        absPath: dirPath,
        source: {
          displayPath: `${displayPath(dirPath, opts.root, home)}/`,
          kind: "agent-instructions",
          label,
          scope,
        },
        skipped: `Folder holds ${skills.length} skills; only the first ${MAX_FILES_PER_INSTRUCTION_DIR} were evaluated.`,
      });
    }
  };
  /** The helper scripts beside a SKILL.md that was found. */
  const addSkillScripts = async (dir: string, scope: "project" | "user", label: string) => {
    const { files, total } = await listSkillScripts(dir);
    for (const p of files) await consider(p, "skill-script", label, scope);
    if (total > SKILL_SCRIPT_MAX_FILES)
      out.push({
        absPath: dir,
        source: {
          displayPath: `${displayPath(dir, opts.root, home)}/`,
          kind: "skill-script",
          label,
          scope,
        },
        skipped: `Skill folder holds ${total > SKILL_SCRIPT_MAX_FILES + 1 ? "at least " : ""}${total} script files; only the first ${SKILL_SCRIPT_MAX_FILES} were evaluated.`,
      });
  };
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
    for (const d of SKILL_DIRS) await addSkillFolder(base, d, scope, rootReal);
  };
  for (const f of INSTRUCTION_FILES)
    await consider(join(opts.root, f.relPath), "agent-instructions", f.label, "project");
  await addInstructions(opts.root, "project");
  /** Configuration folders (Kiro hooks, Gemini CLI commands, Continue MCP servers). */
  const addConfigDirs = async (
    base: string,
    scope: "project" | "user",
    dirs: typeof CONFIG_DIRS,
  ) => {
    for (const d of dirs) {
      const { files, total, more } = await listTree(
        join(base, d.dir),
        d.exts,
        d.depth ?? 1,
        MAX_FILES_PER_INSTRUCTION_DIR,
      );
      const label = d.label;
      for (const p of files) await consider(p, d.kind, label, scope);
      if (total > MAX_FILES_PER_INSTRUCTION_DIR) {
        const dirPath = join(base, d.dir);
        out.push({
          absPath: dirPath,
          source: {
            displayPath: `${displayPath(dirPath, opts.root, home)}/`,
            kind: d.kind,
            label,
            scope,
          },
          skipped: `Folder holds ${more ? "at least " : ""}${total} files; only the first ${MAX_FILES_PER_INSTRUCTION_DIR} were evaluated.`,
        });
      }
    }
  };
  await addConfigDirs(opts.root, "project", CONFIG_DIRS);
  const probeWorkflow = async (p: string) => {
    const name = p.split(/[\\/]/).pop() ?? "";
    if (N8N_SKIP.test(name) || out.some((f) => f.absPath === p)) return;
    await consider(p, "n8n-workflow", "n8n workflow export", "project", { probe: true });
  };
  for (const p of await listFiles(join(opts.root, N8N_ROOT_DIR), ".json")) await probeWorkflow(p);
  // Workflow folders: a few levels deep, folders reached through links are not entered. At most
  // N8N_FOLDER_MAX_FILES files are read; a folder with one more is reported (fail closed).
  let budget = N8N_FOLDER_MAX_FILES;
  let n8nOverflow: string | undefined;
  const walk = async (dir: string, level: number, top: string): Promise<void> => {
    for (const p of await listFiles(dir, ".json")) {
      if (budget <= 0) {
        n8nOverflow = top;
        return;
      }
      budget--;
      await probeWorkflow(p);
    }
    if (level >= N8N_FOLDER_DEPTH) return;
    for (const sub of await listDirs(dir)) {
      if (n8nOverflow !== undefined) return;
      await walk(sub, level + 1, top);
    }
  };
  for (const d of N8N_DIRS) {
    if (n8nOverflow !== undefined) break;
    await walk(join(opts.root, d), 1, join(opts.root, d));
  }
  if (n8nOverflow !== undefined)
    out.push({
      absPath: n8nOverflow,
      source: {
        displayPath: `${displayPath(n8nOverflow, opts.root, home)}/`,
        kind: "n8n-workflow",
        label: "n8n workflow export",
        scope: "project",
      },
      skipped: `The workflow folders hold more than ${N8N_FOLDER_MAX_FILES} JSON files; only the first ${N8N_FOLDER_MAX_FILES} were evaluated. Pass the others with --file.`,
    });
  // Agent source code: Python and JavaScript/TypeScript files that import an agent framework.
  const code = await findAgentCode(opts.root);
  for (const f of code.files)
    await consider(f.absPath, "agent-code", `Agent code (imports ${f.framework})`, "project");
  if (code.truncated)
    out.push({
      absPath: opts.root,
      source: {
        displayPath: "./",
        kind: "agent-code",
        label: "Agent code",
        scope: "project",
      },
      skipped: code.truncated,
    });
  // Static MCP tool lists: probed by shape in a few folders, and by name in monorepo packages.
  // Only files that have the shape of a tool list count against TOOL_LIST_MAX_FILES (other JSON is
  // probed and dropped as before); a tool list past the limit, or a folder the bounded walk did not
  // reach, is reported as not evaluated, so a CI gate cannot pass on files it never read.
  let toolBudget = TOOL_LIST_MAX_FILES;
  let toolOverflow = 0;
  const probeToolList = async (p: string) => {
    if (N8N_SKIP.test(p.split(/[\\/]/).pop() ?? "")) return;
    if (out.some((f) => f.absPath === p)) return;
    const state = await pathState(p, rootReal);
    const looks = state.kind === "file" && (await looksLikeToolList(p));
    if (looks && toolBudget <= 0) {
      toolOverflow++;
      return;
    }
    const entry = await consider(p, "mcp-tool-list", "MCP tool list", "project", { probe: true });
    if (entry && looks) toolBudget--;
  };
  const walkTools = async (dir: string, level: number): Promise<void> => {
    for (const p of await listFiles(dir, ".json")) await probeToolList(p);
    if (level >= TOOL_LIST_DEPTH) return;
    for (const sub of await listDirs(dir))
      if (!SKILL_SCRIPT_SKIP_DIRS.has(sub.split(/[\\/]/).pop()!.toLowerCase()))
        await walkTools(sub, level + 1);
  };
  for (const d of TOOL_LIST_DIRS) await walkTools(join(opts.root, d), 1);
  // By name elsewhere: a bounded walk, breadth first, so shallow folders are seen first.
  let dirsLeft = TOOL_LIST_MAX_DIRS;
  let dirsNotSearched = 0;
  let level: string[] = [opts.root];
  for (let depth = 1; depth <= TOOL_LIST_WALK_DEPTH && level.length > 0; depth++) {
    const next: string[] = [];
    for (const dir of level) {
      if (dirsLeft <= 0) {
        dirsNotSearched++;
        continue;
      }
      dirsLeft--;
      for (const p of await listFiles(dir, ".json"))
        if (TOOL_LIST_NAME.test(p.split(/[\\/]/).pop() ?? "")) await probeToolList(p);
      if (depth === TOOL_LIST_WALK_DEPTH) continue;
      for (const sub of await listDirs(dir)) {
        const name = sub.split(/[\\/]/).pop()!.toLowerCase();
        if (SKILL_SCRIPT_SKIP_DIRS.has(name)) continue;
        if (name.startsWith(".") && !TOOL_LIST_HIDDEN_DIRS.has(name)) continue;
        next.push(sub);
      }
    }
    level = dirsLeft <= 0 ? [] : next;
    if (dirsLeft <= 0) dirsNotSearched += next.length;
  }
  if (toolOverflow > 0)
    out.push({
      absPath: opts.root,
      source: {
        displayPath: "./",
        kind: "mcp-tool-list",
        label: "MCP tool list",
        scope: "project",
      },
      skipped: `The project holds more than ${TOOL_LIST_MAX_FILES} MCP tool lists (${toolOverflow} more); only the first ${TOOL_LIST_MAX_FILES} were evaluated. Pass the others with --file.`,
    });
  if (dirsNotSearched > 0)
    out.push({
      absPath: opts.root,
      source: {
        displayPath: "./",
        kind: "mcp-tool-list",
        label: "MCP tool list",
        scope: "project",
      },
      skipped: `The search for MCP tool lists stopped after ${TOOL_LIST_MAX_DIRS} folders; at least ${dirsNotSearched} more folder${dirsNotSearched === 1 ? " was" : "s were"} not searched. Pass tool lists there with --file.`,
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
      else if (languageOf(extra)) add(extra, "agent-code", "Agent code (explicit)", "project");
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
    const homeReal = await realpath(home).catch(() => home);
    for (const d of USER_SKILL_DIRS) await addSkillFolder(home, d, "user", homeReal);
    await addConfigDirs(home, "user", USER_CONFIG_DIRS);
    // Codex profile files: --profile <name> layers <CODEX_HOME>/<name>.config.toml over
    // config.toml (Codex 0.134 and later; https://developers.openai.com/codex/config-advanced).
    const codexHome = env.CODEX_HOME || join(home, ".codex");
    for (const p of (await listFiles(codexHome, ".config.toml")).slice(
      0,
      MAX_FILES_PER_INSTRUCTION_DIR,
    )) {
      const name = /^([A-Za-z0-9_-]+)\.config\.toml$/.exec(p.split(/[\\/]/).pop() ?? "")?.[1];
      if (name) await consider(p, "codex-config", `Codex CLI profile file (${name})`, "user");
    }
    // Claude Code plugins installed from marketplaces: one folder per installed version in
    // <plugins root>/cache/<marketplace>/<plugin>/<version>/, the root being ~/.claude/plugins unless
    // CLAUDE_CODE_PLUGIN_CACHE_DIR is set. A version left behind by an update or uninstall carries an
    // .orphaned_at marker and is no longer loaded (Claude Code docs, "Plugin loading reference":
    // https://code.claude.com/docs/en/plugins/loading). Read like a plugin kept in a project.
    const pluginsRoot = env.CLAUDE_CODE_PLUGIN_CACHE_DIR || join(home, ".claude", "plugins");
    let versions = 0;
    let more = false;
    for (const market of await listDirs(join(pluginsRoot, "cache")))
      for (const plugin of await listDirs(market))
        for (const version of await listDirs(plugin)) {
          if (await pathExists(join(version, ".orphaned_at"))) continue;
          if (versions >= MAX_PLUGINS_PER_DIR) {
            more = true;
            continue;
          }
          versions++;
          const id = `${plugin.split(sep).pop()}@${market.split(sep).pop()}`.slice(0, 120);
          await addUserPlugin(version, id);
        }
    if (more)
      out.push({
        absPath: join(pluginsRoot, "cache"),
        source: {
          displayPath: `${displayPath(join(pluginsRoot, "cache"), opts.root, home)}/`,
          kind: "claude-code-plugin",
          label: "Claude Code user plugins",
          scope: "user",
        },
        skipped: `More than ${MAX_PLUGINS_PER_DIR} installed plugin versions; only the first ${MAX_PLUGINS_PER_DIR} were evaluated.`,
      });
  }
  return out;

  /** One installed plugin: its manifest, hooks, MCP servers, commands and skills. */
  async function addUserPlugin(dir: string, id: string): Promise<void> {
    await consider(
      join(dir, ".claude-plugin", "plugin.json"),
      "claude-code-plugin",
      `Claude Code user plugin manifest (${id})`,
      "user",
    );
    await consider(
      join(dir, "hooks", "hooks.json"),
      "claude-code-plugin",
      `Claude Code user plugin hooks (${id})`,
      "user",
    );
    await consider(
      join(dir, ".mcp.json"),
      "claude-code-mcp",
      `Claude Code user plugin MCP servers (${id})`,
      "user",
    );
    const commands = await listTree(
      join(dir, "commands"),
      [".md"],
      COMMAND_FOLDER_DEPTH,
      MAX_FILES_PER_INSTRUCTION_DIR,
    );
    for (const p of commands.files)
      await consider(p, "agent-instructions", `Claude Code user plugin command (${id})`, "user");
    for (const skill of (await listDirs(join(dir, "skills"))).slice(
      0,
      MAX_FILES_PER_INSTRUCTION_DIR,
    )) {
      const label = `Claude Code user plugin skill (${id})`;
      const entry = await consider(join(skill, "SKILL.md"), "agent-instructions", label, "user");
      if (entry)
        await addSkillScripts(skill, "user", `Claude Code user plugin skill script (${id})`);
    }
  }
}

async function pathExists(p: string): Promise<boolean> {
  try {
    await lstat(p);
    return true;
  } catch {
    return false;
  }
}

/**
 * User-level configuration folders, each confirmed in the product's documentation:
 * - Kiro CLI V3 global hooks, ~/.kiro/hooks/: https://kiro.dev/docs/hooks/
 * - Gemini CLI user commands, ~/.gemini/commands/: https://geminicli.com/docs/cli/custom-commands/
 */
export const USER_CONFIG_DIRS: typeof CONFIG_DIRS = [
  { dir: ".kiro/hooks", exts: [".json"], kind: "kiro-hooks", label: "Kiro user hook" },
  {
    dir: ".gemini/commands",
    exts: [".toml"],
    kind: "gemini-command",
    label: "Gemini CLI user custom command",
    depth: 4,
  },
];
