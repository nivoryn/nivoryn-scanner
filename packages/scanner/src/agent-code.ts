import { closeSync, constants, fstatSync, openSync, readSync } from "node:fs";
import { readdir } from "node:fs/promises";
import { join, relative, sep } from "node:path";
import { AGENT_IMPORT_HINT, agentImportOf, isTestPath, languageOf, lexCode } from "@nivoryn/rules";
import { decodeText } from "./parse";

/**
 * Agent source code: the one place NIVORYN walks the project tree. Only .py, .js, .mjs, .cjs, .ts,
 * .mts and .cts files are looked at, and only those that import an agent framework or model SDK
 * become sources (rules NIV-022 and NIV-023). The walk is bounded in depth, folders and files;
 * dependency, build, virtual-environment, hidden and test folders are not entered, folders reached
 * through a symbolic link are not entered, and linked files are not read.
 */

/** Folders that hold other people's code, build output or caches, never the project's agent code. */
const SKIP_DIRS = new Set([
  "node_modules",
  "bower_components",
  "jspm_packages",
  "vendor",
  "vendors",
  "third_party",
  "third-party",
  "thirdparty",
  "external",
  "externals",
  "site-packages",
  "dist-packages",
  "__pycache__",
  "venv",
  "virtualenv",
  "dist",
  "build",
  "out",
  "target",
  "coverage",
  "htmlcov",
  "site",
  "_build",
  "eggs",
  "wheels",
  "Pods",
  "DerivedData",
  "migrations",
]);

export const AGENT_CODE_MAX_DEPTH = 8;
/** Source files looked at (their first bytes read), at most. */
export const AGENT_CODE_MAX_FILES = 20_000;
/** Folders listed, at most. */
const MAX_DIRS = 20_000;
/** A source file larger than this is generated or bundled code, not hand-written agent code. */
export const AGENT_CODE_MAX_BYTES = 1024 * 1024;
/** Bytes read to decide whether a file imports an agent framework. */
const HEAD_BYTES = 64 * 1024;

export interface AgentCodeCandidate {
  absPath: string;
  /** The framework or SDK the file imports, as written ("langchain_community", "@openai/agents"). */
  framework: string;
}

export interface AgentCodeWalk {
  files: AgentCodeCandidate[];
  /** Set when a limit stopped the walk: what was not looked at. */
  truncated?: string;
}

const headBuffer = Buffer.alloc(HEAD_BYTES);

/**
 * First bytes of a regular file, or undefined (too large, not a file, unreadable). Synchronous with
 * one shared buffer: for thousands of small files the promise API's per-file handles cost more than
 * the reads themselves. Opened non-blocking, so a file swapped for a FIFO cannot hang the scan.
 */
function head(path: string): string | undefined {
  let fd: number | undefined;
  try {
    fd = openSync(path, constants.O_RDONLY | (constants.O_NONBLOCK ?? 0));
    const n = readSync(fd, headBuffer, 0, HEAD_BYTES, 0);
    if (n < 16) return undefined;
    if (n === HEAD_BYTES) {
      const st = fstatSync(fd);
      if (!st.isFile() || st.size > AGENT_CODE_MAX_BYTES) return undefined;
    }
    // Decoded like every file the scan reads: a byte-order mark (Windows editors save Python
    // "UTF-8 with BOM") must not hide an import on the first line.
    return decodeText(headBuffer.subarray(0, n));
  } catch {
    return undefined;
  } finally {
    if (fd !== undefined) closeSync(fd);
  }
}

/** Minified or generated: a few very long lines. */
function minified(text: string): boolean {
  if (text.length < 4096) return false;
  let lines = 1;
  for (let i = text.indexOf("\n"); i !== -1; i = text.indexOf("\n", i + 1)) lines++;
  return text.length / lines > 500;
}

/** The framework a file's text imports, if it is agent code worth reading. */
export function agentFrameworkOf(path: string, text: string): string | undefined {
  const language = languageOf(path);
  if (!language || !AGENT_IMPORT_HINT.test(text) || minified(text)) return undefined;
  return agentImportOf(lexCode(text, language));
}

export async function findAgentCode(root: string): Promise<AgentCodeWalk> {
  const candidates: string[] = [];
  let dirs = 0;
  let truncated: string | undefined;
  const walk = async (dir: string, level: number): Promise<void> => {
    if (truncated) return;
    if (++dirs > MAX_DIRS) {
      truncated = `More than ${MAX_DIRS} folders; agent code in the rest was not looked for.`;
      return;
    }
    let entries;
    try {
      entries = await readdir(dir, { withFileTypes: true });
    } catch {
      return;
    }
    // A Python virtual environment, whatever its name.
    if (level > 0 && entries.some((e) => e.name === "pyvenv.cfg" || e.name === "conda-meta"))
      return;
    entries.sort((a, b) => (a.name < b.name ? -1 : a.name > b.name ? 1 : 0));
    const subdirs: string[] = [];
    for (const e of entries) {
      const p = join(dir, e.name);
      if (e.isDirectory()) {
        if (e.name.startsWith(".") || SKIP_DIRS.has(e.name) || e.name.endsWith(".egg-info"))
          continue;
        subdirs.push(p);
      } else if (e.isFile() && languageOf(e.name) && !/\.min\.[cm]?js$/i.test(e.name)) {
        // Symbolic links are neither: they are not followed.
        const rel = relative(root, p).split(sep).join("/");
        if (isTestPath(rel)) continue;
        if (candidates.length >= AGENT_CODE_MAX_FILES) {
          truncated = `More than ${AGENT_CODE_MAX_FILES} source files; the rest were not looked at for agent code.`;
          return;
        }
        candidates.push(p);
      }
    }
    if (level + 1 >= AGENT_CODE_MAX_DEPTH) return;
    for (const d of subdirs) await walk(d, level + 1);
  };
  await walk(root, 0);

  const files: AgentCodeCandidate[] = [];
  for (const p of candidates) {
    const text = head(p);
    const framework = text === undefined ? undefined : agentFrameworkOf(p, text);
    if (framework) files.push({ absPath: p, framework });
  }
  return { files, truncated };
}
