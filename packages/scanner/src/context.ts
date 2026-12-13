import { constants } from "node:fs";
import { open } from "node:fs/promises";
import { dirname, isAbsolute, join, resolve } from "node:path";
import { plainText, redactText, type ScanContext } from "@nivoryn/shared";
import { ScanError } from "./evaluate";

/**
 * `nivoryn scan --owner --device --team` (or NIVORYN_OWNER, NIVORYN_DEVICE, NIVORYN_TEAM): labels
 * that let a team merge many developers' results (`nivoryn team merge`). Nothing is collected
 * unless one of them is given; the repository name is read from .git/config, never by running git,
 * and kept without credentials.
 */

export const MAX_CONTEXT_LABEL = 200;
const MAX_GIT_CONFIG_BYTES = 256 * 1024;

export interface ContextOptions {
  owner?: string;
  device?: string;
  team?: string;
}

function label(flag: string, value: string | undefined): string | undefined {
  if (value === undefined) return undefined;
  const clean = plainText(value);
  if (!clean) return undefined;
  if (clean.length > MAX_CONTEXT_LABEL)
    throw new ScanError(`${flag} is longer than ${MAX_CONTEXT_LABEL} characters.`);
  return redactText(clean);
}

/** At most `max` bytes of a file, or undefined when it cannot be read. */
async function readSmall(path: string, max: number): Promise<string | undefined> {
  try {
    // Non-blocking: a .git, .git/config or gitdir target that is a FIFO must not hang the scan
    // (opening a FIFO for reading waits for a writer). A regular file reads the same either way.
    const fh = await open(path, constants.O_RDONLY | (constants.O_NONBLOCK ?? 0));
    try {
      const st = await fh.stat();
      if (!st.isFile()) return undefined;
      const buf = Buffer.alloc(Math.min(st.size, max));
      const { bytesRead } = await fh.read(buf, 0, buf.length, 0);
      return buf.subarray(0, bytesRead).toString("utf8");
    } finally {
      await fh.close();
    }
  } catch {
    return undefined;
  }
}

/**
 * "host/owner/repo" of a git remote URL, without user, password, port, query or ".git". Undefined
 * for a local path or anything that does not look like a remote.
 */
export function remoteName(url: string): string | undefined {
  const u = url.trim();
  let host: string | undefined;
  let path: string | undefined;
  const scp = /^(?:[^@/\s]+@)?([A-Za-z0-9.-]+):(?!\/\/)([^\s]+)$/.exec(u);
  if (/^[a-z][a-z0-9+.-]*:\/\//i.test(u)) {
    try {
      const parsed = new URL(u);
      if (parsed.protocol === "file:") return undefined;
      host = parsed.hostname;
      path = parsed.pathname;
    } catch {
      return undefined;
    }
  } else if (scp && scp[1]!.length > 1) {
    host = scp[1];
    path = scp[2];
  }
  if (!host || !path) return undefined;
  const clean = path
    .replace(/[?#].*$/, "")
    .replace(/^\/+|\/+$/g, "")
    .replace(/\.git$/i, "");
  if (!clean || !/^[A-Za-z0-9._~/-]+$/.test(clean)) return undefined;
  return `${host.toLowerCase()}/${clean}`.slice(0, MAX_CONTEXT_LABEL);
}

/** The "origin" remote (else the first remote) in a git config text. */
export function remoteFromGitConfig(text: string): string | undefined {
  let section = "";
  const urls: { remote: string; url: string }[] = [];
  for (const line of text.split(/\r?\n/)) {
    const head = /^\s*\[\s*remote\s+"([^"]*)"\s*\]/.exec(line);
    if (head) {
      section = head[1]!;
      continue;
    }
    if (/^\s*\[/.test(line)) {
      section = "";
      continue;
    }
    const kv = /^\s*url\s*=\s*(.+?)\s*$/.exec(line);
    if (section && kv) urls.push({ remote: section, url: kv[1]!.replace(/^"|"$/g, "") });
  }
  const pick = urls.find((u) => u.remote === "origin") ?? urls[0];
  return pick ? remoteName(pick.url) : undefined;
}

/** The repository remote of a directory (its own .git only; parents are not searched). */
export async function repoRemote(root: string): Promise<string | undefined> {
  const dotGit = join(root, ".git");
  let config = await readSmall(join(dotGit, "config"), MAX_GIT_CONFIG_BYTES);
  if (config === undefined) {
    // A worktree or submodule: .git is a file "gitdir: <path>"; the remotes are in the common dir.
    const pointer = await readSmall(dotGit, 4096);
    const m = pointer && /^gitdir:\s*(.+?)\s*$/m.exec(pointer);
    if (!m) return undefined;
    const gitdir = isAbsolute(m[1]!) ? m[1]! : resolve(root, m[1]!);
    const common = (await readSmall(join(gitdir, "commondir"), 4096))?.trim();
    const base = common ? resolve(gitdir, common) : gitdir;
    config =
      (await readSmall(join(base, "config"), MAX_GIT_CONFIG_BYTES)) ??
      (await readSmall(join(dirname(gitdir), "config"), MAX_GIT_CONFIG_BYTES));
  }
  return config === undefined ? undefined : remoteFromGitConfig(config);
}

/** The scan context, or undefined when no owner, device or team was given. */
export async function scanContext(
  opts: ContextOptions,
  env: NodeJS.ProcessEnv,
  root: string,
  now: Date,
): Promise<ScanContext | undefined> {
  const owner = label("--owner", opts.owner ?? env.NIVORYN_OWNER);
  const device = label("--device", opts.device ?? env.NIVORYN_DEVICE);
  const team = label("--team", opts.team ?? env.NIVORYN_TEAM);
  if (!owner && !device && !team) return undefined;
  const repo = await repoRemote(root);
  return {
    ...(owner ? { owner } : {}),
    ...(device ? { device } : {}),
    ...(team ? { team } : {}),
    ...(repo ? { repo } : {}),
    scannedAt: now.toISOString(),
  };
}
