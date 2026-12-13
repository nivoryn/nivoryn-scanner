import { lstat, realpath } from "node:fs/promises";
import { isAbsolute, relative, resolve } from "node:path";

/** A path the server will not scan. The message is safe to show to the client. */
export class PathRefused extends Error {}

const MAX_PATH = 4096;

function inside(root: string, p: string): boolean {
  const rel = relative(root, p);
  return rel === "" || (!rel.startsWith("..") && !isAbsolute(rel));
}

/**
 * Resolve the directory a tool was asked to read.
 *
 * - A relative path is resolved against `root` (the server's working directory, which MCP clients
 *   set to the project they started it in) and must stay inside it, also after symlinks are resolved.
 * - An absolute path is taken as given by the user and may point anywhere.
 * - Either way the directory itself must not be a symlink, and it must exist.
 * - A network (UNC) or device path is refused before anything touches the file system.
 *
 * Files inside the directory are read by the scanner, which has its own symlink checks.
 */
export async function resolveDirectory(input: string, root: string): Promise<string> {
  if (input.length === 0 || input.length > MAX_PATH || input.includes("\0"))
    throw new PathRefused("The path is empty, too long or contains a NUL byte.");
  // \\server\share, //server/share, \\?\ and \\.\ device paths: on Windows, merely checking such
  // a path connects to the server (SMB) and can send the user's credentials to it. Refused before
  // any file system call, on every platform.
  if (/^[\\/]{2}/.test(input))
    throw new PathRefused(
      "Network (UNC) and device paths are refused: this server only reads folders on this machine.",
    );
  const absolute = isAbsolute(input);
  const target = absolute ? resolve(input) : resolve(root, input);
  if (!absolute && !inside(resolve(root), target))
    throw new PathRefused(
      "A relative path must stay inside the working directory. Give an absolute path to scan a folder elsewhere.",
    );
  const st = await lstat(target).catch(() => null);
  if (!st) throw new PathRefused("The path does not exist.");
  if (st.isSymbolicLink()) throw new PathRefused("The path is a symbolic link; give its target.");
  if (!st.isDirectory()) throw new PathRefused("The path is not a directory.");
  if (!absolute) {
    const rootReal = await realpath(root).catch(() => resolve(root));
    const targetReal = await realpath(target).catch(() => null);
    if (!targetReal || !inside(rootReal, targetReal))
      throw new PathRefused(
        "The path leads outside the working directory through a symbolic link.",
      );
  }
  return target;
}
