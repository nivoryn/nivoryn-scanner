import { open, stat } from "node:fs/promises";
import { basename, join, resolve } from "node:path";
import { homedir } from "node:os";
import type { ScanResult } from "@nivoryn/shared";
import { discover, displayPath } from "./discovery";
import { followImports, type Importer } from "./imports";
import {
  evaluateSources,
  MAX_FILE_BYTES,
  ScanError,
  type ScanOptions,
  type SourceText,
} from "./evaluate";

export * from "./evaluate";

/**
 * Read at most MAX_FILE_BYTES + 1 bytes from an open handle, so a file that grows, or a special
 * file that reports size 0 (/proc), can never be read past the limit.
 */
async function readBounded(path: string): Promise<Buffer | "too-large" | "not-a-file"> {
  const fh = await open(path, "r");
  try {
    const st = await fh.stat();
    if (!st.isFile()) return "not-a-file";
    if (st.size > MAX_FILE_BYTES) return "too-large";
    const buf = Buffer.alloc(MAX_FILE_BYTES + 1);
    let n = 0;
    while (n < buf.length) {
      const { bytesRead } = await fh.read(buf, n, buf.length - n, n);
      if (bytesRead === 0) break;
      n += bytesRead;
    }
    return n > MAX_FILE_BYTES ? "too-large" : buf.subarray(0, n);
  } finally {
    await fh.close();
  }
}

/**
 * Text of a configuration file. Editors on Windows save JSON with a byte-order mark or as UTF-16
 * (PowerShell 5 `Out-File`); clients read those files, so the scanner must read them too.
 */
export function decodeText(buf: Buffer): string {
  if (buf.length >= 2 && buf[0] === 0xff && buf[1] === 0xfe)
    return buf.subarray(2).toString("utf16le");
  if (buf.length >= 2 && buf[0] === 0xfe && buf[1] === 0xff) {
    // UTF-16 big-endian: swap each byte pair and decode as little-endian.
    const even = buf.subarray(2, 2 + ((buf.length - 2) & ~1));
    return Buffer.from(even).swap16().toString("utf16le");
  }
  if (buf.length >= 3 && buf[0] === 0xef && buf[1] === 0xbb && buf[2] === 0xbf)
    return buf.subarray(3).toString("utf8");
  return buf.toString("utf8");
}

/** Memory files whose `@path` imports Claude Code loads (Claude Code docs, "Import additional files"). */
const MEMORY_FILES = ["CLAUDE.md", "CLAUDE.local.md", ".claude/CLAUDE.md", "AGENTS.md"];

/** Read one file for evaluation, or say why it was not read. */
async function readSource(
  path: string,
): Promise<{ text: string } | { failure: NonNullable<SourceText["failure"]> }> {
  try {
    const read = await readBounded(path);
    if (read === "not-a-file")
      return { failure: { status: "skipped", detail: "Not a regular file; not read." } };
    if (read === "too-large")
      return {
        failure: {
          status: "skipped",
          detail: `File larger than ${MAX_FILE_BYTES / 1024 / 1024} MB; not evaluated.`,
        },
      };
    return { text: decodeText(read) };
  } catch (err) {
    const code = (err as NodeJS.ErrnoException).code ?? "unknown error";
    return {
      failure: {
        status: "unreadable",
        detail: `Could not read file (${code}). The file was not evaluated.`,
      },
    };
  }
}

export async function scan(opts: ScanOptions = {}): Promise<ScanResult> {
  const root = resolve(opts.path ?? process.cwd());
  const home = opts.home ?? homedir();
  let rootStat;
  try {
    rootStat = await stat(root);
  } catch {
    throw new ScanError(`Scan path does not exist: ${root}`);
  }
  if (!rootStat.isDirectory()) throw new ScanError(`Scan path is not a directory: ${root}`);
  const extraFiles = (opts.files ?? []).map((f) => resolve(f));
  for (const f of extraFiles) {
    const st = await stat(f).catch(() => null);
    if (!st?.isFile()) throw new ScanError(`File does not exist: ${f}`);
  }

  const includeUserConfig = opts.includeUserConfig ?? false;
  const files = await discover({
    root,
    includeUserConfig,
    home,
    os: opts.os,
    env: opts.env,
    extraFiles,
  });
  const entries: SourceText[] = [];
  const importers: Importer[] = [];
  const known: Importer[] = [];
  const userMemory = join(home, ".claude", "CLAUDE.md");
  for (const f of files) {
    if (f.skipped) {
      entries.push({
        source: f.source,
        probe: f.probe,
        failure: { status: "skipped", detail: f.skipped },
      });
      continue;
    }
    const outcome = await readSource(f.absPath);
    if ("failure" in outcome) {
      entries.push({ source: f.source, probe: f.probe, failure: outcome.failure });
      continue;
    }
    entries.push({
      source: f.source,
      probe: f.probe,
      onlyIfRelevant: f.onlyIfRelevant,
      text: outcome.text,
    });
    const file = { absPath: f.absPath, source: f.source, text: outcome.text };
    const memory =
      f.source.kind === "agent-instructions" &&
      (f.source.scope === "user"
        ? f.absPath === userMemory
        : MEMORY_FILES.includes(f.source.displayPath) ||
          /^\.claude\/rules\/[^/]+\.md$/.test(f.source.displayPath));
    (memory ? importers : known).push(file);
  }
  entries.push(
    ...(await followImports({
      root,
      home,
      includeUserConfig,
      importers,
      known,
      read: readSource,
    })),
  );
  return evaluateSources(entries, {
    includeUserConfig,
    projectName: basename(root),
    projectRoot: displayPath(root, "/nonexistent-root-for-display", home),
    now: opts.now,
  });
}
