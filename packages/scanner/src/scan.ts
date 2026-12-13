import { open, stat } from "node:fs/promises";
import { basename, join, resolve } from "node:path";
import { homedir } from "node:os";
import type { ScanResult } from "@nivoryn/shared";
import { discover, displayPath } from "./discovery";
import { decodeText } from "./parse";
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
    // Sized to the file (plus one byte to notice growth), not to the limit: a scan reads hundreds of
    // agent-code files, and a 5 MB buffer for each was most of the scan's time. A file that grows
    // while it is read gets a larger buffer, up to the limit.
    let buf = Buffer.alloc(Math.min(st.size + 1, MAX_FILE_BYTES + 1));
    let n = 0;
    for (;;) {
      const { bytesRead } = await fh.read(buf, n, buf.length - n, n);
      if (bytesRead === 0) break;
      n += bytesRead;
      if (n === buf.length) {
        if (buf.length > MAX_FILE_BYTES) break;
        const bigger = Buffer.alloc(Math.min(buf.length * 2, MAX_FILE_BYTES + 1));
        buf.copy(bigger, 0, 0, n);
        buf = bigger;
      }
    }
    return n > MAX_FILE_BYTES ? "too-large" : buf.subarray(0, n);
  } finally {
    await fh.close();
  }
}

export { decodeText };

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
      ...(f.skillFiles ? { skillFiles: f.skillFiles } : {}),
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
