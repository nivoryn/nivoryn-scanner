import { lstat, realpath } from "node:fs/promises";
import { dirname, extname, isAbsolute, join, resolve, sep } from "node:path";
import { neutralizeText, redactText, type ConfigSource } from "@nivoryn/shared";
import { displayPath, pathState } from "./discovery";
import type { SourceText } from "./evaluate";

/**
 * Claude Code `@path` imports (Claude Code docs, "How Claude remembers your project", "Import
 * additional files"): a CLAUDE.md can pull other files into the agent's context with `@path`,
 * relative to the importing file, absolute, or `@~/` for the home directory. Imported files can
 * import more files. Import parsing skips Markdown code spans and fenced code blocks.
 *
 * Imported files are read as plain text and checked like the instruction file that imports them.
 * Nothing in them is executed. A project file never makes the scanner read a file outside the
 * project; such imports are reported as not read.
 */

/** Whether something exists at the path. Metadata only: never opens or reads it. */
async function exists(p: string): Promise<boolean> {
  try {
    await lstat(p);
    return true;
  } catch {
    return false;
  }
}

/**
 * Hops followed from a memory file. The current documentation says four; earlier versions of it
 * said five. Following five reads every file either version loads.
 */
export const MAX_IMPORT_HOPS = 5;
/** Imported files read (or reported as not read) in one scan; the rest are reported as skipped. */
export const MAX_IMPORTED_FILES = 50;
/** `@` references examined in one file. A file with more is reported as partly followed. */
export const MAX_IMPORT_REFS_PER_FILE = 200;

/**
 * Extensions of files an import loads as text. Claude Code imports text files only; a picture or an
 * archive named in an import is not read (and decoding one as text would only produce noise).
 */
const TEXT_EXTENSIONS = new Set(
  (
    "md mdc mdx markdown txt text rst adoc org json jsonc json5 yaml yml toml ini cfg conf " +
    "properties env xml html htm css scss sass less csv tsv svg js mjs cjs jsx ts mts cts tsx " +
    "vue svelte astro py pyi rb go rs java kt kts scala swift m mm c h cc cpp hpp cs fs php pl " +
    "pm lua r jl dart ex exs erl hs clj sh bash zsh fish ps1 psm1 bat cmd sql graphql gql proto " +
    "tf hcl nix gradle cmake mk dockerfile prisma lock log diff patch"
  ).split(" "),
);

export function isTextImport(path: string): boolean {
  const ext = extname(path).slice(1).toLowerCase();
  // A name without an extension (README, Makefile, LICENSE, .env) is text.
  return ext === "" || TEXT_EXTENSIONS.has(ext);
}

export interface ImportRef {
  /** The path as Claude Code resolves it: fragment removed, escaped spaces unescaped. */
  path: string;
  /** The reference as written, for evidence ("@docs/style.md"). */
  raw: string;
  /** 1-based line of the reference. */
  line: number;
}

/**
 * The parts of one line outside code spans. A code span opens with a run of backticks and closes
 * at the next run of the same length (CommonMark); a run without a partner is literal text. Each
 * run is looked at once per length, so a line of many unmatched runs stays linear.
 */
function outsideCodeSpans(line: string): string[] {
  if (!line.includes("`")) return [line];
  const runs: { start: number; len: number }[] = [];
  for (let i = line.indexOf("`"); i !== -1;) {
    let j = i;
    while (line.charCodeAt(j) === 96) j++;
    runs.push({ start: i, len: j - i });
    i = line.indexOf("`", j);
  }
  const byLen = new Map<number, number[]>();
  runs.forEach((r, k) => {
    const list = byLen.get(r.len);
    if (list) list.push(k);
    else byLen.set(r.len, [k]);
  });
  const next = new Map<number, number>();
  const parts: string[] = [];
  let textStart = 0;
  let k = 0;
  while (k < runs.length) {
    const run = runs[k]!;
    const list = byLen.get(run.len)!;
    let p = next.get(run.len) ?? 0;
    while (p < list.length && list[p]! <= k) p++;
    next.set(run.len, p);
    if (p < list.length) {
      const close = runs[list[p]!]!;
      parts.push(line.slice(textStart, run.start));
      textStart = close.start + close.len;
      k = list[p]! + 1;
    } else k++;
  }
  parts.push(line.slice(textStart));
  return parts;
}

const FENCE_OPEN = /^ {0,3}(`{3,}|~{3,})/;
const LIST_ITEM = /^ {0,3}([-*+]|\d{1,9}[.)])(\s|$)/;
/**
 * An `@` at the start of a text or after white space, then the path: anything but white space and
 * backslashes, or a backslash-escaped space. The two alternatives cannot match the same character,
 * so the pattern runs in linear time on any input.
 */
const IMPORT_RE = /(?:^|\s)@((?:[^\s\\]|\\ )+)/g;

/** The path Claude Code takes from a reference, or undefined when it is not an import. */
function importPath(written: string): string | undefined {
  const hash = written.indexOf("#");
  const path = (hash >= 0 ? written.slice(0, hash) : written).replace(/\\ /g, " ");
  if (!path) return undefined;
  if (path.startsWith("./") || path.startsWith("~/")) return path;
  if (path.startsWith("/")) return path === "/" ? undefined : path;
  return /^[A-Za-z0-9._-]/.test(path) ? path : undefined;
}

/**
 * The `@path` references of a Markdown text, outside fenced code blocks, indented code blocks and
 * code spans, in order, each path once. At most `limit` references are returned; `more` tells
 * whether the text holds others.
 */
export function extractImports(
  text: string,
  limit = MAX_IMPORT_REFS_PER_FILE,
): { refs: ImportRef[]; more: boolean } {
  const refs: ImportRef[] = [];
  const seen = new Set<string>();
  let fence: { char: string; len: number } | undefined;
  let prevBlank = true;
  let prevIndentedCode = false;
  let inList = false;
  let lineNo = 0;
  for (let start = 0; start <= text.length;) {
    let end = text.indexOf("\n", start);
    if (end === -1) end = text.length;
    const line = text.slice(start, end).replace(/\r$/, "");
    start = end + 1;
    lineNo++;
    if (fence) {
      const close = FENCE_OPEN.exec(line);
      if (
        close &&
        close[1]![0] === fence.char &&
        close[1]!.length >= fence.len &&
        line.slice(close[0].length).trim() === ""
      )
        fence = undefined;
      prevBlank = false;
      continue;
    }
    const open = FENCE_OPEN.exec(line);
    if (open) {
      fence = { char: open[1]![0]!, len: open[1]!.length };
      prevBlank = false;
      continue;
    }
    const blank = line.trim() === "";
    const indented = /^( {4}|\t)/.test(line);
    // An indented line after a blank line is code, unless it continues a list item.
    const indentedCode: boolean = !blank && indented && (prevBlank || prevIndentedCode) && !inList;
    prevIndentedCode = indentedCode || (prevIndentedCode && blank);
    if (!blank && !indented) inList = LIST_ITEM.test(line);
    prevBlank = blank;
    if (blank || indentedCode || !line.includes("@")) continue;
    for (const part of outsideCodeSpans(line)) {
      IMPORT_RE.lastIndex = 0;
      for (let m = IMPORT_RE.exec(part); m; m = IMPORT_RE.exec(part)) {
        const path = importPath(m[1]!);
        if (path === undefined || seen.has(path)) continue;
        if (refs.length >= limit) return { refs, more: true };
        seen.add(path);
        refs.push({ path, raw: `@${m[1]!}`, line: lineNo });
      }
    }
  }
  return { refs, more: false };
}

/** A file whose imports are followed. */
export interface Importer {
  absPath: string;
  source: ConfigSource;
  text: string;
}

export interface FollowImportsOptions {
  root: string;
  home: string;
  includeUserConfig: boolean;
  /** Memory files the walk starts from (CLAUDE.md, AGENTS.md …), in report order. */
  importers: Importer[];
  /** Every other file the scan already reads: not read twice, but its imports are followed. */
  known: Importer[];
  /** Reads one file (bounded); a failure is reported like any other unread file. */
  read: (
    absPath: string,
  ) => Promise<{ text: string } | { failure: NonNullable<SourceText["failure"]> }>;
}

const within = (p: string, dir: string): boolean => p === dir || p.startsWith(dir + sep);

/**
 * Follow `@path` imports from the given memory files, breadth first, at most MAX_IMPORT_HOPS hops.
 * Returns the imported files as scan entries, plus entries for imports that were not read
 * (outside the project, from the home directory without --include-user-config, links that lead
 * outside, too many files). Each file is read once, whatever the number of paths that name it, so
 * cycles end.
 */
export async function followImports(opts: FollowImportsOptions): Promise<SourceText[]> {
  const out: SourceText[] = [];
  const root = resolve(opts.root);
  const home = resolve(opts.home);
  const rootReal = await realpath(root).catch(() => root);
  const homeReal = opts.includeUserConfig ? await realpath(home).catch(() => null) : null;
  const realOf = async (p: string) => realpath(p).catch(() => resolve(p));

  /** Real path -> text of every file the scan reads already. */
  const knownText = new Map<string, Importer>();
  for (const k of [...opts.importers, ...opts.known]) knownText.set(await realOf(k.absPath), k);
  const walked = new Set<string>();
  const reported = new Set<string>();
  let used = 0;
  let overflow: { source: ConfigSource; count: number } | undefined;

  interface Item {
    file: Importer;
    hops: number;
  }
  const queue: Item[] = [];
  for (const f of opts.importers) {
    const real = await realOf(f.absPath);
    if (walked.has(real)) continue;
    walked.add(real);
    queue.push({ file: f, hops: 0 });
  }

  const sourceFor = (absPath: string, by: Importer, scope: "project" | "user"): ConfigSource => ({
    displayPath: displayPath(absPath, root, home),
    kind: "agent-instructions",
    label: `Claude Code import (from ${by.source.displayPath})`,
    scope,
  });
  /** Count one entry against the limit; false when the limit is reached. */
  const take = (source: ConfigSource): boolean => {
    if (used < MAX_IMPORTED_FILES) {
      used++;
      return true;
    }
    if (overflow) overflow.count++;
    else overflow = { source, count: 1 };
    return false;
  };
  const notRead = (absPath: string, by: Importer, scope: "project" | "user", detail: string) => {
    if (reported.has(absPath)) return;
    reported.add(absPath);
    const source = sourceFor(absPath, by, scope);
    if (take(source)) out.push({ source, failure: { status: "skipped", detail } });
  };

  for (let q = 0; q < queue.length; q++) {
    const { file, hops } = queue[q]!;
    if (hops >= MAX_IMPORT_HOPS) continue;
    const { refs, more } = extractImports(file.text);
    if (more) {
      out.push({
        source: {
          ...file.source,
          displayPath: `${file.source.displayPath} (@ imports)`,
          label: `Claude Code imports of ${file.source.displayPath}`,
        },
        failure: {
          status: "skipped",
          detail: `The file holds more than ${MAX_IMPORT_REFS_PER_FILE} @ references; only the first ${MAX_IMPORT_REFS_PER_FILE} were followed.`,
        },
      });
    }
    for (const ref of refs) {
      // Paths come from the scanned files: made safe to show before they go into a detail text.
      const by = neutralizeText(redactText(`${file.source.displayPath} (line ${ref.line})`));
      let target: string;
      let region: { lexical: string; real: string | null; scope: "project" | "user" };
      if (ref.path.startsWith("~/")) {
        target = resolve(join(home, ref.path.slice(2)));
        if (!opts.includeUserConfig) {
          if (!isTextImport(target) || !(await exists(target))) continue;
          notRead(
            target,
            file,
            "user",
            `Imported from the home directory by ${by}; not read. Re-run with --include-user-config to include it.`,
          );
          continue;
        }
        region = { lexical: home, real: homeReal, scope: "user" };
      } else {
        target = isAbsolute(ref.path)
          ? resolve(ref.path)
          : resolve(dirname(file.absPath), ref.path);
        region =
          file.source.scope === "user"
            ? { lexical: home, real: homeReal, scope: "user" }
            : { lexical: root, real: rootReal, scope: "project" };
      }
      if (!isTextImport(target)) continue;
      // Decided on the path as written, before anything outside the allowed folder is touched.
      if (!within(target, region.lexical) || region.real === null) {
        // Claude Code ignores an import that names nothing ("@/components/x" in prose about a
        // web app), so only a file that exists is worth a note. lstat reads no file contents.
        if (!(await exists(target))) continue;
        notRead(
          target,
          file,
          region.scope,
          region.scope === "project"
            ? `Imported by ${by}, but the file is outside the project; not read. Pass the file with --file to scan it.`
            : `Imported by ${by}, but the file is outside the home directory; not read.`,
        );
        continue;
      }
      const state = await pathState(
        target,
        region.real,
        region.scope === "project"
          ? `Imported by ${by} through a symbolic link that leads outside the project; not followed. Pass the file with --file to scan it.`
          : `Imported by ${by} through a symbolic link that leads outside the home directory; not followed.`,
      );
      // A path that names nothing is not an import (Claude Code ignores it too): "@user" in prose.
      if (state.kind === "none") continue;
      if (state.kind === "skip") {
        notRead(target, file, region.scope, state.reason);
        continue;
      }
      const real = await realOf(target);
      if (walked.has(real)) continue;
      walked.add(real);
      const known = knownText.get(real);
      if (known) {
        // Read by the scan already: not listed twice, but what it imports is followed.
        queue.push({ file: known, hops: hops + 1 });
        continue;
      }
      const source = sourceFor(target, file, region.scope);
      if (!take(source)) continue;
      const importedBy = { file: file.source.displayPath, line: ref.line, ref: ref.raw };
      const read = await opts.read(target);
      if ("failure" in read) {
        out.push({ source, failure: read.failure });
        continue;
      }
      out.push({ source, text: read.text, importedBy });
      queue.push({ file: { absPath: target, source, text: read.text }, hops: hops + 1 });
    }
  }
  if (overflow) {
    out.push({
      source: overflow.source,
      failure: {
        status: "skipped",
        detail: `More than ${MAX_IMPORTED_FILES} files are imported with @path; this file and ${overflow.count - 1} other${overflow.count === 2 ? "" : "s"} were not read.`,
      },
    });
  }
  return out;
}
