import { readFile, stat, writeFile } from "node:fs/promises";
import { resolve } from "node:path";
import { z } from "zod";
import {
  findingFingerprint,
  jsonNestingDepth,
  MAX_JSON_DEPTH,
  plainText,
  primaryEvidence,
  redactText,
  type Finding,
  type IgnoreSummary,
  type RiskAcceptance,
  type ScanResult,
  plainSummary,
} from "@nivoryn/shared";
import { summarize } from "@nivoryn/rules";
import { describeIssue } from "./baseline";
import { ScanError } from "./evaluate";

/**
 * Accepted risks: `.nivoryn-ignore.json` at the scan root (or `--ignore-file <path>`) lists
 * findings a person decided to accept, each with a reason and an expiry date. Matching findings
 * move from `findings` to `accepted` and stop counting for --fail-on until the entry expires.
 *
 * {
 *   "version": 1,
 *   "entries": [
 *     { "rule": "NIV-006", "file": ".mcp.json", "node": "browser",
 *       "reason": "Pinned by the deploy script", "expires": "2027-03-31", "acceptedBy": "Jane Doe" },
 *     { "rule": "NIV-011", "fingerprint": "0123456789abcdef", "reason": "...", "expires": "2027-01-15" }
 *   ]
 * }
 */

export const IGNORE_FILE_NAME = ".nivoryn-ignore.json";
export const MAX_IGNORE_BYTES = 1024 * 1024;
export const MAX_IGNORE_ENTRIES = 1000;
/** An expiry further ahead than this is accepted with a warning: accepted risks need review. */
export const MAX_EXPIRY_DAYS = 366;

const DATE = /^\d{4}-\d{2}-\d{2}$/;
const nonBlank = (max: number) =>
  z
    .string()
    .max(max)
    .refine((s) => plainText(s).length > 0);

const entrySchema = z.strictObject({
  rule: z.string().regex(/^NIV-\d{3}$/),
  /** Path glob relative to the scan root: `*` and `?` stay within one segment, `**` crosses them. */
  file: nonBlank(500).optional(),
  /** JSON pointer of the finding, or of an object that contains it ("/mcpServers/browser"). */
  pointer: z.string().max(1000).optional(),
  /** MCP server, n8n node or subagent name the finding is about. */
  node: nonBlank(200).optional(),
  /** `findingFingerprint` of the finding (SARIF partialFingerprints["nivoryn/v1"]). */
  fingerprint: z
    .string()
    .regex(/^[0-9a-f]{16}$/)
    .optional(),
  reason: nonBlank(1000),
  expires: z.string().regex(DATE),
  acceptedBy: nonBlank(200).optional(),
});

export const ignoreFileSchema = z.strictObject({
  version: z.literal(1),
  entries: z.array(entrySchema).max(MAX_IGNORE_ENTRIES),
});

export type IgnoreEntry = z.infer<typeof entrySchema>;
export type IgnoreFile = z.infer<typeof ignoreFileSchema>;

/** True for a real calendar date written YYYY-MM-DD. */
export function isCalendarDate(s: string): boolean {
  if (!DATE.test(s)) return false;
  const d = new Date(`${s}T00:00:00Z`);
  return !Number.isNaN(d.getTime()) && d.toISOString().slice(0, 10) === s;
}

/**
 * Validate parsed JSON as an ignore file. Errors name the place, never a value from the file.
 * Returns the file, or throws ScanError.
 */
export function parseIgnoreFile(json: unknown, label: string): IgnoreFile {
  const parsed = ignoreFileSchema.safeParse(json);
  if (!parsed.success) {
    const issue = parsed.error.issues[0];
    throw new ScanError(
      `${label} is not a valid ignore file${issue ? ` (${describeIssue(issue)})` : ""}. ${FORMAT_HINT}`,
    );
  }
  parsed.data.entries.forEach((e, i) => {
    const at = `${label}: entries[${i}]`;
    if (e.rule === "NIV-000")
      throw new ScanError(
        `${at}: NIV-000 means a file could not be evaluated; it cannot be accepted.`,
      );
    if (e.file === undefined && e.fingerprint === undefined)
      throw new ScanError(`${at} needs a "file" (path glob) or a "fingerprint".`);
    if (e.fingerprint !== undefined && (e.file ?? e.pointer ?? e.node) !== undefined)
      throw new ScanError(`${at}: use either "fingerprint" or "file"/"pointer"/"node", not both.`);
    if (e.file === undefined && (e.pointer ?? e.node) !== undefined)
      throw new ScanError(`${at}: "pointer" and "node" need a "file".`);
    if (e.pointer !== undefined && e.pointer !== "" && !e.pointer.startsWith("/"))
      throw new ScanError(`${at}: "pointer" must be a JSON pointer starting with "/".`);
    if (!isCalendarDate(e.expires))
      throw new ScanError(`${at}: "expires" is not a real date (YYYY-MM-DD).`);
  });
  return parsed.data;
}

const FORMAT_HINT =
  'Each entry needs "rule", a "file" glob or a "fingerprint", a "reason" and an "expires" date (YYYY-MM-DD); see the nivoryn README.';

/**
 * Read and validate an ignore file. Returns undefined when `optional` is set and the file does not
 * exist (the auto-found `.nivoryn-ignore.json`). Every failure is a ScanError that names the file
 * and the problem and never includes the file's contents.
 */
export async function loadIgnoreFile(
  path: string,
  opts: { optional?: boolean } = {},
): Promise<IgnoreFile | undefined> {
  if (path === "") throw new ScanError(`ignore file "" is an empty path, not a file.`);
  const abs = resolve(path);
  const label = `ignore file ${path}`;
  try {
    const st = await stat(abs);
    if (!st.isFile()) throw new ScanError(`${label} is not a file.`);
    if (st.size > MAX_IGNORE_BYTES)
      throw new ScanError(`${label} is larger than ${MAX_IGNORE_BYTES / 1024 / 1024} MB.`);
  } catch (err) {
    if (err instanceof ScanError) throw err;
    const code = (err as NodeJS.ErrnoException).code ?? "unknown error";
    if (code === "ENOENT") {
      if (opts.optional) return undefined;
      throw new ScanError(`${label} does not exist.`);
    }
    throw new ScanError(`${label} could not be read (${code}).`);
  }
  let bytes: Buffer;
  try {
    bytes = await readFile(abs);
  } catch (err) {
    throw new ScanError(
      `${label} could not be read (${(err as NodeJS.ErrnoException).code ?? "unknown error"}).`,
    );
  }
  // The file may have grown since stat.
  if (bytes.length > MAX_IGNORE_BYTES)
    throw new ScanError(`${label} is larger than ${MAX_IGNORE_BYTES / 1024 / 1024} MB.`);
  if (
    bytes.length >= 2 &&
    ((bytes[0] === 0xff && bytes[1] === 0xfe) || (bytes[0] === 0xfe && bytes[1] === 0xff))
  )
    throw new ScanError(`${label} is UTF-16 encoded; save it as UTF-8.`);
  const text = bytes.toString("utf8").replace(/^\uFEFF/, "");
  if (jsonNestingDepth(text) > MAX_JSON_DEPTH)
    throw new ScanError(`${label} is nested too deeply.`);
  let json: unknown;
  try {
    json = JSON.parse(text);
  } catch {
    // The SyntaxError message quotes the file, so it is not passed on.
    throw new ScanError(`${label} is not valid JSON.`);
  }
  return parseIgnoreFile(json, label);
}

type GlobToken = { kind: "char"; ch: string } | { kind: "any" | "one" | "deep" | "dirs" };

function globTokens(glob: string): GlobToken[] {
  const out: GlobToken[] = [];
  const g = glob.replace(/\\/g, "/").replace(/^\.\//, "");
  for (let i = 0; i < g.length; i++) {
    const ch = g[i]!;
    if (ch === "*" && g[i + 1] === "*") {
      while (g[i + 1] === "*") i++;
      if (g[i + 1] === "/") {
        out.push({ kind: "dirs" });
        i++;
      } else out.push({ kind: "deep" });
    } else if (ch === "*") out.push({ kind: "any" });
    else if (ch === "?") out.push({ kind: "one" });
    else out.push({ kind: "char", ch });
  }
  return out;
}

/**
 * Glob match in O(pattern × path) time, without regular expressions (no catastrophic
 * backtracking on hostile patterns). `*` any run without "/", `?` one character other than "/",
 * `**` any run, `**\/` zero or more whole directories.
 */
export function globMatch(glob: string, path: string): boolean {
  const tokens = globTokens(glob);
  const s = path.replace(/\\/g, "/").replace(/^\.\//, "");
  let row: boolean[] = new Array<boolean>(s.length + 1).fill(false);
  row[0] = true;
  for (const t of tokens) {
    const next = new Array<boolean>(s.length + 1).fill(false);
    let seen = false; // some row[k] with k < j is true (for "dirs")
    for (let j = 0; j <= s.length; j++) {
      const c = j > 0 ? s[j - 1]! : "";
      switch (t.kind) {
        case "char":
          next[j] = j > 0 && row[j - 1]! && c === t.ch;
          break;
        case "one":
          next[j] = j > 0 && row[j - 1]! && c !== "/";
          break;
        case "any":
          next[j] = row[j]! || (j > 0 && next[j - 1]! && c !== "/");
          break;
        case "deep":
          next[j] = row[j]! || (j > 0 && next[j - 1]!);
          break;
        case "dirs":
          next[j] = row[j]! || (j > 0 && c === "/" && seen);
          break;
      }
      if (row[j]) seen = true;
    }
    row = next;
  }
  return row[s.length]!;
}

/** True when `pointer` is `prefix` or lies inside it ("/a/b" is inside "/a", "/ab" is not). */
function pointerWithin(pointer: string | undefined, prefix: string): boolean {
  if (pointer === undefined) return false;
  if (prefix === "" || pointer === prefix) return true;
  return pointer.startsWith(prefix.endsWith("/") ? prefix : `${prefix}/`);
}

/** Whether an entry names this finding (ignoring its expiry). */
export function entryMatches(entry: IgnoreEntry, finding: Finding): boolean {
  if (entry.rule !== finding.ruleId) return false;
  if (entry.fingerprint !== undefined) return findingFingerprint(finding) === entry.fingerprint;
  const primary = primaryEvidence(finding);
  if (!primary || entry.file === undefined || !globMatch(entry.file, primary.file)) return false;
  if (entry.pointer !== undefined && !pointerWithin(primary.pointer, entry.pointer)) return false;
  if (entry.node !== undefined && finding.server !== entry.node) {
    // n8n nodes and subagents are named in the title: AI agent "Support agent" can call "Shell".
    if (!finding.title.includes(`"${entry.node}"`)) return false;
  }
  return true;
}

/** Calendar day (YYYY-MM-DD) in UTC. Expiry is compared in UTC so every machine agrees. */
export function utcDay(now: Date): string {
  return now.toISOString().slice(0, 10);
}

function addDays(day: string, days: number): string {
  const d = new Date(`${day}T00:00:00Z`);
  d.setUTCDate(d.getUTCDate() + days);
  return d.toISOString().slice(0, 10);
}

/** Bounded, single-line, redacted text from the ignore file, for every report format. */
function cleanUserText(text: string, max: number): string {
  const clean = plainText(redactText(text));
  return clean.length > max ? `${clean.slice(0, max - 1)}…` : clean;
}

/**
 * Move findings matched by an unexpired entry of `file` to `accepted`, recompute the summary and
 * add an `ignore` summary with warnings. An entry applies through its `expires` day (UTC) and
 * stops applying the day after. Pure: returns a new result.
 */
export function applyIgnore(
  result: ScanResult,
  file: IgnoreFile,
  path: string,
  now: Date = new Date(),
): ScanResult {
  const today = utcDay(now);
  const limit = addDays(today, MAX_EXPIRY_DAYS);
  const active = file.entries.map((e) => e.expires >= today);
  const matched = file.entries.map(() => 0);
  const findings: Finding[] = [];
  const accepted: Finding[] = [];
  for (const f of result.findings) {
    if (f.ruleId === "NIV-000") {
      findings.push(f);
      continue;
    }
    let taken: number | undefined;
    file.entries.forEach((e, i) => {
      if (!entryMatches(e, f)) return;
      matched[i]!++;
      if (taken === undefined && active[i]) taken = i;
    });
    if (taken === undefined) {
      findings.push(f);
      continue;
    }
    const e = file.entries[taken]!;
    const acceptedBy = e.acceptedBy === undefined ? undefined : cleanUserText(e.acceptedBy, 200);
    const acceptance: RiskAcceptance = {
      reason: cleanUserText(e.reason, 1000),
      expires: e.expires,
      ...(acceptedBy ? { acceptedBy } : {}),
      entry: taken,
    };
    accepted.push({ ...f, acceptance });
  }

  const warnings: string[] = [];
  let expired = 0;
  let stale = 0;
  file.entries.forEach((e, i) => {
    const name = `entries[${i}] (${e.rule})`;
    if (!active[i]) {
      expired++;
      warnings.push(
        `${name} expired on ${e.expires} and no longer accepts anything${matched[i] ? `; ${matched[i]} finding${matched[i] === 1 ? " is" : "s are"} reported again` : ""}. Fix the issue, or renew the entry with a new review.`,
      );
    } else if (matched[i] === 0) {
      stale++;
      warnings.push(`${name} matches no finding; remove it if the issue was fixed.`);
    } else if (e.expires > limit) {
      warnings.push(
        `${name} expires on ${e.expires}, more than a year from today; review accepted risks at least once a year.`,
      );
    }
  });

  const ignore: IgnoreSummary = {
    path,
    entries: file.entries.length,
    accepted: accepted.length,
    expired,
    stale,
    warnings,
  };
  return {
    ...result,
    findings,
    summary: summarize(findings.filter((f) => f.ruleId !== "NIV-000")),
    // Accepted risks are not open findings, so the plain summary no longer names them.
    ...(result.plainSummary !== undefined
      ? {
          plainSummary: plainSummary({
            findings,
            complete: result.complete,
            sources: result.sources,
          }),
        }
      : {}),
    accepted,
    ignore,
  };
}

/** Add one entry to an ignore file (created if missing), validating the result before writing. */
export async function addIgnoreEntry(path: string, entry: IgnoreEntry): Promise<IgnoreFile> {
  const existing = (await loadIgnoreFile(path, { optional: true })) ?? {
    version: 1 as const,
    entries: [],
  };
  const next = parseIgnoreFile(
    { version: 1, entries: [...existing.entries, entry] },
    "the new entry",
  );
  await writeFile(resolve(path), JSON.stringify(next, null, 2) + "\n", "utf8");
  return next;
}
