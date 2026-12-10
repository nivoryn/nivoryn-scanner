import { readFile, stat } from "node:fs/promises";
import { resolve } from "node:path";
import {
  findingFingerprint,
  findingLocationKey,
  primaryEvidence,
  scanResultSchema,
  SEVERITY_RANK,
  type BaselineState,
  type Finding,
  type ScanResult,
} from "@nivoryn/shared";
import { ScanError } from "./evaluate";

/**
 * `nivoryn scan --baseline <file>`: compare a scan with an earlier `--format json` result so a CI
 * gate fails only on findings that are new since then.
 */

export const MAX_BASELINE_BYTES = 50 * 1024 * 1024;

const HOW_TO_CREATE = "Create one with `nivoryn scan --format json -o <file>`.";

/** Object keys from the report schema are safe to name in an error; anything else is file content. */
const SCHEMA_KEY = /^[A-Za-z][A-Za-z0-9]{0,39}$/;

/** Where and what a schema issue is, without echoing any value (or arbitrary key) from the file. */
export function describeIssue(issue: {
  code: string;
  path: PropertyKey[];
  expected?: unknown;
}): string {
  const where =
    issue.path
      .map((seg) =>
        typeof seg === "number"
          ? `[${seg}]`
          : SCHEMA_KEY.test(String(seg))
            ? `.${String(seg)}`
            : ".…",
      )
      .join("")
      .replace(/^\./, "") || "the top level";
  const what =
    issue.code === "invalid_type" && typeof issue.expected === "string"
      ? `expected ${issue.expected}`
      : "unexpected value";
  return `${what} at ${where}`;
}

/**
 * Read and validate a baseline. Every failure is a ScanError (CLI exit code 2) that names the file
 * and the problem and never includes the file's contents.
 */
export async function loadBaseline(path: string): Promise<ScanResult> {
  // `--baseline "$UNSET_VARIABLE"` must not quietly compare with the current directory or nothing.
  if (path === "")
    throw new ScanError(`baseline "" is an empty path, not a file. ${HOW_TO_CREATE}`);
  const abs = resolve(path);
  const label = `baseline ${path}`;
  let size: number;
  try {
    const st = await stat(abs);
    if (!st.isFile()) throw new ScanError(`${label} is not a file. ${HOW_TO_CREATE}`);
    size = st.size;
  } catch (err) {
    if (err instanceof ScanError) throw err;
    const code = (err as NodeJS.ErrnoException).code ?? "unknown error";
    if (code === "ENOENT") throw new ScanError(`${label} does not exist. ${HOW_TO_CREATE}`);
    throw new ScanError(`${label} could not be read (${code}).`);
  }
  if (size > MAX_BASELINE_BYTES)
    throw new ScanError(
      `${label} is larger than ${MAX_BASELINE_BYTES / 1024 / 1024} MB, so it is not a scan result this tool wrote.`,
    );

  let bytes: Buffer;
  try {
    bytes = await readFile(abs);
  } catch (err) {
    const code = (err as NodeJS.ErrnoException).code ?? "unknown error";
    throw new ScanError(`${label} could not be read (${code}).`);
  }
  if (
    bytes.length >= 2 &&
    ((bytes[0] === 0xff && bytes[1] === 0xfe) || (bytes[0] === 0xfe && bytes[1] === 0xff))
  )
    throw new ScanError(
      `${label} is UTF-16 encoded (a shell redirect such as \`>\` in Windows PowerShell does this). Write it with -o instead: ${HOW_TO_CREATE}`,
    );
  // A UTF-8 byte order mark is harmless; drop it.
  const text = bytes.toString("utf8").replace(/^\uFEFF/, "");

  let json: unknown;
  try {
    json = JSON.parse(text);
  } catch {
    // The SyntaxError message quotes the file, so it is not passed on.
    throw new ScanError(`${label} is not valid JSON. ${HOW_TO_CREATE}`);
  }
  const parsed = scanResultSchema.safeParse(json);
  if (!parsed.success) {
    const issue = parsed.error.issues[0];
    const detail = issue ? ` (${describeIssue(issue)})` : "";
    throw new ScanError(`${label} is not a NIVORYN scan result${detail}. ${HOW_TO_CREATE}`);
  }
  return parsed.data as ScanResult;
}

/** NIV-000 diagnostics ("file could not be evaluated") are never baselined. */
const comparable = (f: Finding) => f.ruleId !== "NIV-000";

/** A finding's content without its per-report id, to order look-alike findings deterministically. */
function contentKey(f: Finding): string {
  const { id: _id, baselineState: _state, ...rest } = f;
  return JSON.stringify(rest);
}

/**
 * Pair findings that share a key, as multisets: each baseline finding matches at most one current
 * finding. A current finding may only match a baseline finding at least as severe (a severity
 * increase is new: fail closed). Candidates are taken most severe first, each pairing with the least
 * severe eligible baseline finding; because each candidate's eligible set contains the next one's,
 * this pairs as many as possible. Ties are broken by content, so the result does not depend on the
 * order of findings in either scan. Matched indices are removed from both lists.
 */
function pairByKey(
  current: Finding[],
  currentLeft: Set<number>,
  baseline: Finding[],
  baselineLeft: Set<number>,
  key: (f: Finding) => string | undefined,
  state: BaselineState,
  states: Map<number, BaselineState>,
) {
  const group = (left: Set<number>, list: Finding[]) => {
    const m = new Map<string, number[]>();
    for (const i of left) {
      const k = key(list[i]!);
      if (k === undefined) continue;
      const g = m.get(k);
      if (g) g.push(i);
      else m.set(k, [i]);
    }
    return m;
  };
  const severityThenContent = (list: Finding[], dir: 1 | -1) => (a: number, b: number) => {
    const fa = list[a]!;
    const fb = list[b]!;
    const bySeverity = dir * (SEVERITY_RANK[fa.severity] - SEVERITY_RANK[fb.severity]);
    if (bySeverity !== 0) return bySeverity;
    const ka = contentKey(fa);
    const kb = contentKey(fb);
    return ka < kb ? -1 : ka > kb ? 1 : 0;
  };

  const baselineGroups = group(baselineLeft, baseline);
  for (const [k, currentIdx] of group(currentLeft, current)) {
    const pool = baselineGroups.get(k);
    if (!pool?.length) continue;
    pool.sort(severityThenContent(baseline, 1)); // least severe first
    currentIdx.sort(severityThenContent(current, -1)); // most severe first
    for (const ci of currentIdx) {
      const rank = SEVERITY_RANK[current[ci]!.severity];
      const at = pool.findIndex((bi) => SEVERITY_RANK[baseline[bi]!.severity] >= rank);
      if (at === -1) continue;
      const [bi] = pool.splice(at, 1);
      states.set(ci, state);
      currentLeft.delete(ci);
      baselineLeft.delete(bi!);
    }
  }
}

/**
 * The same finding after it moved: rule, file and title, without the JSON pointer. Pointers often
 * hold array indices (`/permissions/allow/3`, `/nodes/5/...`), so removing or inserting one entry
 * shifts every later one. Titles name the entry, server or node, so this still tells them apart.
 */
function movedKey(f: Finding): string {
  return JSON.stringify([f.ruleId, primaryEvidence(f)?.file ?? "", f.title]);
}

/**
 * Rule, file, JSON pointer and evidence, without the title: the same finding reworded by another
 * scanner version. The evidence snippet holds the (redacted) configured value, so a different
 * value at the same place is not taken for a rewording. Undefined without a pointer.
 */
function rewordedKey(f: Finding): string | undefined {
  const location = findingLocationKey(f);
  if (location === undefined) return undefined;
  return JSON.stringify([location, primaryEvidence(f)?.snippet ?? ""]);
}

/** Every evidence snippet of a finding, in order: the configured values it is about (redacted). */
function evidenceValues(f: Finding): string[] {
  return f.evidence.map((e) => e.snippet);
}

/**
 * Mark each finding of `current` as new, unchanged or updated compared with `baseline`, and add a
 * `baseline` summary. Pure: returns a new result and does not modify either input.
 *
 * 1. unchanged: same fingerprint (rule, file, JSON pointer, title) as a baseline finding, and when
 *    both scans were made by the same nivoryn version, the same evidence (the configured value).
 * 2. unchanged: among findings still unmatched, same rule, file and title at another pointer (it
 *    moved because an entry before it was added or removed).
 * 3. updated: only when the baseline was made by another nivoryn version, among findings still
 *    unmatched: same rule, file, JSON pointer and evidence with a different title (the scanner's
 *    wording changed). Within one version titles are deterministic, so a different title at the
 *    same place means a different configured value: that is new. Findings without a pointer are
 *    never matched this way.
 * Every pass counts duplicates as a multiset and never matches a finding that is more severe than
 * its baseline counterpart. Everything else is new. NIV-000 diagnostics are ignored on both sides.
 */
export function applyBaseline(
  current: ScanResult,
  baseline: ScanResult,
  baselinePath: string,
): ScanResult {
  const states = new Map<number, BaselineState>();
  const currentLeft = new Set<number>();
  current.findings.forEach((f, i) => comparable(f) && currentLeft.add(i));
  const baselineLeft = new Set<number>();
  baseline.findings.forEach((f, i) => comparable(f) && baselineLeft.add(i));
  const pair = (key: (f: Finding) => string | undefined, state: BaselineState) =>
    pairByKey(current.findings, currentLeft, baseline.findings, baselineLeft, key, state, states);

  // Within one scanner version the evidence is deterministic: it holds the configured value (a
  // command, URL or rule), so an accepted finding whose value was swapped at the same place
  // (install.sh -> backdoor.sh) is new, not unchanged. Across versions the evidence wording may
  // change, so only rule, place and title are compared then.
  const sameVersion = baseline.tool.version === current.tool.version;
  const withValue =
    (key: (f: Finding) => string | undefined) =>
    (f: Finding): string | undefined => {
      const k = key(f);
      return k === undefined || !sameVersion ? k : JSON.stringify([k, evidenceValues(f)]);
    };
  pair(withValue(findingFingerprint), "unchanged");
  pair(withValue(movedKey), "unchanged");
  if (baseline.tool.version !== current.tool.version) pair(rewordedKey, "updated");
  for (const i of currentLeft) states.set(i, "new");

  const count = { new: 0, unchanged: 0, updated: 0 };
  const findings = current.findings.map((f, i) => {
    const { baselineState: _previous, ...rest } = f;
    const state = states.get(i);
    if (!state) return rest;
    count[state]++;
    return { ...rest, baselineState: state };
  });

  return {
    ...current,
    findings,
    baseline: {
      path: baselinePath,
      assessmentId: baseline.assessmentId,
      toolVersion: baseline.tool.version,
      createdAt: baseline.createdAt,
      ...count,
      absent: baselineLeft.size,
    },
  };
}
