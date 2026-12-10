import { afterAll, beforeAll, describe, expect, it } from "vitest";
import { cp, mkdtemp, readFile, rm, writeFile } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { findingFingerprint, scanResultSchema, type ScanResult } from "@nivoryn/shared";
import { renderHtml, renderSarif } from "@nivoryn/report-engine";
import { BUILTIN_RULES } from "@nivoryn/rules";
import { runCli } from "../src/cli";
import { applyBaseline } from "../src/baseline";
import {
  applyIgnore,
  globMatch,
  IGNORE_FILE_NAME,
  MAX_IGNORE_BYTES,
  parseIgnoreFile,
  type IgnoreEntry,
  type IgnoreFile,
} from "../src/ignore";
import { ScanError } from "../src/evaluate";

const RISKY = join(__dirname, "../../../tests/fixtures/projects/risky-agency-project");
const GITHUB_TOKEN = "ghp_" + "A1b2C3d4E5f6G7h8I9j0K1l2M3n4O5p6Q7r8";
let tmp: string;

beforeAll(async () => {
  tmp = await mkdtemp(join(tmpdir(), "nivoryn-ignore-"));
});
afterAll(async () => {
  await rm(tmp, { recursive: true, force: true });
});

async function run(args: string[]) {
  let stdout = "";
  let stderr = "";
  const code = await runCli(args, { stdout: (s) => (stdout += s), stderr: (s) => (stderr += s) });
  return { code, stdout, stderr };
}

let counter = 0;
/** A copy of the risky fixture with the given ignore file content (or none). */
async function project(ignore?: unknown): Promise<string> {
  const dir = join(tmp, `p-${++counter}`);
  await cp(RISKY, dir, { recursive: true });
  if (ignore !== undefined)
    await writeFile(
      join(dir, IGNORE_FILE_NAME),
      typeof ignore === "string" ? ignore : JSON.stringify(ignore),
    );
  return dir;
}

const day = (offsetDays: number) => {
  const d = new Date();
  d.setUTCDate(d.getUTCDate() + offsetDays);
  return d.toISOString().slice(0, 10);
};

const entry = (e: Partial<IgnoreEntry>): IgnoreEntry => ({
  rule: "NIV-006",
  file: ".mcp.json",
  node: "browser",
  reason: "Pinned by the deploy script",
  expires: day(30),
  ...e,
});

async function scanJson(dir: string, extra: string[] = []): Promise<ScanResult> {
  const r = await run(["scan", "-p", dir, "--format", "json", ...extra]);
  expect(r.code).toBe(0);
  return JSON.parse(r.stdout) as ScanResult;
}

describe("ignore file: accepting findings", () => {
  it("moves a matching finding to accepted, out of findings, summary and --fail-on", async () => {
    const criticals = ["NIV-001", "NIV-002", "NIV-007"].map((rule) =>
      entry({ rule, file: "**", node: undefined, reason: `Accepted ${rule}` }),
    );
    const dir = await project({ version: 1, entries: criticals });
    const before = await run(["scan", "-p", dir, "--fail-on", "critical", "--no-ignore-file"]);
    expect(before.code).toBe(1);
    const after = await run(["scan", "-p", dir, "--fail-on", "critical", "--no-color"]);
    expect(after.code).toBe(0);
    expect(after.stdout).toContain("Accepted risks");
    expect(after.stdout).toContain("Accepted NIV-001");

    const result = await scanJson(dir);
    expect(scanResultSchema.safeParse(result).success).toBe(true);
    expect(result.findings.some((f) => f.severity === "CRITICAL")).toBe(false);
    expect(result.accepted?.map((f) => f.ruleId).sort()).toEqual(["NIV-001", "NIV-002", "NIV-007"]);
    expect(result.summary.counts.CRITICAL).toBe(0);
    expect(result.ignore).toMatchObject({ path: IGNORE_FILE_NAME, accepted: 3, expired: 0 });
    expect(result.accepted![0]!.acceptance).toMatchObject({ reason: "Accepted NIV-001", entry: 0 });
    // HIGH findings still fail the gate.
    expect((await run(["scan", "-p", dir, "--fail-on", "high"])).code).toBe(1);
  });

  it("matches by file glob, JSON pointer prefix, node name and fingerprint", async () => {
    const base = await scanJson(await project());
    const unpinned = base.findings.find((f) => f.title.includes('"browser" runs an unpinned'))!;
    const file = (entries: IgnoreEntry[]): IgnoreFile => ({ version: 1, entries });
    const now = new Date();
    const ids = (r: ScanResult) => (r.accepted ?? []).map((f) => f.id);

    expect(ids(applyIgnore(base, file([entry({})]), "x", now))).toEqual([unpinned.id]);
    expect(
      ids(
        applyIgnore(
          base,
          file([
            entry({ fingerprint: findingFingerprint(unpinned), file: undefined, node: undefined }),
          ]),
          "x",
          now,
        ),
      ),
    ).toEqual([unpinned.id]);
    // Pointer: an object containing the finding matches; a sibling with a shared prefix does not.
    const allow = applyIgnore(
      base,
      file([
        entry({
          rule: "NIV-005",
          file: ".claude/settings.json",
          node: undefined,
          pointer: "/permissions/allow",
        }),
      ]),
      "x",
      now,
    );
    expect(allow.accepted).toHaveLength(1);
    const partial = applyIgnore(
      base,
      file([
        entry({
          rule: "NIV-005",
          file: ".claude/settings.json",
          node: undefined,
          pointer: "/permissions/allo",
        }),
      ]),
      "x",
      now,
    );
    expect(partial.accepted).toHaveLength(0);
    // The rule must match too.
    expect(applyIgnore(base, file([entry({ rule: "NIV-001" })]), "x", now).accepted).toHaveLength(
      0,
    );
    // Glob "*" stays in one directory.
    expect(
      applyIgnore(base, file([entry({ rule: "NIV-001", file: "*", node: undefined })]), "x", now)
        .accepted,
    ).toHaveLength(0);
    expect(
      applyIgnore(
        base,
        file([entry({ rule: "NIV-001", file: "**/*.local.json", node: undefined })]),
        "x",
        now,
      ).accepted,
    ).toHaveLength(1);
  });

  it("an empty ignore file changes nothing but the ignore summary", async () => {
    const base = await scanJson(await project());
    const out = applyIgnore(base, { version: 1, entries: [] }, "x");
    expect(out.findings).toEqual(base.findings);
    expect(out.summary).toEqual(base.summary);
    expect(out.accepted).toEqual([]);
  });

  it("keeps the baseline state of an accepted finding", async () => {
    const base = await scanJson(await project());
    const compared = applyBaseline(base, base, "b.json");
    const out = applyIgnore(compared, { version: 1, entries: [entry({})] }, "x");
    expect(out.accepted![0]!.baselineState).toBe("unchanged");
  });
});

describe("ignore file: expiry", () => {
  const file: IgnoreFile = { version: 1, entries: [entry({ expires: "2027-01-31" })] };
  let base: ScanResult;
  beforeAll(async () => {
    base = await scanJson(await project());
  });

  it("applies through the expiry day in UTC and stops the next UTC day", () => {
    const at = (iso: string) => applyIgnore(base, file, "x", new Date(iso));
    expect(at("2027-01-31T00:00:00Z").accepted).toHaveLength(1);
    expect(at("2027-01-31T23:59:59.999Z").accepted).toHaveLength(1);
    // 01:00 on 1 February in UTC+2 is still 31 January in UTC.
    expect(at("2027-02-01T01:00:00+02:00").accepted).toHaveLength(1);
    const expired = at("2027-02-01T00:00:00Z");
    expect(expired.accepted).toHaveLength(0);
    expect(expired.findings.some((f) => f.title.includes('"browser" runs an unpinned'))).toBe(true);
    expect(expired.ignore).toMatchObject({ expired: 1, stale: 0 });
    expect(expired.ignore!.warnings[0]).toMatch(
      /^entries\[0\] \(NIV-006\) expired on 2027-01-31.*1 finding is reported again/,
    );
    // 23:30 on 31 January in UTC-5 is already 1 February in UTC.
    expect(at("2027-01-31T23:30:00-05:00").accepted).toHaveLength(0);
  });

  it("does not depend on the machine's time zone", () => {
    const tz = process.env.TZ;
    try {
      for (const zone of ["Pacific/Kiritimati", "Pacific/Pago_Pago", "UTC"]) {
        process.env.TZ = zone;
        expect(
          applyIgnore(base, file, "x", new Date("2027-01-31T23:00:00Z")).accepted,
        ).toHaveLength(1);
        expect(
          applyIgnore(base, file, "x", new Date("2027-02-01T00:00:00Z")).accepted,
        ).toHaveLength(0);
      }
    } finally {
      if (tz === undefined) delete process.env.TZ;
      else process.env.TZ = tz;
    }
  });

  it("an expired entry fails the gate again, with a warning on stderr", async () => {
    const dir = await project({
      version: 1,
      entries: [entry({ rule: "NIV-001", file: "**", node: undefined, expires: day(-1) })],
    });
    const r = await run(["scan", "-p", dir, "--format", "json", "--fail-on", "critical"]);
    expect(r.code).toBe(1);
    expect(r.stderr).toContain("expired on");
    expect(JSON.parse(r.stdout).accepted).toEqual([]);
  });

  it("warns about stale entries and expiries more than a year ahead", () => {
    const out = applyIgnore(
      base,
      {
        version: 1,
        entries: [
          entry({ rule: "NIV-009", file: "nope.json", node: undefined }),
          entry({ expires: "2029-01-01" }),
        ],
      },
      "x",
      new Date("2026-12-10T12:00:00Z"),
    );
    expect(out.ignore).toMatchObject({ stale: 1, expired: 0, accepted: 1 });
    expect(out.ignore!.warnings).toEqual([
      expect.stringMatching(/^entries\[0\] \(NIV-009\) matches no finding/),
      expect.stringMatching(/^entries\[1\] \(NIV-006\) expires on 2029-01-01, more than a year/),
    ]);
    // Exactly a year ahead is fine.
    const ok = applyIgnore(
      base,
      { version: 1, entries: [entry({ expires: "2027-12-10" })] },
      "x",
      new Date("2026-12-10T12:00:00Z"),
    );
    expect(ok.ignore!.warnings).toEqual([]);
  });
});

describe("ignore file: validation", () => {
  const SECRET_VALUE = "SuperSecretValue123";
  const bad = async (content: unknown) => {
    const dir = await project(content);
    return run(["scan", "-p", dir]);
  };

  it.each([
    [
      "missing reason",
      { version: 1, entries: [{ rule: "NIV-006", file: "x", expires: "2027-01-01" }] },
      /entries\[0\]\.reason/,
    ],
    [
      "missing expires",
      { version: 1, entries: [{ rule: "NIV-006", file: "x", reason: "r" }] },
      /entries\[0\]\.expires/,
    ],
    [
      "blank reason",
      {
        version: 1,
        entries: [{ rule: "NIV-006", file: "x", reason: " \u001b[0m\t", expires: "2027-01-01" }],
      },
      /entries\[0\]\.reason/,
    ],
    [
      "impossible date",
      { version: 1, entries: [{ rule: "NIV-006", file: "x", reason: "r", expires: "2027-02-30" }] },
      /not a real date/,
    ],
    [
      "date with time",
      {
        version: 1,
        entries: [{ rule: "NIV-006", file: "x", reason: "r", expires: "2027-02-01T00:00" }],
      },
      /entries\[0\]\.expires/,
    ],
    [
      "NIV-000",
      { version: 1, entries: [{ rule: "NIV-000", file: "x", reason: "r", expires: "2027-01-01" }] },
      /cannot be accepted/,
    ],
    [
      "no location",
      { version: 1, entries: [{ rule: "NIV-006", reason: "r", expires: "2027-01-01" }] },
      /needs a "file"/,
    ],
    [
      "bad rule id",
      {
        version: 1,
        entries: [{ rule: SECRET_VALUE, file: "x", reason: "r", expires: "2027-01-01" }],
      },
      /entries\[0\]\.rule/,
    ],
    [
      "unknown key",
      {
        version: 1,
        entries: [
          { rule: "NIV-006", file: "x", reason: "r", expires: "2027-01-01", [SECRET_VALUE]: 1 },
        ],
      },
      /entries\[0\]/,
    ],
    ["wrong version", { version: 2, entries: [] }, /version/],
    ["not an object", [1, 2], /top level/],
  ])(
    "rejects %s with exit 2, naming the place but not the value",
    async (_name, content, message) => {
      const r = await bad(content);
      expect(r.code).toBe(2);
      expect(r.stderr).toMatch(message);
      expect(r.stderr).not.toContain(SECRET_VALUE);
      expect(r.stdout).toBe("");
    },
  );

  it("rejects __proto__ keys without polluting prototypes", async () => {
    for (const text of [
      `{"version":1,"entries":[],"__proto__":{"polluted":true}}`,
      `{"version":1,"entries":[{"rule":"NIV-006","file":"x","reason":"r","expires":"2027-01-01","__proto__":{"polluted":true}}]}`,
      `{"version":1,"entries":[{"__proto__":{"rule":"NIV-006","file":"x","reason":"r","expires":"2027-01-01"}}]}`,
    ]) {
      const r = await bad(text);
      expect(r.code).toBe(2);
      expect(r.stderr).toContain("not a valid ignore file");
    }
    expect(({} as Record<string, unknown>).polluted).toBeUndefined();
  });

  it("rejects a huge, deeply nested, binary or UTF-16 file without echoing it", async () => {
    const huge = await bad(`{"version":1,"entries":[],"x":"${"A".repeat(MAX_IGNORE_BYTES)}"}`);
    expect(huge.code).toBe(2);
    expect(huge.stderr).toMatch(/larger than 1 MB/);
    expect(huge.stderr.length).toBeLessThan(500);

    const deep = await bad("[".repeat(200_000));
    expect(deep.code).toBe(2);
    expect(deep.stderr).toMatch(/nested too deeply/);

    const garbage = await bad(`{"version":1, ${SECRET_VALUE} \u001b[2J`);
    expect(garbage.code).toBe(2);
    expect(garbage.stderr).toMatch(/not valid JSON/);
    expect(garbage.stderr).not.toContain(SECRET_VALUE);

    const dir = await project();
    await writeFile(join(dir, IGNORE_FILE_NAME), Buffer.from("\uFEFF{}", "utf16le"));
    const utf16 = await run(["scan", "-p", dir]);
    expect(utf16.code).toBe(2);
    expect(utf16.stderr).toMatch(/UTF-16/);
  });

  it("a missing --ignore-file is an error; a missing auto-found file is not; --no-ignore-file skips it", async () => {
    const dir = await project({ version: 1, entries: [entry({})] });
    expect((await run(["scan", "-p", dir, "--ignore-file", join(dir, "none.json")])).code).toBe(2);
    expect((await run(["scan", "-p", await project()])).code).toBe(0);
    const skipped = await scanJson(dir, ["--no-ignore-file"]);
    expect(skipped.accepted).toBeUndefined();
    expect(skipped.ignore).toBeUndefined();
    const elsewhere = join(tmp, "elsewhere.json");
    await writeFile(elsewhere, JSON.stringify({ version: 1, entries: [entry({})] }));
    const explicit = await scanJson(await project(), ["--ignore-file", elsewhere]);
    expect(explicit.ignore?.path).toBe(elsewhere);
    expect(explicit.accepted).toHaveLength(1);
  });

  it("parseIgnoreFile throws ScanError", () => {
    expect(() => parseIgnoreFile({ version: 1, entries: [{}] }, "f")).toThrow(ScanError);
  });
});

describe("ignore file: hostile text in reports", () => {
  const ESC = "\u001b";
  const hostile = entry({
    reason: `<img src=x onerror=alert(1)></td><script>alert(2)</script> ${ESC}[2J${ESC}]0;pwned\u0007 token ${GITHUB_TOKEN} \u202Eevil`,
    acceptedBy: `"><b>Mallory</b>${ESC}[31m`,
  });

  it("strips escape codes and bidi controls, redacts secrets, escapes HTML", async () => {
    const dir = await project({ version: 1, entries: [hostile] });
    const term = await run(["scan", "-p", dir, "--no-color"]);
    expect(term.code).toBe(0);
    expect(term.stdout).not.toContain(ESC);
    expect(term.stdout).not.toContain("\u202E");
    expect(term.stdout).not.toContain(GITHUB_TOKEN);
    expect(term.stdout).toContain("Accepted until");

    const result = await scanJson(dir);
    const json = JSON.stringify(result);
    expect(json).not.toContain(GITHUB_TOKEN);
    expect(json).not.toContain("\\u001b");
    const a = result.accepted![0]!.acceptance!;
    expect(a.reason).toContain("<script>"); // kept as text, escaped by each renderer

    const html = renderHtml(result);
    expect(html).toContain('id="accepted"');
    expect(html).not.toContain("<script>");
    expect(html).not.toContain("<img");
    expect(html).not.toContain("<b>Mallory");
    expect(html).toContain("&lt;script&gt;alert(2)&lt;/script&gt;");

    const sarif = JSON.parse(
      renderSarif(
        result,
        BUILTIN_RULES.map((r) => r.meta),
      ),
    );
    const suppressed = sarif.runs[0].results.filter(
      (r: { suppressions?: unknown }) => r.suppressions,
    );
    expect(suppressed).toHaveLength(1);
    expect(suppressed[0].suppressions[0]).toMatchObject({ kind: "external", status: "accepted" });
    expect(suppressed[0].suppressions[0].justification).toContain(`expires ${hostile.expires}`);
    expect(JSON.stringify(sarif)).not.toContain(GITHUB_TOKEN);
  });

  it("glob matching is linear on hostile patterns", () => {
    const path = "a/".repeat(2000) + "b";
    const pattern = "*a".repeat(250) + "**c";
    const t = Date.now();
    expect(globMatch(pattern, path)).toBe(false);
    expect(globMatch("**/b", path)).toBe(true);
    expect(Date.now() - t).toBeLessThan(2000);
    expect(globMatch(".claude/?ettings.json", ".claude/settings.json")).toBe(true);
    expect(globMatch(".claude/*.json", ".claude/agents/x.json")).toBe(false);
    expect(globMatch("**/x.json", "x.json")).toBe(true);
    expect(globMatch("./.mcp.json", ".mcp.json")).toBe(true);
  });
});

describe("nivoryn report with accepted risks", () => {
  it("round-trips a saved scan and keeps old scans valid", async () => {
    const dir = await project({ version: 1, entries: [entry({})] });
    const saved = join(tmp, "saved.json");
    expect((await run(["scan", "-p", dir, "--format", "json", "-o", saved])).code).toBe(0);
    const html = join(tmp, "saved.html");
    expect((await run(["report", "-s", saved, "-o", html])).code).toBe(0);
    expect(await readFile(html, "utf8")).toContain("Pinned by the deploy script");

    // A scan from before this feature (no accepted, no ignore) still reports.
    const old = JSON.parse(await readFile(saved, "utf8")) as ScanResult;
    delete old.accepted;
    delete old.ignore;
    const oldPath = join(tmp, "old.json");
    await writeFile(oldPath, JSON.stringify(old));
    const r = await run(["report", "-s", oldPath, "-f", "json"]);
    expect(r.code).toBe(0);
    expect(JSON.parse(r.stdout).accepted).toBeUndefined();
  });

  it("review annotations may reference an accepted finding", async () => {
    const dir = await project({ version: 1, entries: [entry({})] });
    const saved = join(tmp, "saved-review.json");
    await run(["scan", "-p", dir, "--format", "json", "-o", saved]);
    const id = (JSON.parse(await readFile(saved, "utf8")) as ScanResult).accepted![0]!.id;
    const review = join(tmp, "review.json");
    await writeFile(review, JSON.stringify({ findings: { [id]: { note: "ok" } } }));
    expect((await run(["report", "-s", saved, "-r", review, "-f", "json"])).code).toBe(0);
  });
});

describe("nivoryn ignore add", () => {
  it("creates the file, appends entries, and the scan uses them", async () => {
    const dir = await project();
    const add = (args: string[]) =>
      run(["ignore", "add", ...args, "-p", dir, "--reason", "Reviewed", "--expires", day(60)]);
    const first = await add([
      "6",
      "--file",
      ".mcp.json",
      "--node",
      "browser",
      "--accepted-by",
      "Jane",
    ]);
    expect(first.code).toBe(0);
    expect(first.stdout).toContain("entries[0] (NIV-006");
    const second = await add(["NIV-001", "--file", ".claude/settings.local.json"]);
    expect(second.code).toBe(0);
    const file = JSON.parse(await readFile(join(dir, IGNORE_FILE_NAME), "utf8")) as IgnoreFile;
    expect(file.entries.map((e) => e.rule)).toEqual(["NIV-006", "NIV-001"]);
    expect(file.entries[0]!.acceptedBy).toBe("Jane");
    const result = await scanJson(dir);
    expect(result.accepted?.map((f) => f.ruleId)).toEqual(["NIV-001", "NIV-006"]);
  });

  it("refuses past or invalid dates, unknown rules and missing locations", async () => {
    const dir = await project();
    const base = ["ignore", "add", "NIV-006", "-p", dir, "--file", ".mcp.json", "--reason", "r"];
    expect((await run([...base, "--expires", day(-1)])).stderr).toMatch(/in the past/);
    expect((await run([...base, "--expires", "2027-13-01"])).code).toBe(2);
    expect((await run([...base, "--expires", "soon"])).code).toBe(2);
    const far = await run([...base, "--expires", day(800)]);
    expect(far.code).toBe(0);
    expect(far.stderr).toMatch(/more than a year/);
    expect(
      (
        await run([
          "ignore",
          "add",
          "NIV-999",
          "-p",
          dir,
          "--file",
          "x",
          "--reason",
          "r",
          "--expires",
          day(1),
        ])
      ).code,
    ).toBe(2);
    expect(
      (await run(["ignore", "add", "NIV-006", "-p", dir, "--reason", "r", "--expires", day(1)]))
        .stderr,
    ).toMatch(/needs a "file"/);
    expect(
      (await run(["ignore", "add", "NIV-006", "-p", dir, "--file", "x", "--expires", day(1)])).code,
    ).toBe(2);
  });
});
