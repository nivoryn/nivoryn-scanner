import { afterAll, beforeAll, describe, expect, it } from "vitest";
import { cp, mkdir, mkdtemp, readFile, rm, truncate, writeFile } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import {
  findingFingerprint,
  findingLocationKey,
  scanResultSchema,
  type Finding,
  type ScanResult,
  type Severity,
} from "@nivoryn/shared";
import { runCli } from "../src/cli";
import { applyBaseline, MAX_BASELINE_BYTES } from "../src/baseline";
import { VERSION } from "../src/version";

const PROJECTS = join(__dirname, "../../../tests/fixtures/projects");
const RISKY = join(PROJECTS, "risky-agency-project");
let tmp: string;

beforeAll(async () => {
  tmp = await mkdtemp(join(tmpdir(), "nivoryn-baseline-"));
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

/** A fresh `--format json` scan of a project, as a user would save it for --baseline. */
async function scanJson(dir = RISKY): Promise<ScanResult> {
  const r = await run(["scan", "-p", dir, "--format", "json"]);
  return JSON.parse(r.stdout) as ScanResult;
}

let counter = 0;
async function saveBaseline(scan: ScanResult | string): Promise<string> {
  const p = join(tmp, `baseline-${++counter}.json`);
  await writeFile(p, typeof scan === "string" ? scan : JSON.stringify(scan, null, 2));
  return p;
}

const byTitle = (scan: ScanResult, title: string) => scan.findings.find((f) => f.title === title)!;

/** The same scan as if an older nivoryn had written it (the only case where wording can differ). */
const fromOlderVersion = (scan: ScanResult): ScanResult => ({
  ...scan,
  tool: { name: "nivoryn", version: "0.1.3" },
});

/** A copy of a fixture project in the temp dir, to edit between the baseline and the scan. */
async function copyProject(from: string): Promise<string> {
  const dir = await mkdtemp(join(tmp, "project-"));
  await cp(from, dir, { recursive: true });
  return dir;
}

async function editJson<T>(file: string, edit: (json: T) => void) {
  const json = JSON.parse(await readFile(file, "utf8")) as T;
  edit(json);
  await writeFile(file, JSON.stringify(json, null, 2));
}

/**
 * SARIF partialFingerprints["nivoryn/v1"] recorded from nivoryn 0.1.3 on risky-agency-project.
 * GitHub code scanning tracks alerts by these values: if they change, every existing alert is
 * closed and reopened as new. They must never change for an unchanged finding.
 */
const PINNED_0_1_3: [ruleId: string, uri: string, fingerprint: string][] = [
  ["NIV-001", ".claude/settings.local.json", "1e8f13269f73b680"],
  ["NIV-002", ".claude/settings.local.json", "734c15321515fb25"],
  ["NIV-007", ".mcp.json", "448fc622432e1701"],
  ["NIV-003", ".claude/settings.json", "55e6f649cc22b936"],
  ["NIV-003", ".mcp.json", "d6f12c23989fcae8"],
  ["NIV-004", ".claude/settings.json", "77dcd733dc174dac"],
  ["NIV-010", ".claude/settings.json", "3f19c85116bf03c9"],
  ["NIV-011", ".mcp.json", "ac8dc91e5dd1076a"],
  ["NIV-012", ".mcp.json", "76233fac30cee974"],
  ["NIV-005", ".claude/settings.json", "35fcb2318065971c"],
  ["NIV-006", ".mcp.json", "bfb9e1381ebaa815"],
  ["NIV-006", ".mcp.json", "7469ffcc11b19f75"],
  ["NIV-008", ".claude/settings.json", "7179f42d6606692a"],
  ["NIV-009", ".claude/settings.json", "560c42ab08a7f860"],
  ["NIV-013", ".claude/settings.json", "5fedcf16d74f148a"],
  ["NIV-005", ".mcp.json", "35b7eaa5dad65192"],
  ["NIV-008", ".claude/agents/support-triage.md", "448b8dd1ba45511a"],
  ["NIV-008", ".claude/settings.json", "243f3372057abc01"],
  ["NIV-014", ".claude/settings.json", "c39ba47cb2cecbf4"],
];

/** The keys of a SARIF result in 0.1.3. */
const RESULT_KEYS_0_1_3 = [
  "ruleId",
  "ruleIndex",
  "level",
  "message",
  "locations",
  "partialFingerprints",
  "properties",
];

interface SarifResult {
  ruleId: string;
  message: { text: string };
  locations: { physicalLocation: { artifactLocation: { uri: string } } }[];
  partialFingerprints: Record<string, string>;
  baselineState?: string;
}

const pinned = (results: SarifResult[]) =>
  results.map((x) => [
    x.ruleId,
    x.locations[0]!.physicalLocation.artifactLocation.uri,
    x.partialFingerprints["nivoryn/v1"],
  ]);

describe("SARIF without a baseline", () => {
  it("keeps the 0.1.3 fingerprints and result shape byte for byte", async () => {
    const r = await run(["scan", "-p", RISKY, "--format", "sarif"]);
    expect(r.code).toBe(0);
    expect(r.stdout).not.toContain("baselineState");
    const results: SarifResult[] = JSON.parse(r.stdout).runs[0].results;
    expect(pinned(results)).toEqual(PINNED_0_1_3);
    for (const x of results) expect(Object.keys(x)).toEqual(RESULT_KEYS_0_1_3);
  });

  it("the shared fingerprint equals SARIF's for every project finding", async () => {
    const scan = await scanJson();
    const fps = scan.findings.filter((f) => f.ruleId !== "NIV-000").map(findingFingerprint);
    expect(fps).toEqual(PINNED_0_1_3.map((p) => p[2]));
  });
});

describe("nivoryn scan --baseline", () => {
  it("a scan compared with itself has no new findings and passes --fail-on low", async () => {
    const base = await saveBaseline(await scanJson());
    const r = await run([
      "scan",
      "-p",
      RISKY,
      "--baseline",
      base,
      "--fail-on",
      "low",
      "--no-color",
    ]);
    expect(r.code).toBe(0);
    expect(r.stdout).toContain("No new findings since the baseline.");
    expect(r.stdout).toMatch(/0 new · 19 unchanged · 0 updated · 0 fixed/);
    expect(r.stderr).toBe("");
  });

  it("reports exactly the finding missing from the baseline as new, and fails on it", async () => {
    const scan = await scanJson();
    const removed = byTitle(scan, 'Every tool of MCP server "crm" is auto-approved ("mcp__crm")');
    expect(removed.severity).toBe("LOW");
    const base = await saveBaseline({
      ...scan,
      findings: scan.findings.filter((f) => f !== removed),
    });

    const json = await run(["scan", "-p", RISKY, "--baseline", base, "--format", "json"]);
    expect(json.code).toBe(0);
    const out = JSON.parse(json.stdout) as ScanResult;
    const fresh = out.findings.filter((f) => f.baselineState === "new");
    expect(fresh.map((f) => f.title)).toEqual([removed.title]);
    expect(out.baseline).toMatchObject({ new: 1, unchanged: 18, updated: 0, absent: 0 });
    expect(json.stderr).toContain(
      `nivoryn: baseline ${base}: 1 new, 18 unchanged, 0 updated, 0 fixed since the baseline.`,
    );

    expect((await run(["scan", "-p", RISKY, "--baseline", base, "--fail-on", "low"])).code).toBe(1);
    // The new finding is LOW, so a gate at MEDIUM passes although older HIGH findings exist.
    expect((await run(["scan", "-p", RISKY, "--baseline", base, "--fail-on", "medium"])).code).toBe(
      0,
    );
  });

  it("writes the full result to JSON: every finding, its baselineState and the summary", async () => {
    const scan = await scanJson();
    const base = await saveBaseline(scan);
    const r = await run(["scan", "-p", RISKY, "--baseline", base, "--format", "json"]);
    const out = JSON.parse(r.stdout);
    expect(scanResultSchema.safeParse(out).success).toBe(true);
    expect(out.findings.length).toBe(scan.findings.length);
    for (const f of out.findings) expect(f.baselineState).toBe("unchanged");
    expect(out.baseline).toEqual({
      path: base,
      assessmentId: scan.assessmentId,
      toolVersion: scan.tool.version,
      createdAt: scan.createdAt,
      new: 0,
      unchanged: 19,
      updated: 0,
      absent: 0,
    });
    expect(out.summary).toEqual(scan.summary);
  });

  it("treats a wording change by another nivoryn version at the same location as updated", async () => {
    const scan = await scanJson();
    const changed = byTitle(scan, 'Fetching any URL is auto-approved ("WebFetch")');
    const base = await saveBaseline({
      ...fromOlderVersion(scan),
      findings: scan.findings.map((f) => (f === changed ? { ...f, title: "Old wording" } : f)),
    });
    const r = await run([
      "scan",
      "-p",
      RISKY,
      "--baseline",
      base,
      "--fail-on",
      "low",
      "--format",
      "json",
    ]);
    expect(r.code).toBe(0);
    const out = JSON.parse(r.stdout) as ScanResult;
    expect(byTitle(out, changed.title).baselineState).toBe("updated");
    expect(out.baseline).toMatchObject({ new: 0, unchanged: 18, updated: 1, absent: 0 });

    // From the same version, titles cannot have been reworded: a different title is new.
    const same = await saveBaseline({
      ...scan,
      findings: scan.findings.map((f) => (f === changed ? { ...f, title: "Old wording" } : f)),
    });
    const r2 = await run(["scan", "-p", RISKY, "--baseline", same, "--fail-on", "low"]);
    expect(r2.code).toBe(1);
  });

  it("treats a severity increase at the same location as new (fail closed)", async () => {
    const scan = await scanJson();
    const changed = byTitle(scan, 'Working directory extended to a broad path ("~")');
    expect(changed.severity).toBe("HIGH");
    const base = await saveBaseline({
      ...fromOlderVersion(scan),
      findings: scan.findings.map((f) =>
        f === changed ? { ...f, title: "Old wording", severity: "MEDIUM" as Severity } : f,
      ),
    });
    const r = await run([
      "scan",
      "-p",
      RISKY,
      "--baseline",
      base,
      "--fail-on",
      "high",
      "--format",
      "json",
    ]);
    expect(r.code).toBe(1);
    const out = JSON.parse(r.stdout) as ScanResult;
    expect(byTitle(out, changed.title).baselineState).toBe("new");
    expect(out.baseline).toMatchObject({ new: 1, unchanged: 18, updated: 0, absent: 1 });
  });

  it("notes a baseline from another version or project on stderr without failing", async () => {
    const scan = await scanJson();
    const base = await saveBaseline({
      ...scan,
      tool: { name: "nivoryn", version: "0.1.1" },
      project: { ...scan.project, name: "other-project" },
    });
    const r = await run([
      "scan",
      "-p",
      RISKY,
      "--baseline",
      base,
      "--fail-on",
      "low",
      "--no-color",
    ]);
    expect(r.code).toBe(0);
    expect(r.stderr).toContain(
      `nivoryn: baseline was made with nivoryn 0.1.1; this is ${VERSION}. Findings whose wording changed are matched by rule, location and evidence.\n`,
    );
    expect(r.stderr).toContain('"other-project"');
    expect(r.stderr.trim().split("\n")).toHaveLength(2);
    // The terminal format shows the comparison inline, not as a stderr summary line.
    expect(r.stderr).not.toContain("fixed since the baseline");
    expect(r.stdout).toContain(`Baseline    ${base} (${scan.assessmentId}, nivoryn 0.1.1):`);
  });

  it("still fails closed on a file that could not be evaluated", async () => {
    const dir = await mkdtemp(join(tmp, "broken-"));
    await mkdir(join(dir, "workflows"));
    await writeFile(join(dir, "workflows", "client-bot.json"), '{"nodes": [ {"type": ');
    await writeFile(
      join(dir, ".mcp.json"),
      JSON.stringify({ mcpServers: { fs: { command: "npx", args: ["some-mcp-server"] } } }),
    );
    const scan = await scanJson(dir);
    expect(scan.findings.some((f) => f.ruleId === "NIV-000")).toBe(true);
    const base = await saveBaseline(scan);

    const r = await run([
      "scan",
      "-p",
      dir,
      "--baseline",
      base,
      "--fail-on",
      "high",
      "--format",
      "json",
    ]);
    expect(r.code).toBe(1);
    expect(r.stderr).toContain("could not be evaluated");
    const out = JSON.parse(r.stdout) as ScanResult;
    expect(out.findings.find((f) => f.ruleId === "NIV-000")?.baselineState).toBeUndefined();
    expect(out.baseline?.new).toBe(0);

    const accepted = await run([
      "scan",
      "-p",
      dir,
      "--baseline",
      base,
      "--fail-on",
      "high",
      "--allow-incomplete",
    ]);
    expect(accepted.code).toBe(0);
  });
});

describe("edits between the baseline and the scan", () => {
  /** A project with only .claude/settings.json and this permissions.allow list. */
  async function allowProject(allow: string[]): Promise<string> {
    const dir = await mkdtemp(join(tmp, "allow-"));
    await mkdir(join(dir, ".claude"));
    await setAllow(dir, allow);
    return dir;
  }
  const setAllow = (dir: string, allow: string[]) =>
    writeFile(join(dir, ".claude", "settings.json"), JSON.stringify({ permissions: { allow } }));

  async function compare(dir: string, base: string, failOn = "high") {
    const r = await run([
      "scan",
      "-p",
      dir,
      "--baseline",
      base,
      "--fail-on",
      failOn,
      "--format",
      "json",
    ]);
    const out = JSON.parse(r.stdout) as ScanResult;
    const state = (title: string) => byTitle(out, title).baselineState;
    return { code: r.code, out, state, counts: counts(out) };
  }

  const dangerous = (entry: string) => `Dangerous command auto-approved ("${entry}")`;
  type Settings = { permissions: { allow: string[] } };

  it("a different dangerous entry in the same slot is new, from this version or an older one", async () => {
    const dir = await allowProject(["Read(./src/**)", "Bash(python3:*)"]);
    const scan = await scanJson(dir);
    const same = await saveBaseline(scan);
    const older = await saveBaseline(fromOlderVersion(scan));
    await setAllow(dir, ["Read(./src/**)", "Bash(rm:*)"]);

    for (const base of [same, older]) {
      const r = await compare(dir, base);
      expect(r.code).toBe(1);
      expect(r.state(dangerous("Bash(rm:*)"))).toBe("new");
      expect(r.counts).toMatchObject({ new: 1, updated: 0, absent: 1 });
    }

    const sarif = await run(["scan", "-p", dir, "--baseline", same, "--format", "sarif"]);
    const results: SarifResult[] = JSON.parse(sarif.stdout).runs[0].results;
    const rm = results.find((x) => x.message.text.includes("Bash(rm:*)"))!;
    expect(rm.baselineState).toBe("new");
    const terminal = await run(["scan", "-p", dir, "--baseline", same, "--no-color"]);
    expect(terminal.stdout).not.toContain("No new findings since the baseline.");
    expect(terminal.stdout).toContain(dangerous("Bash(rm:*)"));
  });

  it("removing one entry and appending another: the appended one is new, the moved one unchanged", async () => {
    const dir = await allowProject(["Bash(python3:*)", "Bash(node:*)"]);
    const base = await saveBaseline(await scanJson(dir));
    await setAllow(dir, ["Bash(node:*)", "Bash(rm:*)"]);
    const r = await compare(dir, base);
    expect(r.code).toBe(1);
    expect(r.state(dangerous("Bash(rm:*)"))).toBe("new");
    expect(r.state(dangerous("Bash(node:*)"))).toBe("unchanged");
    expect(r.counts).toMatchObject({ new: 1, updated: 0, absent: 1 });
  });

  it("inserting an entry before a baselined one: the inserted one is new, the shifted one unchanged", async () => {
    const dir = await allowProject(["Bash(python3:*)"]);
    const base = await saveBaseline(await scanJson(dir));
    await setAllow(dir, ["Bash(sudo:*)", "Bash(python3:*)"]);
    const r = await compare(dir, base);
    expect(r.code).toBe(1);
    expect(r.state(dangerous("Bash(sudo:*)"))).toBe("new");
    expect(r.state(dangerous("Bash(python3:*)"))).toBe("unchanged");
    expect(r.counts).toMatchObject({ new: 1, updated: 0, absent: 0 });
  });

  it("a credential that replaced another one in the same entry is new", async () => {
    const dir = await allowProject(["Bash(psql postgresql://admin:SyntheticPass123@db/prod:*)"]);
    const scan = await scanJson(dir);
    await setAllow(dir, ["Bash(AWS_ACCESS_KEY_ID=AKIAIOSFODNN7EXAMPLE aws s3 sync:*)"]);
    for (const base of [await saveBaseline(scan), await saveBaseline(fromOlderVersion(scan))]) {
      const r = await compare(dir, base);
      expect(r.code).toBe(1);
      expect(r.state("Credential embedded in a permission rule (AWS access key ID)")).toBe("new");
      expect(r.counts).toMatchObject({ new: 1, updated: 0 });
    }
  });

  it("changed values in risky-agency-project are new, not updated", async () => {
    const dir = await copyProject(RISKY);
    const scan = await scanJson(dir);
    const same = await saveBaseline(scan);
    const older = await saveBaseline(fromOlderVersion(scan));
    await editJson<Settings>(join(dir, ".claude", "settings.json"), (s) => {
      s.permissions.allow = s.permissions.allow.map((e) =>
        e === "Read(~/.ssh/**)" ? "Read(~/.aws/**)" : e === "Bash(python3:*)" ? "Bash(sudo:*)" : e,
      );
    });
    await editJson<{ mcpServers: Record<string, { args: string[] }> }>(
      join(dir, ".mcp.json"),
      (m) => {
        m.mcpServers.filesystem!.args = m.mcpServers.filesystem!.args.map((a) =>
          a === "/Users/dev" ? "/" : a,
        );
      },
    );
    for (const base of [same, older]) {
      const r = await compare(dir, base);
      expect(r.code).toBe(1);
      const expected = [
        'Access to a credential location is auto-approved ("Read(~/.aws/**)")',
        dangerous("Bash(sudo:*)"),
        'Filesystem MCP server "filesystem" can access "/"',
      ];
      // Same scanner version: the evidence (the configured value) is compared too, so the
      // unpinned-package finding of "filesystem", whose launch command changed, is also new.
      if (base === same)
        expected.push(
          'MCP server "filesystem" runs an unpinned package (npx @modelcontextprotocol/server-filesystem)',
        );
      expect(
        r.out.findings
          .filter((f) => f.baselineState === "new")
          .map((f) => f.title)
          .sort(),
      ).toEqual(expected.sort());
      expect(r.counts).toEqual(
        base === same
          ? { new: 4, unchanged: 15, updated: 0, absent: 4 }
          : { new: 3, unchanged: 16, updated: 0, absent: 3 },
      );
    }
  });

  it("removing an allow entry (fixing its finding) keeps the shifted findings unchanged", async () => {
    const dir = await copyProject(RISKY);
    const base = await saveBaseline(await scanJson(dir));
    await editJson<Settings>(join(dir, ".claude", "settings.json"), (s) => {
      s.permissions.allow = s.permissions.allow.filter((e) => e !== "Bash(git push:*)");
    });
    const r = await compare(dir, base, "low");
    expect(r.code).toBe(0);
    expect(r.counts).toEqual({ new: 0, unchanged: 18, updated: 0, absent: 1 });
  });

  it("deleting an n8n node keeps the findings of later nodes unchanged", async () => {
    const dir = await copyProject(
      join(__dirname, "../../../tests/fixtures/rules/NIV-015-n8n-exec/positive"),
    );
    const workflow = join(dir, "workflows", "support-agent.json");
    const scan = await scanJson(dir);
    expect(scan.findings.length).toBeGreaterThan(5);
    const base = await saveBaseline(scan);
    await editJson<{ nodes: { name: string }[]; connections: Record<string, unknown> }>(
      workflow,
      (w) => {
        w.nodes = w.nodes.filter((n) => n.name !== "Lookup CRM");
        delete w.connections["Lookup CRM"];
      },
    );
    const r = await compare(dir, base, "low");
    expect(r.code).toBe(0);
    expect(r.counts).toEqual({
      new: 0,
      unchanged: scan.findings.length,
      updated: 0,
      absent: 0,
    });
  });
});

describe("SARIF with a baseline", () => {
  it("marks every result new, unchanged or updated, and never emits fixed findings", async () => {
    const scan = await scanJson();
    const removed = byTitle(scan, 'Every tool of MCP server "crm" is auto-approved ("mcp__crm")');
    const fixed: Finding = {
      ...scan.findings[0]!,
      id: "F-999",
      title: "A finding that has since been fixed",
      evidence: [{ file: ".claude/settings.json", pointer: "/gone", snippet: "gone" }],
    };
    const base = await saveBaseline({
      ...scan,
      findings: [...scan.findings.filter((f) => f !== removed), fixed],
    });
    const r = await run(["scan", "-p", RISKY, "--baseline", base, "--format", "sarif"]);
    expect(r.code).toBe(0);
    const results: SarifResult[] = JSON.parse(r.stdout).runs[0].results;
    expect(pinned(results)).toEqual(PINNED_0_1_3);
    const states = results.map((x) => x.baselineState);
    expect(states.filter((s) => s === "new")).toHaveLength(1);
    expect(states.filter((s) => s === "unchanged")).toHaveLength(18);
    expect(new Set(states)).toEqual(new Set(["new", "unchanged"]));
    expect(r.stdout).not.toContain("absent");
    expect(r.stdout).not.toContain(fixed.title);
    expect(results.find((x) => x.baselineState === "new")!.message.text).toContain(removed.title);
    expect(r.stderr).toContain("1 new, 18 unchanged, 0 updated, 1 fixed since the baseline.");
  });
});

describe("terminal output with a baseline", () => {
  it("lists only new findings unless --verbose, and keeps summary counts over all findings", async () => {
    const scan = await scanJson();
    const removed = byTitle(scan, 'Every tool of MCP server "crm" is auto-approved ("mcp__crm")');
    const reworded = byTitle(scan, 'Fetching any URL is auto-approved ("WebFetch")');
    const base = await saveBaseline({
      ...fromOlderVersion(scan),
      findings: scan.findings
        .filter((f) => f !== removed)
        .map((f) => (f === reworded ? { ...f, title: "Old wording" } : f)),
    });
    const plain = await run(["scan", "-p", RISKY, "--no-color"]);
    const quiet = await run(["scan", "-p", RISKY, "--baseline", base, "--no-color"]);
    const verbose = await run(["scan", "-p", RISKY, "--baseline", base, "--no-color", "--verbose"]);

    expect(quiet.stdout).toContain(removed.title);
    expect(quiet.stdout).not.toContain("Permission prompts are bypassed by default");
    expect(quiet.stdout).not.toContain(reworded.title);
    expect(quiet.stdout).not.toContain("No new findings since the baseline.");
    expect(quiet.stdout).toContain("1 new · 17 unchanged · 1 updated · 0 fixed");
    expect(quiet.stdout).toContain("18 findings already in the baseline");
    expect(quiet.stdout).toContain("--verbose shows them");

    expect(verbose.stdout).toContain(`Permission prompts are bypassed by default [baseline]`);
    expect(verbose.stdout).toContain(`${reworded.title} [baseline, updated]`);
    const newLine = verbose.stdout.split("\n").find((l) => l.includes(removed.title))!;
    expect(newLine).not.toContain("[baseline");
    expect(verbose.stdout).not.toContain("already in the baseline");

    const summary = (out: string) => out.split("\n").find((l) => l.includes("Summary"));
    expect(summary(quiet.stdout)).toBe(summary(plain.stdout));
    expect(summary(verbose.stdout)).toBe(summary(plain.stdout));
  });

  it("says when nothing is new and hides what the baseline already has", async () => {
    const base = await saveBaseline(await scanJson());
    const r = await run(["scan", "-p", RISKY, "--baseline", base, "--no-color"]);
    expect(r.stdout).toContain("No new findings since the baseline.");
    expect(r.stdout).toContain("19 findings already in the baseline");
    expect(r.stdout).not.toContain("CRITICAL F-");
  });
});

describe("invalid baselines exit 2 and say why, without echoing the file", () => {
  const SECRET = "nvx_synthetic_baseline_secret_7h3k9";

  async function rejected(path: string, problem: RegExp) {
    const r = await run([
      "scan",
      "-p",
      RISKY,
      "--baseline",
      path,
      "--format",
      "json",
      "--fail-on",
      "low",
    ]);
    expect(r.code).toBe(2);
    expect(r.stdout).toBe("");
    expect(r.stderr).toContain(`baseline ${path}`);
    expect(r.stderr).toMatch(problem);
    expect(r.stderr).not.toContain(SECRET);
    return r;
  }

  it("missing file", async () => {
    await rejected(join(tmp, "does-not-exist.json"), /does not exist/);
  });

  it('an empty path (`--baseline "$UNSET"`) instead of silently scanning without one', async () => {
    const r = await rejected("", /baseline "" is an empty path/);
    expect(r.stderr).not.toContain("fixed since the baseline");
  });

  it("a directory", async () => {
    await rejected(tmp, /is not a file/);
  });

  it("invalid JSON", async () => {
    await rejected(await saveBaseline(`{"token": "${SECRET}", oops`), /is not valid JSON/);
  });

  it("JSON that is not a scan result", async () => {
    await rejected(
      await saveBaseline(JSON.stringify({ token: SECRET })),
      /not a NIVORYN scan result/,
    );
    const scan = await scanJson();
    const r = await rejected(
      await saveBaseline({
        ...scan,
        tool: { name: SECRET, version: "1" },
      } as unknown as ScanResult),
      /not a NIVORYN scan result/,
    );
    expect(r.stderr).toContain("tool.name");
    await rejected(
      await saveBaseline(
        JSON.stringify({ ...scan, summary: { ...scan.summary, counts: { [SECRET]: 1 } } }),
      ),
      /not a NIVORYN scan result/,
    );
  });

  it("a SARIF file by mistake", async () => {
    const sarif = (await run(["scan", "-p", RISKY, "--format", "sarif"])).stdout;
    await rejected(await saveBaseline(sarif), /not a NIVORYN scan result/);
  });

  it("larger than 50 MB", async () => {
    const p = join(tmp, "huge.json");
    await writeFile(p, "");
    await truncate(p, MAX_BASELINE_BYTES + 1); // sparse: no 50 MB written to disk
    await rejected(p, /larger than 50 MB/);
  });

  it("UTF-16 (PowerShell redirect)", async () => {
    const p = join(tmp, "utf16.json");
    const text = JSON.stringify(await scanJson());
    await writeFile(p, Buffer.concat([Buffer.from([0xff, 0xfe]), Buffer.from(text, "utf16le")]));
    await rejected(p, /UTF-16/);
  });

  it("accepts a UTF-8 byte order mark", async () => {
    const p = join(tmp, "bom.json");
    await writeFile(p, "\uFEFF" + JSON.stringify(await scanJson()));
    expect((await run(["scan", "-p", RISKY, "--baseline", p, "--fail-on", "low"])).code).toBe(0);
  });
});

// ---------------------------------------------------------------------------------------------
// applyBaseline on synthetic findings
// ---------------------------------------------------------------------------------------------

function finding(
  over: Partial<Finding> & { pointer?: string | null; file?: string; snippet?: string },
): Finding {
  const { pointer, file, snippet, ...rest } = over;
  return {
    id: "F-001",
    ruleId: "NIV-001",
    ruleName: "Rule",
    severity: "HIGH",
    title: "Title",
    description: "d",
    risk: "r",
    remediation: "fix",
    confidence: "high",
    method: "static",
    evidence: [
      {
        file: file ?? ".mcp.json",
        ...(pointer === null ? {} : { pointer: pointer ?? "/a" }),
        snippet: snippet ?? "s",
      },
    ],
    verification: "automated",
    ...rest,
  };
}

function scanOf(findings: Finding[], version = "0.1.4"): ScanResult {
  return {
    schemaVersion: "1.0",
    tool: { name: "nivoryn", version },
    assessmentId: "NIV-20261206-P00000",
    createdAt: "2026-12-06T00:00:00.000Z",
    project: { name: "p", root: "/p" },
    scope: { includeUserConfig: false, supportedSources: [] },
    complete: true,
    sources: [],
    findings: findings.map((f, i) => ({ ...f, id: `F-${String(i + 1).padStart(3, "0")}` })),
    coverage: [],
    summary: {
      counts: { CRITICAL: 0, HIGH: 0, MEDIUM: 0, LOW: 0, INFO: 0 },
      total: findings.length,
      highestSeverity: null,
    },
    notChecked: [],
    limitations: [],
  };
}

const states = (r: ScanResult) => r.findings.map((f) => f.baselineState);
const counts = (r: ScanResult) => {
  const { new: n, unchanged, updated, absent } = r.baseline!;
  return { new: n, unchanged, updated, absent };
};

describe("applyBaseline", () => {
  it("counts duplicate fingerprints as a multiset", () => {
    const a = finding({});
    const two = scanOf([a, a]);
    const one = scanOf([a]);
    const more = applyBaseline(two, one, "b.json");
    expect(states(more)).toEqual(["unchanged", "new"]);
    expect(counts(more)).toEqual({ new: 1, unchanged: 1, updated: 0, absent: 0 });
    const fewer = applyBaseline(one, two, "b.json");
    expect(states(fewer)).toEqual(["unchanged"]);
    expect(counts(fewer)).toEqual({ new: 0, unchanged: 1, updated: 0, absent: 1 });
    expect(counts(applyBaseline(two, two, "b.json"))).toEqual({
      new: 0,
      unchanged: 2,
      updated: 0,
      absent: 0,
    });
  });

  it("matches a reworded finding as updated only from another version, with the same evidence, if not more severe", () => {
    const base = scanOf([finding({ title: "Old", severity: "HIGH" })], "0.1.3");
    expect(states(applyBaseline(scanOf([finding({ title: "New" })]), base, "b"))).toEqual([
      "updated",
    ]);
    expect(
      states(applyBaseline(scanOf([finding({ title: "New", severity: "MEDIUM" })]), base, "b")),
    ).toEqual(["updated"]);
    const worse = applyBaseline(
      scanOf([finding({ title: "New", severity: "CRITICAL" })]),
      base,
      "b",
    );
    expect(states(worse)).toEqual(["new"]);
    expect(counts(worse)).toEqual({ new: 1, unchanged: 0, updated: 0, absent: 1 });
    // Another configured value at the same place (its evidence differs) is new.
    expect(
      states(applyBaseline(scanOf([finding({ title: "New", snippet: "other" })]), base, "b")),
    ).toEqual(["new"]);
    // From the same version a different title means a different value: new.
    const sameVersion = scanOf([finding({ title: "Old", severity: "HIGH" })]);
    const swapped = applyBaseline(scanOf([finding({ title: "New" })]), sameVersion, "b");
    expect(states(swapped)).toEqual(["new"]);
    expect(counts(swapped)).toEqual({ new: 1, unchanged: 0, updated: 0, absent: 1 });
  });

  it("never matches across rules, files or pointers, nor by location without a pointer", () => {
    const base = scanOf([finding({ title: "Old" })], "0.1.3");
    for (const other of [
      finding({ title: "New", ruleId: "NIV-002" }),
      finding({ title: "New", file: ".claude/settings.json" }),
      finding({ title: "New", pointer: "/b" }),
    ])
      expect(states(applyBaseline(scanOf([other]), base, "b"))).toEqual(["new"]);
    const noPointer = scanOf([finding({ title: "Old", pointer: null })], "0.1.3");
    expect(findingLocationKey(noPointer.findings[0]!)).toBeUndefined();
    expect(
      states(applyBaseline(scanOf([finding({ title: "New", pointer: null })]), noPointer, "b")),
    ).toEqual(["new"]);
    // The exact fingerprint still matches without a pointer.
    expect(
      states(applyBaseline(scanOf([finding({ title: "Old", pointer: null })]), noPointer, "b")),
    ).toEqual(["unchanged"]);
  });

  it("matches a finding that moved to another pointer by rule, file and title as unchanged", () => {
    // An entry before it was removed: /allow/1 is now /allow/0.
    const base = scanOf([
      finding({ title: "python3", pointer: "/allow/0" }),
      finding({ title: "node", pointer: "/allow/1" }),
    ]);
    const shifted = applyBaseline(
      scanOf([finding({ title: "node", pointer: "/allow/0" })]),
      base,
      "b",
    );
    expect(states(shifted)).toEqual(["unchanged"]);
    expect(counts(shifted)).toEqual({ new: 0, unchanged: 1, updated: 0, absent: 1 });
    // The entry that took the freed slot is new.
    const appended = applyBaseline(
      scanOf([
        finding({ title: "node", pointer: "/allow/0" }),
        finding({ title: "rm", pointer: "/allow/1" }),
      ]),
      base,
      "b",
    );
    expect(states(appended)).toEqual(["unchanged", "new"]);
    expect(counts(appended)).toEqual({ new: 1, unchanged: 1, updated: 0, absent: 1 });
    // Not across rules or files, not when more severe, and as a multiset.
    for (const other of [
      finding({ title: "node", pointer: "/allow/5", ruleId: "NIV-002" }),
      finding({ title: "node", pointer: "/allow/5", file: ".claude/settings.json" }),
      finding({ title: "node", pointer: "/allow/5", severity: "CRITICAL" }),
    ])
      expect(states(applyBaseline(scanOf([other]), base, "b"))).toEqual(["new"]);
    const twice = applyBaseline(
      scanOf([
        finding({ title: "node", pointer: "/allow/7" }),
        finding({ title: "node", pointer: "/allow/8" }),
      ]),
      base,
      "b",
    );
    expect([...states(twice)].sort()).toEqual(["new", "unchanged"]);
  });

  it("does not call a finding unchanged when it became more severe", () => {
    const base = scanOf([finding({ severity: "LOW" })]);
    expect(states(applyBaseline(scanOf([finding({ severity: "HIGH" })]), base, "b"))).toEqual([
      "new",
    ]);
    expect(states(applyBaseline(scanOf([finding({ severity: "INFO" })]), base, "b"))).toEqual([
      "unchanged",
    ]);
  });

  it("ignores NIV-000 diagnostics on both sides", () => {
    const diag = finding({
      ruleId: "NIV-000",
      severity: "INFO",
      pointer: null,
      title: "x could not be evaluated",
    });
    const cur = applyBaseline(scanOf([diag, finding({})]), scanOf([finding({}), diag, diag]), "b");
    expect(states(cur)).toEqual([undefined, "unchanged"]);
    expect("baselineState" in cur.findings[0]!).toBe(false);
    expect(counts(cur)).toEqual({ new: 0, unchanged: 1, updated: 0, absent: 0 });
    // A diagnostic only in the current scan is not new either (the coverage gate handles it).
    expect(counts(applyBaseline(scanOf([diag]), scanOf([]), "b"))).toEqual({
      new: 0,
      unchanged: 0,
      updated: 0,
      absent: 0,
    });
  });

  it("does not depend on the order of findings in either scan", () => {
    const cur = [
      finding({ title: "A" }),
      finding({ title: "A" }),
      finding({ title: "A", severity: "LOW" }),
      finding({ title: "B reworded", pointer: "/b" }),
      finding({ title: "C", pointer: "/c", severity: "CRITICAL" }),
      finding({ title: "C2", pointer: "/c", severity: "LOW" }),
      finding({ title: "D", pointer: null }),
      finding({ title: "E", ruleId: "NIV-000", pointer: null }),
      finding({ title: "F", pointer: "/f", severity: "MEDIUM" }),
      finding({ title: "G", pointer: "/g2", severity: "MEDIUM" }),
      finding({ title: "H", pointer: "/h2", severity: "CRITICAL" }),
    ];
    const base = [
      finding({ title: "A", severity: "MEDIUM" }),
      finding({ title: "A" }),
      finding({ title: "B", pointer: "/b" }),
      finding({ title: "C old", pointer: "/c", severity: "HIGH" }),
      finding({ title: "D old", pointer: null }),
      finding({ title: "F old", pointer: "/f", severity: "HIGH" }),
      finding({ title: "F older", pointer: "/f", severity: "LOW" }),
      finding({ title: "Gone", pointer: "/g" }),
      finding({ title: "G", pointer: "/g1" }),
      finding({ title: "H", pointer: "/h1" }),
    ];
    /** Each finding's content (without its positional id) with the state it got, order-free. */
    const outcome = (r: ScanResult) =>
      r.findings
        .map((f) => {
          const { id: _id, ...rest } = f;
          return JSON.stringify(rest);
        })
        .sort();
    let seed = 7;
    const shuffle = <T>(xs: T[]) => {
      const out = [...xs];
      for (let i = out.length - 1; i > 0; i--) {
        seed = (seed * 1103515245 + 12345) % 2 ** 31;
        const j = seed % (i + 1);
        [out[i], out[j]] = [out[j]!, out[i]!];
      }
      return out;
    };

    for (const [version, expected] of [
      // From another version all three passes run.
      ["0.1.3", { new: 4, unchanged: 3, updated: 3, absent: 4 }],
      // From this version a different title at the same place is new, never updated.
      ["0.1.4", { new: 7, unchanged: 3, updated: 0, absent: 7 }],
    ] as const) {
      const reference = applyBaseline(scanOf(cur), scanOf(base, version), "b");
      expect(counts(reference)).toEqual(expected);
      for (let k = 0; k < 25; k++) {
        const r = applyBaseline(scanOf(shuffle(cur)), scanOf(shuffle(base), version), "b");
        expect(outcome(r)).toEqual(outcome(reference));
        expect(counts(r)).toEqual(counts(reference));
      }
      const reversed = applyBaseline(
        scanOf([...cur].reverse()),
        scanOf([...base].reverse(), version),
        "b",
      );
      expect(outcome(reversed)).toEqual(outcome(reference));
    }
  });

  it("does not modify its inputs", () => {
    const cur = scanOf([finding({}), finding({ title: "x" })]);
    const base = scanOf([finding({})]);
    const before = JSON.stringify([cur, base]);
    const r = applyBaseline(cur, base, "b");
    expect(JSON.stringify([cur, base])).toBe(before);
    expect(r).not.toBe(cur);
    expect(r.findings[0]).not.toBe(cur.findings[0]);
  });
});
