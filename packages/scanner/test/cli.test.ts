import { afterAll, beforeAll, describe, expect, it } from "vitest";
import { mkdtemp, readFile, rm, writeFile } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { runCli } from "../src/cli";

const PROJECTS = join(__dirname, "../../../tests/fixtures/projects");
const RULES = join(__dirname, "../../../tests/fixtures/rules");
let tmp: string;

beforeAll(async () => {
  tmp = await mkdtemp(join(tmpdir(), "nivoryn-cli-"));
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

describe("nivoryn CLI", () => {
  it("prints the version", async () => {
    const r = await run(["version"]);
    expect(r.code).toBe(0);
    expect(r.stdout).toMatch(/^nivoryn \d+\.\d+\.\d+/);
  });

  it("lists rules", async () => {
    const r = await run(["rules"]);
    expect(r.code).toBe(0);
    expect(r.stdout).toContain("NIV-001");
    expect(r.stdout).toContain("NIV-014");
    const j = await run(["rules", "--json"]);
    expect(JSON.parse(j.stdout).length).toBeGreaterThanOrEqual(10);
  });

  it("scans and prints a terminal summary", async () => {
    const r = await run(["scan", "--path", join(PROJECTS, "risky-agency-project"), "--no-color"]);
    expect(r.code).toBe(0);
    expect(r.stdout).toContain("N I V O R Y N");
    expect(r.stdout).toContain("CRITICAL");
    expect(r.stdout).not.toContain("ghp_EXAMPLE");
  });

  it("defaults to the scan command", async () => {
    const r = await run(["--path", join(PROJECTS, "safe-project"), "--no-color"]);
    expect(r.code).toBe(0);
    expect(r.stdout).toContain("No supported rule matched");
  });

  it("emits valid JSON", async () => {
    const r = await run([
      "scan",
      "--path",
      join(PROJECTS, "risky-agency-project"),
      "--format",
      "json",
    ]);
    expect(r.code).toBe(0);
    const json = JSON.parse(r.stdout);
    expect(json.tool.name).toBe("nivoryn");
    expect(json.findings.length).toBeGreaterThan(10);
  });

  it("writes an HTML report", async () => {
    const out = join(tmp, "report.html");
    const r = await run([
      "scan",
      "--path",
      join(PROJECTS, "risky-agency-project"),
      "--format",
      "html",
      "--output",
      out,
    ]);
    expect(r.code).toBe(0);
    const html = await readFile(out, "utf8");
    expect(html).toContain("<!doctype html>");
    expect(html).toContain("Executive summary");
  });

  it("exits 1 when --fail-on threshold is met, 0 otherwise", async () => {
    expect(
      (
        await run([
          "scan",
          "-p",
          join(PROJECTS, "risky-agency-project"),
          "--fail-on",
          "high",
          "--no-color",
        ])
      ).code,
    ).toBe(1);
    expect(
      (await run(["scan", "-p", join(PROJECTS, "safe-project"), "--fail-on", "low", "--no-color"]))
        .code,
    ).toBe(0);
  });

  it("exits 2 with a clear message for a missing path", async () => {
    const r = await run(["scan", "--path", join(tmp, "nope")]);
    expect(r.code).toBe(2);
    expect(r.stderr).toMatch(/does not exist/);
  });

  it("exits 2 for an invalid option value", async () => {
    const r = await run(["scan", "--format", "xml"]);
    expect(r.code).toBe(2);
  });

  it("never prints secret values in any format", async () => {
    const secrets = [
      "ghp_EXAMPLEexampleEXAMPLEexample00000000",
      "nvx_synthetic_8f3k2j5h7g9d1s4a6q8w0e2r",
      "SyntheticPass123",
      "synthk_9a8s7d6f5g4h3j2k1l0",
    ];
    const dir = join(RULES, "NIV-011-secrets/positive");
    const json = (await run(["scan", "-p", dir, "--format", "json"])).stdout;
    const term = (await run(["scan", "-p", dir, "--verbose", "--no-color"])).stdout;
    const htmlPath = join(tmp, "secrets.html");
    await run(["scan", "-p", dir, "--format", "html", "-o", htmlPath]);
    const html = await readFile(htmlPath, "utf8");
    for (const s of secrets) {
      expect(json).not.toContain(s);
      expect(term).not.toContain(s);
      expect(html).not.toContain(s);
    }
    const settingsJson = (
      await run([
        "scan",
        "-p",
        join(RULES, "NIV-011-secrets/positive-settings"),
        "--format",
        "json",
      ])
    ).stdout;
    expect(settingsJson).not.toContain("AKIAIOSFODNN7EXAMPLE");
    expect(settingsJson).not.toContain("synthetic-1f9a8b7c6d5e4f3a2b1c");
  });

  it("renders a reviewed report from saved scan + annotations", async () => {
    const scanPath = join(tmp, "scan.json");
    const out = (
      await run(["scan", "-p", join(PROJECTS, "risky-agency-project"), "--format", "json"])
    ).stdout;
    await writeFile(scanPath, out);
    const reviewPath = join(tmp, "review.json");
    await writeFile(
      reviewPath,
      JSON.stringify({
        reviewer: "A. Reviewer",
        clientName: "Example Client Ltd",
        findings: {
          "F-001": { verification: "manually_verified", note: "Confirmed with the agency." },
          "F-019": { verification: "false_positive" },
        },
        retest: { status: "requested" },
      }),
    );
    const htmlPath = join(tmp, "reviewed.html");
    const r = await run([
      "report",
      "--scan",
      scanPath,
      "--review",
      reviewPath,
      "--format",
      "html",
      "-o",
      htmlPath,
    ]);
    expect(r.code).toBe(0);
    const html = await readFile(htmlPath, "utf8");
    expect(html).toContain("AI Agent Security Review");
    expect(html).toContain("Example Client Ltd");
    expect(html).toContain("Confirmed with the agency.");
    expect(html).toContain("Requested — pending");

    const bad = join(tmp, "bad-review.json");
    await writeFile(
      bad,
      JSON.stringify({ findings: { "F-999": { verification: "manually_verified" } } }),
    );
    const r2 = await run(["report", "--scan", scanPath, "--review", bad]);
    expect(r2.code).toBe(2);
    expect(r2.stderr).toContain("F-999");
  });

  it("rejects a scan file that is not a NIVORYN result", async () => {
    const p = join(tmp, "not-a-scan.json");
    await writeFile(p, JSON.stringify({ hello: "world" }));
    const r = await run(["report", "--scan", p]);
    expect(r.code).toBe(2);
    expect(r.stderr).toMatch(/not a valid NIVORYN scan/);
  });
});

describe("redaction of rule text", () => {
  it("never echoes secrets embedded in permission rules into titles or evidence", async () => {
    const dir = join(RULES, "NIV-011-secrets/positive-in-rule");
    const json = (await run(["scan", "-p", dir, "--format", "json"])).stdout;
    const term = (await run(["scan", "-p", dir, "--no-color", "--verbose"])).stdout;
    expect(JSON.parse(json).findings.some((f: { ruleId: string }) => f.ruleId === "NIV-005")).toBe(
      true,
    );
    for (const out of [json, term])
      expect(out).not.toContain("nvx_synthetic_rule_token_0a9s8d7f6g");
  });

  describe("--fail-on fails closed", () => {
    it("fails when nothing supported was found, unless --allow-incomplete", async () => {
      const empty = await mkdtemp(join(tmp, "empty-"));
      await writeFile(join(empty, "README.md"), "# nothing here");
      const r = await run(["scan", "--path", empty, "--no-color", "--fail-on", "high"]);
      expect(r.code).toBe(1);
      expect(r.stderr).toContain("nothing was checked");
      const ok = await run([
        "scan",
        "--path",
        empty,
        "--no-color",
        "--fail-on",
        "high",
        "--allow-incomplete",
      ]);
      expect(ok.code).toBe(0);
      const noGate = await run(["scan", "--path", empty, "--no-color"]);
      expect(noGate.code).toBe(0);
    });

    it("reports a broken export in workflows/ instead of dropping it", async () => {
      const dir = await mkdtemp(join(tmp, "broken-"));
      const { mkdir } = await import("node:fs/promises");
      await mkdir(join(dir, "workflows"));
      await writeFile(join(dir, "workflows", "client-bot.json"), '{"nodes": [ {"type": ');
      const r = await run([
        "scan",
        "--path",
        dir,
        "--no-color",
        "--fail-on",
        "high",
        "--format",
        "json",
      ]);
      expect(r.code).toBe(1);
      const j = JSON.parse(r.stdout);
      expect(j.complete).toBe(false);
      expect(j.sources.some((s: { status: string }) => s.status === "parse_error")).toBe(true);
    });

    it("still ignores unrelated JSON at the project root", async () => {
      const dir = await mkdtemp(join(tmp, "root-"));
      await writeFile(join(dir, "data.json"), "{not json");
      await writeFile(join(dir, ".mcp.json"), '{"mcpServers": {}}');
      const r = await run(["scan", "--path", dir, "--no-color", "--fail-on", "high"]);
      expect(r.code).toBe(0);
    });
  });
});
