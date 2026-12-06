import { describe, expect, it } from "vitest";
import { join } from "node:path";
import { BUILTIN_RULES } from "@nivoryn/rules";
import { isProjectPath } from "@nivoryn/report-engine";
import { runCli } from "../src/cli";

const PROJECTS = join(__dirname, "../../../tests/fixtures/projects");

async function sarifFor(project: string, extra: string[] = []) {
  let stdout = "";
  const code = await runCli(
    ["scan", "-p", join(PROJECTS, project), "--format", "sarif", ...extra],
    { stdout: (s) => (stdout += s), stderr: () => {} },
  );
  return { code, sarif: JSON.parse(stdout), raw: stdout };
}

async function jsonFor(project: string) {
  let stdout = "";
  await runCli(["scan", "-p", join(PROJECTS, project), "--format", "json"], {
    stdout: (s) => (stdout += s),
    stderr: () => {},
  });
  return JSON.parse(stdout);
}

describe("--format sarif", () => {
  it("emits SARIF 2.1.0 with every rule described", async () => {
    const { code, sarif } = await sarifFor("risky-agency-project");
    expect(code).toBe(0);
    expect(sarif.version).toBe("2.1.0");
    const driver = sarif.runs[0].tool.driver;
    expect(driver.name).toBe("nivoryn");
    expect(driver.rules.map((r: { id: string }) => r.id)).toEqual(
      BUILTIN_RULES.map((r) => r.meta.id),
    );
    for (const r of driver.rules) {
      expect(r.helpUri).toBe(`https://getnivoryn.com/docs#${r.id}`);
      expect(r.properties["security-severity"]).toMatch(/^\d+\.\d$/);
    }
  });

  it("has one result per project finding, with a real location and a matching rule index", async () => {
    const [{ sarif }, json] = await Promise.all([
      sarifFor("risky-agency-project"),
      jsonFor("risky-agency-project"),
    ]);
    const run = sarif.runs[0];
    const expected = json.findings.filter(
      (f: { ruleId: string; evidence: { file: string }[] }) =>
        f.ruleId !== "NIV-000" && f.evidence.some((e) => isProjectPath(e.file)),
    );
    expect(run.results.length).toBe(expected.length);
    expect(run.results.length).toBeGreaterThan(0);
    for (const r of run.results) {
      expect(run.tool.driver.rules[r.ruleIndex].id).toBe(r.ruleId);
      const loc = r.locations[0].physicalLocation;
      expect(isProjectPath(loc.artifactLocation.uri)).toBe(true);
      expect(loc.artifactLocation.uriBaseId).toBe("%SRCROOT%");
      expect(loc.region.startLine).toBeGreaterThanOrEqual(1);
      expect(["error", "warning", "note"]).toContain(r.level);
      expect(r.partialFingerprints["nivoryn/v1"]).toMatch(/^[0-9a-f]{16}$/);
    }
  });

  it("is stable: same input, same fingerprints", async () => {
    const a = (await sarifFor("risky-agency-project")).sarif.runs[0].results;
    const b = (await sarifFor("risky-agency-project")).sarif.runs[0].results;
    expect(a.map((r: { partialFingerprints: object }) => r.partialFingerprints)).toEqual(
      b.map((r: { partialFingerprints: object }) => r.partialFingerprints),
    );
  });

  it("still honours --fail-on", async () => {
    const { code } = await sarifFor("risky-agency-project", ["--fail-on", "low"]);
    expect(code).toBe(1);
  });

  it("never contains secret values", async () => {
    const { raw } = await sarifFor("risky-agency-project");
    const json = JSON.stringify(await jsonFor("risky-agency-project"));
    // Every snippet the JSON report redacts stays redacted: SARIF only adds rule text and titles.
    expect(raw).not.toMatch(/sk-[A-Za-z0-9]{20,}|ghp_[A-Za-z0-9]{20,}|xox[bp]-[A-Za-z0-9-]{10,}/);
    expect(json).not.toMatch(/sk-[A-Za-z0-9]{20,}|ghp_[A-Za-z0-9]{20,}/);
  });
});

describe("isProjectPath", () => {
  it("accepts project paths and rejects user-level and absolute ones", () => {
    expect(isProjectPath(".mcp.json")).toBe(true);
    expect(isProjectPath("workflows/a.json")).toBe(true);
    expect(isProjectPath("~/.claude/settings.json")).toBe(false);
    expect(isProjectPath("/etc/x.json")).toBe(false);
    expect(isProjectPath("C:\\Users\\x.json")).toBe(false);
  });
});
