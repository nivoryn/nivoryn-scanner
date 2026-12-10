import { afterAll, beforeAll, describe, expect, it } from "vitest";
import { mkdtemp, mkdir, rm, writeFile } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { scanResultSchema } from "@nivoryn/shared";
import { scan, ScanError } from "../src/scan";

const PROJECTS = join(__dirname, "../../../tests/fixtures/projects");
let tmp: string;

beforeAll(async () => {
  tmp = await mkdtemp(join(tmpdir(), "nivoryn-test-"));
});
afterAll(async () => {
  await rm(tmp, { recursive: true, force: true });
});

describe("scan()", () => {
  it("returns a schema-valid result for the risky fixture", async () => {
    const result = await scan({
      path: join(PROJECTS, "risky-agency-project"),
      home: "/nonexistent-home",
    });
    expect(scanResultSchema.safeParse(result).success).toBe(true);
    expect(result.complete).toBe(true);
    expect(result.summary.counts.CRITICAL).toBeGreaterThanOrEqual(3);
    expect(result.assessmentId).toMatch(/^NIV-\d{8}-[0-9A-F]{6}$/);
    const ruleIds = new Set(result.findings.map((f) => f.ruleId));
    for (const id of [
      "NIV-001",
      "NIV-002",
      "NIV-003",
      "NIV-004",
      "NIV-005",
      "NIV-006",
      "NIV-007",
      "NIV-008",
      "NIV-009",
      "NIV-010",
      "NIV-011",
      "NIV-012",
      "NIV-013",
      "NIV-014",
    ]) {
      expect(ruleIds.has(id), id).toBe(true);
    }
  });

  it("produces no findings above INFO for the safe fixture", async () => {
    const result = await scan({ path: join(PROJECTS, "safe-project"), home: "/nonexistent-home" });
    expect(result.complete).toBe(true);
    expect(result.findings.filter((f) => f.severity !== "INFO")).toEqual([]);
    expect(result.coverage.filter((c) => c.status === "evaluated").length).toBeGreaterThan(5);
  });

  it("marks malformed files as not evaluated and the scan as incomplete", async () => {
    const result = await scan({
      path: join(PROJECTS, "malformed-project"),
      home: "/nonexistent-home",
    });
    expect(result.complete).toBe(false);
    const mcp = result.sources.find((s) => s.displayPath === ".mcp.json")!;
    expect(mcp.status).toBe("parse_error");
    expect(mcp.detail).toMatch(/Invalid JSON at line \d+/);
    expect(result.sources.find((s) => s.displayPath.endsWith("broken.md"))?.status).toBe(
      "parse_error",
    );
    const diag = result.findings.filter((f) => f.ruleId === "NIV-000");
    expect(diag).toHaveLength(2);
    // The valid settings file is still evaluated.
    expect(result.findings.some((f) => f.ruleId === "NIV-001")).toBe(true);
    // Diagnostics are not counted as security findings.
    const infoFindings = result.findings.filter(
      (f) => f.ruleId !== "NIV-000" && f.severity === "INFO",
    );
    expect(result.summary.counts.INFO).toBe(infoFindings.length);
  });

  it("accepts JSON with comments and trailing commas", async () => {
    const result = await scan({ path: join(PROJECTS, "jsonc-project"), home: "/nonexistent-home" });
    expect(result.complete).toBe(true);
    expect(result.findings.some((f) => f.ruleId === "NIV-006")).toBe(true);
  });

  it("reports nothing evaluated for a project without configuration", async () => {
    const result = await scan({
      path: join(PROJECTS, "no-config-project"),
      home: "/nonexistent-home",
    });
    expect(result.sources).toEqual([]);
    expect(result.findings).toEqual([]);
    expect(result.coverage.every((c) => c.status === "not_applicable")).toBe(true);
  });

  it("handles an empty directory", async () => {
    const dir = join(tmp, "empty");
    await mkdir(dir);
    const result = await scan({ path: dir, home: "/nonexistent-home" });
    expect(result.sources).toEqual([]);
    expect(result.complete).toBe(true);
  });

  it("rejects missing paths and files", async () => {
    await expect(scan({ path: join(tmp, "does-not-exist") })).rejects.toBeInstanceOf(ScanError);
    const file = join(tmp, "file.txt");
    await writeFile(file, "x");
    await expect(scan({ path: file })).rejects.toThrow(/not a directory/);
  });

  it("does not read user configuration unless asked", async () => {
    const home = join(tmp, "home");
    await mkdir(join(home, ".claude"), { recursive: true });
    await writeFile(
      join(home, ".claude", "settings.json"),
      JSON.stringify({ permissions: { allow: ["Bash"] } }),
    );
    await mkdir(join(home, ".config", "Claude"), { recursive: true });
    await writeFile(
      join(home, ".config", "Claude", "claude_desktop_config.json"),
      JSON.stringify({
        mcpServers: {
          fs: { command: "npx", args: ["-y", "@modelcontextprotocol/server-filesystem", "/"] },
        },
      }),
    );
    const project = join(tmp, "project-a");
    await mkdir(project);

    const without = await scan({ path: project, home, os: "linux", env: {} });
    expect(without.sources).toEqual([]);
    expect(without.notChecked[0]).toMatch(/--include-user-config/);

    const withUser = await scan({
      path: project,
      home,
      os: "linux",
      env: {},
      includeUserConfig: true,
    });
    expect(withUser.sources.map((s) => s.displayPath).sort()).toEqual([
      "~/.claude/settings.json",
      "~/.config/Claude/claude_desktop_config.json",
    ]);
    expect(withUser.findings.some((f) => f.ruleId === "NIV-001")).toBe(true);
    expect(withUser.findings.some((f) => f.ruleId === "NIV-003" && f.title.includes('"/"'))).toBe(
      true,
    );
    expect(withUser.sources.every((s) => s.scope === "user")).toBe(true);
  });

  it("discovers Claude Desktop config at the macOS and Windows locations", async () => {
    const home = join(tmp, "home-mac");
    const mac = join(home, "Library", "Application Support", "Claude");
    await mkdir(mac, { recursive: true });
    await writeFile(join(mac, "claude_desktop_config.json"), JSON.stringify({ mcpServers: {} }));
    const r1 = await scan({
      path: join(PROJECTS, "no-config-project"),
      home,
      os: "darwin",
      env: {},
      includeUserConfig: true,
    });
    expect(r1.sources.map((s) => s.kind)).toEqual(["claude-desktop"]);

    const appData = join(tmp, "appdata");
    await mkdir(join(appData, "Claude"), { recursive: true });
    await writeFile(
      join(appData, "Claude", "claude_desktop_config.json"),
      JSON.stringify({ mcpServers: {} }),
    );
    const r2 = await scan({
      path: join(PROJECTS, "no-config-project"),
      home: join(tmp, "nohome"),
      os: "win32",
      env: { APPDATA: appData },
      includeUserConfig: true,
    });
    expect(r2.sources.map((s) => s.kind)).toEqual(["claude-desktop"]);
  });

  it("only reads explicit supported locations (no recursion)", async () => {
    const project = join(tmp, "nested");
    await mkdir(join(project, "sub", ".claude"), { recursive: true });
    await writeFile(
      join(project, "sub", ".claude", "settings.json"),
      JSON.stringify({ permissions: { allow: ["Bash"] } }),
    );
    const result = await scan({ path: project, home: "/nonexistent-home" });
    expect(result.sources).toEqual([]);
  });

  it("skips oversized files and reports them", async () => {
    const project = join(tmp, "big");
    await mkdir(project);
    await writeFile(
      join(project, ".mcp.json"),
      `{"mcpServers":{}, "pad":"${"x".repeat(5 * 1024 * 1024 + 10)}"}`,
    );
    const result = await scan({ path: project, home: "/nonexistent-home" });
    expect(result.sources[0]?.status).toBe("skipped");
    expect(result.complete).toBe(false);
  });

  it("rejects a top-level JSON value that is not an object", async () => {
    const project = join(tmp, "array");
    await mkdir(project);
    await writeFile(join(project, ".mcp.json"), "[]");
    const result = await scan({ path: project, home: "/nonexistent-home" });
    expect(result.sources[0]?.status).toBe("parse_error");
  });
});

describe("hostile input", () => {
  it("handles very large values quickly and without echoing them", async () => {
    const dir = await mkdtemp(join(tmpdir(), "nivoryn-hostile-"));
    const huge = "a".repeat(2_000_000);
    await writeFile(
      join(dir, ".mcp.json"),
      JSON.stringify({
        mcpServers: { x: { command: "bash", args: ["-c", huge], env: { API_TOKEN: huge } } },
      }),
    );
    const started = Date.now();
    const result = await scan({ path: dir, home: "/nonexistent-home" });
    expect(Date.now() - started).toBeLessThan(5000);
    const json = JSON.stringify(result);
    expect(json.length).toBeLessThan(200_000);
    expect(json).not.toContain("a".repeat(5000));
    await rm(dir, { recursive: true, force: true });
  });
});
