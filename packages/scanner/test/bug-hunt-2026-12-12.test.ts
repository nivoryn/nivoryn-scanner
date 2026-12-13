import { afterAll, describe, expect, it } from "vitest";
import { execFileSync } from "node:child_process";
import { mkdirSync, mkdtempSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { dirname, join } from "node:path";
import { scan } from "../src/scan";
import { scanContext } from "../src/context";

/**
 * Regression tests for the scanner bug hunt of 12 Dec 2026 (docs/quality/bug-hunt-2026-12-12.md).
 * Each case failed before its fix. Every file, host and value is made up; nothing is run.
 */

const roots: string[] = [];
afterAll(() => roots.forEach((r) => rmSync(r, { recursive: true, force: true })));

function project(files: Record<string, string | Buffer>): string {
  const root = mkdtempSync(join(tmpdir(), "niv-bughunt-"));
  roots.push(root);
  for (const [rel, content] of Object.entries(files)) {
    const p = join(root, rel);
    mkdirSync(dirname(p), { recursive: true });
    writeFileSync(p, content);
  }
  return root;
}

const run = (root: string) => scan({ path: root, home: join(root, "no-home") });
const BOM = "﻿";

const CREW = [
  "from crewai import Agent",
  "",
  "coder = Agent(",
  '    role="Data analyst",',
  "    allow_code_execution=True,",
  '    code_execution_mode="unsafe",',
  ")",
  "",
].join("\n");

describe("B3: agent code saved as UTF-8 with a byte-order mark", () => {
  it("an import on the first line after a BOM is still seen (NIV-022)", async () => {
    const plain = await run(project({ "crew.py": CREW }));
    const withBom = await run(project({ "crew.py": BOM + CREW.replace(/\n/g, "\r\n") }));
    const lines = (r: Awaited<ReturnType<typeof run>>) =>
      r.findings
        .filter((f) => f.ruleId === "NIV-022")
        .map((f) => `${f.severity} ${f.evidence[0]?.line}`);
    expect(lines(plain)).toEqual(["HIGH 5"]);
    expect(lines(withBom)).toEqual(lines(plain));
    expect(withBom.sources.map((s) => s.displayPath)).toEqual(["crew.py"]);
  });
});

describe("B4: JSON with comments in a workflow folder that is not a workflow", () => {
  it("a commented tsconfig.json under n8n/ is dropped, not reported as invalid JSON", async () => {
    const r = await run(
      project({
        "n8n/tsconfig.json": '// build settings\n{ "compilerOptions": { "strict": true, }, }\n',
      }),
    );
    expect(r.sources).toEqual([]);
    expect(r.findings.filter((f) => f.ruleId === "NIV-000")).toEqual([]);
  });

  it("a workflow export with a comment is still evaluated", async () => {
    const r = await run(
      project({
        "workflows/w.json":
          '// export\n{ "nodes": [{ "name": "Run", "type": "n8n-nodes-base.executeCommand",' +
          ' "parameters": { "command": "ls" } },], "connections": {}, }\n',
      }),
    );
    expect(r.sources.map((s) => [s.displayPath, s.status])).toEqual([
      ["workflows/w.json", "parsed"],
    ]);
  });

  it("real risk: a broken file in a workflow folder is still reported", async () => {
    const r = await run(project({ "workflows/w.json": '{ "nodes": [ \n' }));
    expect(r.sources.map((s) => [s.displayPath, s.status])).toEqual([
      ["workflows/w.json", "parse_error"],
    ]);
    expect(r.complete).toBe(false);
  });
});

describe("B5: --owner/--team/--device never block on a FIFO in .git", () => {
  const NOW = new Date("2026-12-12T00:00:00Z");

  it("a .git that is a named pipe is skipped", async () => {
    const root = project({ ".mcp.json": "{}" });
    execFileSync("mkfifo", [join(root, ".git")]);
    const ctx = await scanContext({ team: "core" }, {}, root, NOW);
    expect(ctx).toEqual({ team: "core", scannedAt: NOW.toISOString() });
  }, 5000);

  it("a .git/config that is a named pipe is skipped", async () => {
    const root = project({ ".git/HEAD": "ref: refs/heads/main\n" });
    execFileSync("mkfifo", [join(root, ".git/config")]);
    const ctx = await scanContext({ owner: "dev" }, {}, root, NOW);
    expect(ctx?.repo).toBeUndefined();
  }, 5000);

  it("a regular .git/config is still read", async () => {
    const root = project({
      ".git/config": '[remote "origin"]\n\turl = https://github.com/acme/app.git\n',
    });
    expect((await scanContext({ owner: "dev" }, {}, root, NOW))?.repo).toBe("github.com/acme/app");
  });
});

describe("B1, B2, B6 end to end (rules in packages/rules/test/bug-hunt-2026-12-12.test.ts)", () => {
  // Assembled at run time, so this file holds no key-shaped text.
  const anthropic = ["sk", "ant", "api03", "Qm7Lw2Xv8Rt5Nb4Hm6Jd1Fc0Gs2Pa7Zk3y9"].join("-");
  const agent = (body: string) => `---\nname: a\ndescription: d\ntools: Read\n---\n${body}\n`;
  const niv011 = (r: Awaited<ReturnType<typeof run>>) =>
    r.findings
      .filter((f) => f.ruleId === "NIV-011")
      .map((f) => `${f.title} @${f.evidence[0]?.file}:${f.evidence[0]?.line}`);

  it("an Anthropic key in a subagent is one finding, not also an OpenAI key", async () => {
    const r = await run(project({ ".claude/agents/a.md": agent(`Key: ${anthropic}`) }));
    expect(niv011(r)).toEqual([
      "Credential found in agent definition (Anthropic API key) @.claude/agents/a.md:6",
    ]);
  });

  it("a placeholder in a subagent is not a credential", async () => {
    const r = await run(
      project({
        ".claude/agents/a.md": agent(
          "Connect with postgres://user:password@localhost:5432/app and `Bearer xxxxxxxxxxxxxxxx`.",
        ),
      }),
    );
    expect(niv11Count(r)).toBe(0);
  });

  it("a Continue header credential points at its own line", async () => {
    const token = ["ghp", "Fq8Lm2Vx7Rt4Wz9Ny5Pc3KdLmQ0sB6hJ1tY"].join("_");
    const r = await run(
      project({
        ".continue/mcpServers/gh.yaml": [
          "name: gh",
          "mcpServers:",
          "  - name: gh",
          "    type: streamable-http",
          "    url: https://mcp.acme-example.io/mcp",
          "    requestOptions:",
          "      headers:",
          `        Authorization: Bearer ${token}`,
          "",
        ].join("\n"),
      }),
    );
    const f = r.findings.find((x) => x.ruleId === "NIV-011");
    expect(f?.evidence[0]).toMatchObject({
      file: ".continue/mcpServers/gh.yaml",
      line: 8,
      pointer: "/mcpServers/0/requestOptions/headers/Authorization",
    });
  });
});

function niv11Count(r: Awaited<ReturnType<typeof run>>): number {
  return r.findings.filter((f) => f.ruleId === "NIV-011").length;
}
