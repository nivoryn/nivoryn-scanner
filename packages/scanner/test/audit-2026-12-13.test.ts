import { afterAll, beforeAll, describe, expect, it } from "vitest";
import {
  link,
  mkdir,
  mkdtemp,
  readFile,
  realpath,
  rm,
  stat,
  symlink,
  unlink,
  writeFile,
} from "node:fs/promises";
import { tmpdir } from "node:os";
import { dirname, join } from "node:path";
import { plainSummary, type Finding } from "@nivoryn/shared";
import { runCli } from "../src/cli";
import { planFixes, writeChanges } from "../src/fix";
import { scan } from "../src/scan";

/**
 * Regression tests for the audit of 13 December 2026 (docs/quality/audit-2026-12-13.md). Each test
 * failed before its fix. Every credential is assembled at run time; none is a real key.
 */

const TOKEN_A = ["ghp", "R8x2Kq9LmZ4vT7nB3wY6pD1sF5hJ0cGa2EuQ"].join("_");
const TOKEN_B = ["ghp", "Q7m1Lp8KxY3vN6bT2wR5dC0sG4hJ9fEa1ZuW"].join("_");
// A password the scan reports at MEDIUM (an argument after --password); no known key format.
const PASSWORD = ["Zr8q", "Lm2vT9", "xW4pK7"].join("");

let tmp: string;
let n = 0;
beforeAll(async () => {
  tmp = await realpath(await mkdtemp(join(tmpdir(), "nivoryn-audit-")));
});
afterAll(async () => {
  await rm(tmp, { recursive: true, force: true });
});

async function project(files: Record<string, string>): Promise<string> {
  const dir = join(tmp, `p${++n}`);
  await mkdir(dir, { recursive: true });
  for (const [rel, content] of Object.entries(files)) {
    await mkdir(dirname(join(dir, rel)), { recursive: true });
    await writeFile(join(dir, rel), content);
  }
  return dir;
}

async function run(args: string[]) {
  let stdout = "";
  let stderr = "";
  const code = await runCli(args, { stdout: (s) => (stdout += s), stderr: (s) => (stderr += s) });
  return { code, stdout, stderr };
}

const read = (dir: string, rel: string) => readFile(join(dir, rel), "utf8");
const json = (v: unknown) => JSON.stringify(v, null, 2) + "\n";

describe("A1: two different keys never share one variable name", () => {
  it("gives the second server's GITHUB_TOKEN its own variable", async () => {
    const dir = await project({
      ".mcp.json": json({
        mcpServers: {
          a: { command: "node", args: ["a.js"], env: { GITHUB_TOKEN: TOKEN_A } },
          b: { command: "node", args: ["b.js"], env: { GITHUB_TOKEN: TOKEN_B } },
        },
      }),
    });
    const r = await run(["fix", "--path", dir, "--write"]);
    expect(r.code).toBe(0);
    expect(r.stdout).not.toContain(TOKEN_A);
    expect(r.stdout).not.toContain(TOKEN_B);
    const after = JSON.parse(await read(dir, ".mcp.json"));
    expect(after.mcpServers.a.env.GITHUB_TOKEN).toBe("${GITHUB_TOKEN}");
    expect(after.mcpServers.b.env.GITHUB_TOKEN).toBe("${B_GITHUB_TOKEN}");
    expect(r.stdout).toContain("Set B_GITHUB_TOKEN in your environment");
  });

  it("keeps one name when both servers hold the same key", async () => {
    const dir = await project({
      ".mcp.json": json({
        mcpServers: {
          a: { command: "node", args: ["a.js"], env: { GITHUB_TOKEN: TOKEN_A } },
          b: { command: "node", args: ["b.js"], env: { GITHUB_TOKEN: TOKEN_A } },
        },
      }),
    });
    await run(["fix", "--path", dir, "--write"]);
    const after = JSON.parse(await read(dir, ".mcp.json"));
    expect(after.mcpServers.b.env.GITHUB_TOKEN).toBe("${GITHUB_TOKEN}");
  });

  it("Codex: refuses a second GITHUB_TOKEN with another value, and names a shell cannot set", async () => {
    const toml = [
      "[mcp_servers.one]",
      'command = "node"',
      "",
      "[mcp_servers.one.env]",
      `GITHUB_TOKEN = "${TOKEN_A}"`,
      "",
      "[mcp_servers.two]",
      'command = "node"',
      `env = { "API-KEY" = "${TOKEN_B}" }`,
      "",
      "[mcp_servers.three]",
      'command = "node"',
      "",
      "[mcp_servers.three.env]",
      `GITHUB_TOKEN = "${TOKEN_B}"`,
      "",
    ].join("\n");
    const dir = await project({ ".codex/config.toml": toml });
    const r = await run(["fix", "--path", dir, "--write"]);
    expect(r.stdout).not.toContain(TOKEN_A);
    expect(r.stdout).not.toContain(TOKEN_B);
    const after = await read(dir, ".codex/config.toml");
    // "one" moved; "three" (same name, other value) and "API-KEY" stay where they were.
    expect(after).not.toContain(TOKEN_A);
    expect(after).toContain(`GITHUB_TOKEN = "${TOKEN_B}"`);
    expect(after).toContain(`"API-KEY" = "${TOKEN_B}"`);
    expect(after).not.toContain('"API-KEY"]');
    expect(r.stdout).toContain("another server's GITHUB_TOKEN in this run has a different value");
    expect(r.stdout).toContain("API-KEY is not a name a shell can set");
  });
});

describe("A2: the diff never shows another credential the scan found", () => {
  it("scrubs a MEDIUM credential in a context line (also the text fix_preview returns)", async () => {
    const dir = await project({
      ".mcp.json": json({
        mcpServers: {
          a: {
            command: "node",
            args: ["server.js", "--password", PASSWORD],
            env: { GITHUB_TOKEN: TOKEN_A },
          },
        },
      }),
    });
    const r = await run(["fix", "--path", dir]);
    expect(r.stdout).toContain('+        "GITHUB_TOKEN": "${GITHUB_TOKEN}"');
    expect(r.stdout).not.toContain(PASSWORD);
    expect(r.stdout).not.toContain(TOKEN_A);
  });
});

describe("A3/A4: --pin edits only the package argument, only for runners that read pkg@version", () => {
  it("leaves the same text later in args alone", async () => {
    const dir = await project({
      ".mcp.json": json({
        mcpServers: { n: { command: "npx", args: ["-y", "foo-mcp", "--name", "foo-mcp"] } },
      }),
    });
    await run(["fix", "--path", dir, "--write", "--pin", "foo-mcp@1.0.0"]);
    const after = JSON.parse(await read(dir, ".mcp.json"));
    expect(after.mcpServers.n.args).toEqual(["-y", "foo-mcp@1.0.0", "--name", "foo-mcp"]);
  });

  it("does not write pkg@version for docker or pipx, and says why", async () => {
    const before = json({
      mcpServers: {
        d: { command: "docker", args: ["run", "-i", "--rm", "fetch"] },
        p: { command: "pipx", args: ["run", "fetch"] },
        u: { command: "uvx", args: ["fetch"] },
      },
    });
    const dir = await project({ ".mcp.json": before });
    const r = await run(["fix", "--path", dir, "--write", "--pin", "fetch@1.0.0"]);
    const after = JSON.parse(await read(dir, ".mcp.json"));
    expect(after.mcpServers.d.args).toEqual(["run", "-i", "--rm", "fetch"]);
    expect(after.mcpServers.p.args).toEqual(["run", "fetch"]);
    expect(after.mcpServers.u.args).toEqual(["fetch@1.0.0"]);
    expect(r.stdout).toContain('MCP server "d" starts it with docker run');
    expect(r.stdout).toContain('MCP server "p" starts it with pipx run');
    expect(r.stdout).not.toContain("no unpinned use of this package");
  });
});

describe("A5: risks accepted in the ignore file are left alone", () => {
  it("does not remove an accepted bypassPermissions", async () => {
    const settings = json({ permissions: { allow: [], defaultMode: "bypassPermissions" } });
    const dir = await project({
      ".claude/settings.json": settings,
      ".nivoryn-ignore.json": json({
        version: 1,
        entries: [
          {
            rule: "NIV-002",
            file: ".claude/settings.json",
            reason: "Disposable VM, accepted by security",
            expires: new Date(Date.now() + 30 * 86_400_000).toISOString().slice(0, 10),
          },
        ],
      }),
    });
    const r = await run(["fix", "--path", dir, "--write"]);
    expect(await read(dir, ".claude/settings.json")).toBe(settings);
    expect(r.stdout).toContain("accepted as a known risk in the ignore file");
  });
});

describe("A6: writes never reach a file outside the project", () => {
  const mcp = () =>
    json({ mcpServers: { a: { command: "node", env: { GITHUB_TOKEN: TOKEN_A } } } });

  it("refuses a file with a second hard link", async () => {
    const dir = await project({});
    const outside = join(tmp, `outside-${n}.json`);
    await writeFile(outside, mcp());
    await link(outside, join(dir, ".mcp.json"));
    const r = await run(["fix", "--path", dir, "--write"]);
    expect(await readFile(outside, "utf8")).toBe(mcp());
    expect(r.stdout).toContain("more than one hard link");
  });

  it("does not write through a symbolic link that replaced the file after planning", async () => {
    const dir = await project({ ".mcp.json": mcp() });
    const plan = await planFixes(dir, await scan({ path: dir }), []);
    expect(plan.changes).toHaveLength(1);
    const outside = join(tmp, `swapped-${n}.json`);
    await writeFile(outside, mcp());
    await unlink(join(dir, ".mcp.json"));
    await symlink(outside, join(dir, ".mcp.json"));
    const w = await writeChanges(plan, dir);
    expect(w.written).toEqual([]);
    expect(w.changedSince).toEqual([".mcp.json"]);
    expect(await readFile(outside, "utf8")).toBe(mcp());
  });

  it("keeps the file's mode and leaves no temporary file", async () => {
    const dir = await project({ ".mcp.json": mcp() });
    const { chmod, readdir } = await import("node:fs/promises");
    await chmod(join(dir, ".mcp.json"), 0o600);
    const r = await run(["fix", "--path", dir, "--write"]);
    expect(r.stdout).toContain("Wrote .mcp.json.");
    expect((await stat(join(dir, ".mcp.json"))).mode & 0o777).toBe(0o600);
    expect(await readdir(dir)).toEqual([".mcp.json"]);
  });
});

function finding(ruleId: string, title: string, description = ""): Finding {
  return {
    id: "F-001",
    ruleId,
    ruleName: `Rule ${ruleId}`,
    severity: "HIGH",
    title,
    description,
    risk: "",
    remediation: "",
    confidence: "high",
    method: "static",
    evidence: [{ file: ".mcp.json", snippet: "" }],
    verification: "automated",
  };
}

describe("A7-A9: plain summary says only what the findings show", () => {
  it("A7: no file could be checked is not 'nothing risky in the files that were checked'", async () => {
    const dir = await project({ ".mcp.json": '{"mcpServers": {' });
    const result = await scan({ path: dir });
    expect(result.plainSummary).toEqual([
      "No configuration file could be checked, so its risks are unknown.",
    ]);
  });

  it("A8: plain HTTP in an n8n workflow is not called an MCP server", () => {
    const out = plainSummary({
      findings: [
        finding("NIV-012", 'n8n node "Call API" calls a remote endpoint over unencrypted HTTP'),
      ],
    });
    expect(out).toEqual(["An n8n workflow sends data over plain HTTP, which is not encrypted."]);
  });

  it("A9: a shell MCP server that the client still asks about is not 'without asking'", () => {
    const asks = plainSummary({
      findings: [
        finding(
          "NIV-001",
          'MCP server "shell" appears to provide shell command execution',
          "The agent can run shell commands through this MCP server. Nothing in the scanned files pre-approves its tool calls, so the client asks before each call.",
        ),
      ],
    });
    expect(asks.join(" ")).not.toContain("without asking");
    expect(asks[0]).toBe(
      "An MCP server lets the agent run shell commands. One approval runs any command.",
    );
    const approved = plainSummary({
      findings: [
        finding(
          "NIV-001",
          'MCP server "shell" appears to provide shell command execution',
          "The agent can run shell commands through this MCP server without asking a human first (enableAllProjectMcpServers).",
        ),
      ],
    });
    expect(approved[0]).toContain("without asking");
    // The settings rule keeps its sentence.
    expect(
      plainSummary({
        findings: [finding("NIV-001", 'All shell commands are auto-approved ("Bash")')],
      }),
    ).toEqual(["An agent here can run any shell command without asking."]);
  });
});
