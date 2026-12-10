import { afterEach, beforeAll, afterAll, describe, expect, it } from "vitest";
import { mkdir, mkdtemp, rm, writeFile } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { runCli, teamLoader, TEAM_NOT_INSTALLED } from "../src/cli";
import { remoteFromGitConfig, remoteName, repoRemote, scanContext } from "../src/context";

const RISKY = join(__dirname, "../../../tests/fixtures/projects/risky-agency-project");
const NOW = new Date("2026-12-10T12:00:00Z");
let tmp: string;

beforeAll(async () => {
  tmp = await mkdtemp(join(tmpdir(), "nivoryn-ctx-"));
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

describe("scan context (--owner / --device / --team)", () => {
  it("adds no context block unless a label is given", async () => {
    expect(await scanContext({}, {}, tmp, NOW)).toBeUndefined();
    const r = await run(["scan", "--path", RISKY, "--format", "json"]);
    expect(JSON.parse(r.stdout).context).toBeUndefined();
  });

  it("adds owner, device, team and scan time from flags", async () => {
    const r = await run([
      "scan",
      "--path",
      RISKY,
      "--format",
      "json",
      "--owner",
      "ana@example.com",
      "--device",
      "ana-mbp",
      "--team",
      "payments",
    ]);
    const ctx = JSON.parse(r.stdout).context;
    expect(ctx).toMatchObject({ owner: "ana@example.com", device: "ana-mbp", team: "payments" });
    expect(Date.parse(ctx.scannedAt)).not.toBeNaN();
  });

  it("reads the NIVORYN_* environment variables; flags win", async () => {
    const env = { NIVORYN_OWNER: "env@example.com", NIVORYN_DEVICE: "box", NIVORYN_TEAM: "data" };
    expect(await scanContext({}, env, tmp, NOW)).toEqual({
      owner: "env@example.com",
      device: "box",
      team: "data",
      scannedAt: NOW.toISOString(),
    });
    expect((await scanContext({ owner: "flag@example.com" }, env, tmp, NOW))?.owner).toBe(
      "flag@example.com",
    );
  });

  it("strips escape codes, masks secrets and refuses over-long labels", async () => {
    const token = ["ghp", "_", "Z9y8X7w6V5u4T3s2R1q0P9o8N7m6L5k4J3i2"].join("");
    const ctx = await scanContext({ owner: `a\u001b[31mb`, device: token }, {}, tmp, NOW);
    expect(ctx?.owner).toBe("ab");
    expect(ctx?.device).not.toContain(token);
    await expect(scanContext({ team: "x".repeat(201) }, {}, tmp, NOW)).rejects.toThrow(
      /longer than 200/,
    );
    const r = await run(["scan", "--path", RISKY, "--format", "json", "--owner", "y".repeat(500)]);
    expect(r.code).toBe(2);
  });

  it("records the repository remote without credentials", async () => {
    expect(remoteName("https://user:s3cret@github.com:443/acme/app.git?x=1")).toBe(
      "github.com/acme/app",
    );
    expect(remoteName("git@gitlab.example.com:group/sub/app.git")).toBe(
      "gitlab.example.com/group/sub/app",
    );
    expect(remoteName("ssh://git@host.example/acme/app")).toBe("host.example/acme/app");
    expect(remoteName("file:///srv/repo.git")).toBeUndefined();
    expect(remoteName("/srv/repo.git")).toBeUndefined();
    expect(remoteName("C:/repos/app")).toBeUndefined();
    const config = `[core]\n\tbare = false\n[remote "upstream"]\n\turl = https://github.com/up/app.git\n[remote "origin"]\n\turl = https://x-access-token:abc@github.com/acme/app.git\n`;
    expect(remoteFromGitConfig(config)).toBe("github.com/acme/app");
    const repo = join(tmp, "repo");
    await mkdir(join(repo, ".git"), { recursive: true });
    await writeFile(join(repo, ".git", "config"), config);
    expect(await repoRemote(repo)).toBe("github.com/acme/app");
    expect((await scanContext({ owner: "a" }, {}, repo, NOW))?.repo).toBe("github.com/acme/app");
    expect(await repoRemote(join(tmp, "missing"))).toBeUndefined();
  });
});

describe("scan inventory", () => {
  it("lists MCP servers, pinning, auth, permission modes and hooks without values", async () => {
    const r = await run(["scan", "--path", RISKY, "--format", "json"]);
    const inv = JSON.parse(r.stdout).inventory;
    const byName = Object.fromEntries(inv.mcpServers.map((s: { name: string }) => [s.name, s]));
    expect(byName.github).toMatchObject({
      transport: "stdio",
      pinning: "pinned",
      version: "2025.4.8",
    });
    expect(byName.filesystem).toMatchObject({ pinning: "unpinned" });
    expect(byName.browser).toMatchObject({ pinning: "unpinned" });
    expect(byName.crm).toMatchObject({
      transport: "http",
      host: "crm-mcp.client-internal.example",
      auth: false,
    });
    expect(inv.permissions.length).toBeGreaterThan(0);
    expect(inv.permissions.some((p: { allow: number }) => p.allow >= 6)).toBe(true);
    expect(r.stdout).not.toContain("ghp_EXAMPLEexampleEXAMPLEexample00000000");
  });
});

describe("nivoryn team (lazy-loaded)", () => {
  const original = teamLoader.load;
  afterEach(() => {
    teamLoader.load = original;
  });

  it("says Team is a pilot when the team package is absent, and exits 2", async () => {
    teamLoader.load = async () => {
      throw new Error("Cannot find package '@nivoryn/team'");
    };
    const r = await run(["team", "merge", "x"]);
    expect(r.code).toBe(2);
    expect(r.stderr).toContain(TEAM_NOT_INSTALLED.trim());
    // @nivoryn/team is not published yet: point to the pilot page, never to an install command.
    expect(TEAM_NOT_INSTALLED).toContain("https://getnivoryn.com/team");
    expect(TEAM_NOT_INSTALLED).not.toMatch(/npm i(nstall)?\b|npx @nivoryn/);
  });

  it("passes the remaining arguments to the team package", async () => {
    let seen: string[] = [];
    teamLoader.load = async () => ({
      runTeam: async (argv: string[]) => {
        seen = argv;
        return 7;
      },
    });
    const r = await run(["team", "policy", "check", "org.json", "--policy", "p.json"]);
    expect(r.code).toBe(7);
    expect(seen).toEqual(["policy", "check", "org.json", "--policy", "p.json"]);
  });
});
