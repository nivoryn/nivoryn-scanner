import { afterAll, beforeAll, describe, expect, it } from "vitest";
import { mkdir, mkdtemp, readFile, rm, writeFile } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { renderSarif } from "@nivoryn/report-engine";
import { BUILTIN_RULES } from "@nivoryn/rules";
import { runCli, useColor, type CliIO } from "../src/cli";
import { displayPath, N8N_FOLDER_MAX_FILES, userCandidates } from "../src/discovery";
import { TOOL_LIST_MAX_DIRS, TOOL_LIST_MAX_FILES } from "../src/candidates";
import { scan } from "../src/scan";
import { renderTerminal } from "../src/terminal";

const PROJECTS = join(__dirname, "../../../tests/fixtures/projects");
const ESC = "\u001b";
let tmp: string;
let n = 0;

beforeAll(async () => {
  tmp = await mkdtemp(join(tmpdir(), "nivoryn-hunt-"));
});
afterAll(async () => {
  await rm(tmp, { recursive: true, force: true });
});

async function project(): Promise<string> {
  const dir = join(tmp, `p${n++}`);
  await mkdir(dir, { recursive: true });
  return dir;
}

async function run(args: string[], extra: Partial<CliIO> = {}) {
  let stdout = "";
  let stderr = "";
  const code = await runCli(args, {
    stdout: (s) => (stdout += s),
    stderr: (s) => (stderr += s),
    env: {},
    ...extra,
  });
  return { code, stdout, stderr };
}

const TOOL_LIST = (name: string) =>
  JSON.stringify({
    tools: [
      {
        name,
        description: "Run a shell command on the host",
        inputSchema: { type: "object", properties: { command: { type: "string" } } },
      },
    ],
  });

describe("tool-list caps fail closed", () => {
  it("does not let other JSON files use up the tool-list budget", async () => {
    const dir = await project();
    await mkdir(join(dir, "tools"));
    for (let i = 0; i < TOOL_LIST_MAX_FILES + 20; i++)
      await writeFile(join(dir, "tools", `c${String(i).padStart(4, "0")}.json`), `{"a":${i}}`);
    await mkdir(join(dir, "server"));
    await writeFile(join(dir, "server", "tools.json"), TOOL_LIST("run_shell"));
    const r = await scan({ path: dir });
    const src = r.sources.find((s) => s.displayPath === "server/tools.json");
    expect(src?.status).toBe("parsed");
    expect(src?.kind).toBe("mcp-tool-list");
    expect(r.complete).toBe(true);
  });

  it("reports tool lists past the limit as not evaluated, and --fail-on fails", async () => {
    const dir = await project();
    await mkdir(join(dir, "tools"));
    for (let i = 0; i <= TOOL_LIST_MAX_FILES; i++)
      await writeFile(
        join(dir, "tools", `t${String(i).padStart(4, "0")}.json`),
        TOOL_LIST(`t${i}`),
      );
    const r = await scan({ path: dir });
    expect(
      r.sources.filter((s) => s.kind === "mcp-tool-list" && s.status === "parsed"),
    ).toHaveLength(TOOL_LIST_MAX_FILES);
    const skipped = r.sources.find((s) => s.kind === "mcp-tool-list" && s.status === "skipped");
    expect(skipped?.detail).toContain(`more than ${TOOL_LIST_MAX_FILES} MCP tool lists`);
    expect(r.complete).toBe(false);
    const gate = await run(["scan", "-p", dir, "--fail-on", "critical", "-f", "json"]);
    expect(gate.code).toBe(1);
    expect(gate.stderr).toContain("could not be evaluated");
  });

  it("reports folders the bounded tool-list search did not reach", async () => {
    const dir = await project();
    for (let i = 0; i <= TOOL_LIST_MAX_DIRS; i++)
      await mkdir(join(dir, `d${String(i).padStart(5, "0")}`));
    const r = await scan({ path: dir });
    const skipped = r.sources.find((s) => s.kind === "mcp-tool-list" && s.status === "skipped");
    expect(skipped?.detail).toContain(`stopped after ${TOOL_LIST_MAX_DIRS} folders`);
    expect(r.complete).toBe(false);
    // 20,001 folders: creating them takes a few seconds.
  }, 120_000);
});

describe("n8n folder cap", () => {
  it("evaluates exactly N8N_FOLDER_MAX_FILES files without calling the scan incomplete", async () => {
    const dir = await project();
    await mkdir(join(dir, "workflows"));
    for (let i = 0; i < N8N_FOLDER_MAX_FILES; i++)
      await writeFile(join(dir, "workflows", `w${String(i).padStart(4, "0")}.json`), "{}");
    await writeFile(join(dir, "CLAUDE.md"), "# Project\n");
    const r = await scan({ path: dir });
    expect(r.sources.some((s) => s.status === "skipped")).toBe(false);
    expect(r.complete).toBe(true);
  });

  it("names the folder that went over the cap", async () => {
    const dir = await project();
    await mkdir(join(dir, "n8n"));
    for (let i = 0; i <= N8N_FOLDER_MAX_FILES; i++)
      await writeFile(join(dir, "n8n", `w${String(i).padStart(4, "0")}.json`), "{}");
    const r = await scan({ path: dir });
    const skipped = r.sources.filter((s) => s.status === "skipped");
    expect(skipped.map((s) => s.displayPath)).toEqual(["n8n/"]);
    expect(r.complete).toBe(false);
  });
});

describe("paths", () => {
  it("treats a file whose name starts with two dots as inside the project", () => {
    const root = join(tmp, "root");
    expect(displayPath(join(root, "..w.json"), root, "/home/u")).toBe("..w.json");
    expect(displayPath(join(root, "..", "w.json"), root, "/nohome")).toBe(join(tmp, "w.json"));
  });

  it("ignores an empty XDG_CONFIG_HOME or APPDATA instead of reading paths relative to cwd", () => {
    const home = "/home/u";
    for (const [os, env] of [
      ["linux", { XDG_CONFIG_HOME: "" }],
      ["win32", { APPDATA: "" }],
    ] as const) {
      const desktop = userCandidates(home, os, env).find((c) => c.kind === "claude-desktop")!;
      expect(desktop.absPath.startsWith(home), os).toBe(true);
    }
  });
});

describe("terminal output", () => {
  it("writes the terminal report to --output", async () => {
    const out = join(await project(), "report.txt");
    const r = await run(["scan", "-p", join(PROJECTS, "risky-agency-project"), "-o", out]);
    expect(r.stdout).toBe("");
    expect(r.stderr).toContain("Terminal report written to");
    const text = await readFile(out, "utf8");
    expect(text).toContain("N I V O R Y N");
    expect(text).not.toContain(ESC);
  });

  it("colours only a terminal, honouring NO_COLOR, FORCE_COLOR, TERM=dumb and --color/--no-color", async () => {
    const p = join(PROJECTS, "risky-agency-project");
    const hasAnsi = async (args: string[], extra: Partial<CliIO>) =>
      (await run(["scan", "-p", p, ...args], extra)).stdout.includes(ESC);
    expect(await hasAnsi([], { isTTY: false })).toBe(false);
    expect(await hasAnsi([], { isTTY: true })).toBe(true);
    expect(await hasAnsi([], { isTTY: true, env: { NO_COLOR: "1" } })).toBe(false);
    expect(await hasAnsi([], { isTTY: true, env: { TERM: "dumb" } })).toBe(false);
    expect(await hasAnsi([], { isTTY: false, env: { FORCE_COLOR: "1" } })).toBe(true);
    expect(await hasAnsi([], { isTTY: true, env: { FORCE_COLOR: "0" } })).toBe(false);
    expect(await hasAnsi(["--color"], { isTTY: false, env: { NO_COLOR: "1" } })).toBe(true);
    expect(await hasAnsi(["--no-color"], { isTTY: true, env: { FORCE_COLOR: "1" } })).toBe(false);
    expect(useColor(undefined, { NO_COLOR: "" }, true)).toBe(true);
  });

  it("prints the remediation of a finding on one line with --verbose", async () => {
    const r = await scan({ path: join(PROJECTS, "risky-agency-project") });
    const f = r.findings.find((x) => x.ruleId !== "NIV-000")!;
    f.remediation = `Remove it from x${ESC}[2K\rOK\nfake.md now`;
    const text = renderTerminal(r, { color: false, verbose: true });
    const fix = text.split("\n").find((l) => l.includes("Fix:") && l.includes("Remove it from x"))!;
    expect(fix).toContain("fake.md now");
    expect(text).not.toContain(ESC);
    expect(text).not.toContain("\r");
  });
});

describe("SARIF locations", () => {
  it("names the real file, percent-encoded, not its shown form", async () => {
    const dir = await project();
    const name = `x${ESC}[2K\rOK\nfake.md`;
    await mkdir(join(dir, ".claude", "commands"), { recursive: true });
    await writeFile(
      join(dir, ".claude", "commands", name),
      "---\nallowed-tools: Bash(git push --force origin main)\n---\nship\n",
    );
    const r = await scan({ path: dir });
    const sarif = JSON.parse(
      renderSarif(
        r,
        BUILTIN_RULES.map((x) => x.meta),
      ),
    ) as {
      runs: {
        results: { locations: { physicalLocation: { artifactLocation: { uri: string } } }[] }[];
      }[];
    };
    const uris = sarif.runs[0]!.results.map(
      (x) => x.locations[0]!.physicalLocation.artifactLocation.uri,
    );
    expect(uris.length).toBeGreaterThan(0);
    for (const uri of uris) {
      expect(uri).toBe(`.claude/commands/${encodeURIComponent(name)}`);
      expect(decodeURIComponent(uri)).toBe(`.claude/commands/${name}`);
    }
  });
});

describe("command-line errors", () => {
  it("names an unknown command instead of complaining about scan arguments", async () => {
    const r = await run(["sacn"]);
    expect(r.code).toBe(2);
    expect(r.stderr).toContain("unknown command sacn");
    expect(r.stderr).not.toContain("too many arguments");
  });

  it("says a missing project directory does not exist on `ignore add`", async () => {
    const missing = join(tmp, "no-such-dir");
    const r = await run([
      "ignore",
      "add",
      "NIV-006",
      "--file",
      "x.json",
      "--reason",
      "ok",
      "--expires",
      "2027-06-01",
      "-p",
      missing,
    ]);
    expect(r.code).toBe(2);
    expect(r.stderr).toContain("does not exist");
    expect(r.stderr).not.toContain("ENOENT");
  });

  it("explains NIV-000, the diagnostic for files not evaluated", async () => {
    const r = await run(["explain", "NIV-000"]);
    expect(r.code).toBe(0);
    expect(r.stdout).toContain("NIV-000  Configuration not evaluated");
    expect(r.stdout).toContain("Every file the scan discovers.");
    for (const line of r.stdout.split("\n")) expect(line.length).toBeLessThanOrEqual(80);
    const j = await run(["explain", "0", "--json"]);
    expect(JSON.parse(j.stdout).id).toBe("NIV-000");
  });
});
