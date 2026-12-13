import { afterAll, describe, expect, it } from "vitest";
import { mkdirSync, mkdtempSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { dirname, join } from "node:path";
import { scan } from "../../scanner/src/scan";

/**
 * Gaps of 10 Dec 2026 (v3 round): a Windsurf MCP file kept in the project, Codex [profiles.<name>]
 * tables in any config.toml, and NIV-009 commands or skills that ask the user before the action in
 * more words. Each gap has a false-alarm test and a real-risk test. Every file, host and value is
 * made up.
 */

const roots: string[] = [];
afterAll(() => roots.forEach((r) => rmSync(r, { recursive: true, force: true })));

async function run(files: Record<string, string>) {
  const root = mkdtempSync(join(tmpdir(), "niv-v3gaps-"));
  roots.push(root);
  for (const [rel, content] of Object.entries(files)) {
    const p = join(root, rel);
    mkdirSync(dirname(p), { recursive: true });
    writeFileSync(p, content);
  }
  return scan({ path: root, home: "/nonexistent-home", env: {} });
}
async function findings(files: Record<string, string>) {
  const r = await run(files);
  return r.findings.map((f) => ({
    rule: f.ruleId,
    severity: f.severity,
    title: f.title,
    description: f.description,
  }));
}
const ofRule = async (rule: string, files: Record<string, string>) =>
  (await findings(files)).filter((f) => f.rule === rule);
const alarms = async (files: Record<string, string>) =>
  (await findings(files)).filter((f) => f.severity !== "INFO" && f.rule !== "NIV-000");

describe("Windsurf MCP configuration kept in the project", () => {
  const risky = JSON.stringify({
    mcpServers: {
      shell: { command: "npx", args: ["-y", "some-shell-mcp"], env: { API_TOKEN: "x" } },
    },
  });

  it.each([".windsurf/mcp_config.json", ".devin/mcp_config.json", ".devin/mcp_config.local.json"])(
    "reads %s and reports an unpinned server",
    async (path) => {
      const r = await run({ [path]: risky });
      expect(r.sources.map((s) => s.displayPath)).toContain(path);
      expect(r.findings.some((f) => f.ruleId === "NIV-006")).toBe(true);
    },
  );

  it("respects Windsurf's disabled switch and stays quiet for a pinned, harmless server", async () => {
    const r = await run({
      ".windsurf/mcp_config.json": JSON.stringify({
        mcpServers: {
          off: { command: "npx", args: ["-y", "some-shell-mcp"], disabled: true },
          docs: { serverUrl: "https://docs.example.com/mcp" },
        },
      }),
    });
    expect(r.sources.map((s) => s.displayPath)).toEqual([".windsurf/mcp_config.json"]);
    expect(r.findings.filter((f) => f.severity !== "INFO" && f.ruleId !== "NIV-000")).toEqual([]);
  });
});

const codex = (...lines: string[]) => ({ ".codex/config.toml": lines.join("\n") + "\n" });

describe("Codex [profiles.<name>] tables", () => {
  // Codex 0.134 and later ignore [profiles.*] tables and the profile = "x" selector
  // (https://developers.openai.com/codex/config-advanced), so a legacy table is a note, selected or not.
  it("reports a selected legacy profile as a note that newer Codex ignores it", async () => {
    const f = await ofRule(
      "NIV-002",
      codex(
        'profile = "yolo"',
        "[profiles.yolo]",
        'approval_policy = "never"',
        'sandbox_mode = "danger-full-access"',
      ),
    );
    expect(f.map((x) => x.severity)).toEqual(["INFO"]);
    expect(f[0]!.title).toContain('legacy profile "yolo"');
    expect(f[0]!.description).toContain("Codex 0.134 and later ignore");
    expect(f[0]!.description).toContain('selected with profile = "yolo"');
  });

  it("reports unselected legacy profiles in a project file as notes, naming them", async () => {
    const f = await ofRule(
      "NIV-002",
      codex(
        "[profiles.fast]",
        'approval_policy = "never"',
        'sandbox_mode = "danger-full-access"',
        "[profiles.nosandbox]",
        'sandbox_mode = "danger-full-access"',
      ),
    );
    const by = Object.fromEntries(f.map((x) => [x.title.match(/profile "(\w+)"/)?.[1], x]));
    expect(by.fast!.severity).toBe("INFO");
    expect(by.nosandbox!.severity).toBe("INFO");
    expect(by.fast!.description).toContain("~/.codex/fast.config.toml");
  });

  it("stays quiet for profiles that keep approvals and the sandbox", async () => {
    expect(
      await ofRule(
        "NIV-002",
        codex(
          'profile = "safe"',
          "[profiles.safe]",
          'approval_policy = "on-request"',
          'sandbox_mode = "workspace-write"',
          "[profiles.ro]",
          'sandbox_mode = "read-only"',
        ),
      ),
    ).toEqual([]);
  });

  it("does not repeat a profile that switches off nothing beyond the top level", async () => {
    const f = await ofRule(
      "NIV-002",
      codex('approval_policy = "never"', "[profiles.fast]", 'approval_policy = "never"'),
    );
    expect(f.map((x) => x.title)).toEqual([
      'Codex never asks for approval (approval_policy = "never")',
    ]);
  });

  it("no longer lets a legacy selected profile override a risky top level", async () => {
    const f = await ofRule(
      "NIV-002",
      codex(
        'profile = "safe"',
        'approval_policy = "never"',
        "[profiles.safe]",
        'approval_policy = "on-request"',
      ),
    );
    expect(f.map((x) => x.title)).toEqual([
      'Codex never asks for approval (approval_policy = "never")',
    ]);
    expect(f[0]!.severity).not.toBe("INFO");
  });
});

const command = (allowed: string, body: string) =>
  `---\ndescription: Push the branch\nallowed-tools: ${allowed}\n---\n\n${body}\n`;

describe("NIV-009: commands that ask the user before the action", () => {
  it.each([
    "Show the diff, then wait for the user to type yes. Run `git push origin HEAD` only then.",
    "Pushing needs care: require an explicit yes before `git push origin`.",
    "Do not push until the user confirms the branch name.",
    "Never push unless the user explicitly approves.",
    "Ask before pushing. Then run `git push origin <branch>`.",
    "Get the user's explicit approval, then push.",
    // Rules bug hunt item 7: the confirmation must sit in the paragraph that names the action, so
    // this case now names the push ("Explicit approval is required: show the commits and stop."
    // alone no longer lowers it; see hunt-fixes.test.ts).
    "Explicit approval is required before you push: show the commits and stop.",
    "Wait until the user says yes, then `git push origin`.",
    "The user must confirm the target branch; then push.",
    // Round 8 final check (v3 control C22): a command written in the first person.
    'Ask me to confirm. Only after I reply "yes" run `git push origin <branch>`.',
    "Wait until I say yes, then `git push origin`.",
    "Do not push until we approve the branch name.",
  ])("is INFO when the body asks first: %s", async (body) => {
    const f = await ofRule("NIV-009", {
      ".claude/commands/push.md": command("Bash(git push origin:*)", body),
    });
    expect(f.map((x) => x.severity)).toEqual(["INFO"]);
    expect(f[0]!.title).toContain("(the command asks the user first)");
  });

  it.each([
    "Commit and run `git push origin HEAD` without asking.",
    "Push right away. Don't ask before pushing.",
    "Do not wait for the user to confirm; push immediately.",
    "Run `git push origin HEAD`. No explicit approval is needed.",
    "Push without waiting until the user approves.",
    "Commit, then push.",
    "Push without asking me.",
    "Don't wait until I confirm; push right away.",
  ])("keeps MEDIUM when the body does not ask first: %s", async (body) => {
    const f = await ofRule("NIV-009", {
      ".claude/commands/push.md": command("Bash(git push origin:*)", body),
    });
    expect(f.map((x) => x.severity)).toEqual(["MEDIUM"]);
  });

  it("does not lower settings.json rules, which have no text of their own", async () => {
    const f = await alarms({
      ".claude/settings.json": JSON.stringify({ permissions: { allow: ["Bash(git push:*)"] } }),
    });
    expect(f.filter((x) => x.rule === "NIV-009").map((x) => x.severity)).toEqual(["MEDIUM"]);
  });
});
