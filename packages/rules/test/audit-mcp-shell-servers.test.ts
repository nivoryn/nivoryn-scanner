import { describe, expect, it } from "vitest";
import { join } from "node:path";
import { scan } from "../../scanner/src/scan";

/**
 * Audit fx/m10-shell-servers (scanner-evasion, smaller misses): servers that give the agent a shell
 * were not recognised by their package or command. Each one was checked against its own
 * documentation: "claude mcp serve" exposes Claude Code's tools, Bash included, and leaves
 * confirmation to the connecting client; wcgw is a "shell and coding agent" with unfiltered shell
 * access; terminal-controller has an execute_command tool.
 */

const FIXTURES = join(__dirname, "../../../tests/fixtures/audit/mcp");
const TITLE = "appears to provide shell command execution";

async function shellServers(dir: string) {
  const result = await scan({ path: join(FIXTURES, dir), home: "/nonexistent-home" });
  expect(result.complete).toBe(true);
  return result.findings.filter((f) => f.ruleId === "NIV-001" && f.title.includes(TITLE));
}

describe("shell-capable servers known by package or command", () => {
  it("reports claude mcp serve, wcgw and terminal-controller as well as desktop-commander", async () => {
    const found = await shellServers("shell-servers-known");
    expect(found.map((f) => f.server).sort()).toEqual(["cc", "ctl", "tc", "wcgw"]);
    for (const f of found) expect(f.severity).toBe("HIGH");
    expect(found.find((f) => f.server === "cc")!.description).toContain("Bash");
  });

  it("does not report packages that only share a prefix, or other claude commands", async () => {
    expect(await shellServers("shell-servers-lookalike")).toEqual([]);
  });
});
