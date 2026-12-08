import { describe, expect, it } from "vitest";
import { runRules, type ParsedDocument } from "../src";

/**
 * NIV-010 severity tiers: a bare package manager or build tool ("npm:*", "make:*") runs code only
 * through a sub-command or project script and is MEDIUM; an interpreter or an explicit runner
 * ("python:*", "npm exec:*", "docker compose exec:*") is HIGH.
 */
function niv010(rule: string): string | undefined {
  const text = JSON.stringify({ permissions: { allow: [rule], deny: ["Read(./.env)"] } });
  const doc: ParsedDocument = {
    source: {
      displayPath: ".claude/settings.json",
      kind: "claude-code-settings",
      label: "t",
      scope: "project",
    },
    data: JSON.parse(text) as unknown,
    text,
  };
  return runRules({ documents: [doc], includeUserConfig: false }).findings.find(
    (f) => f.ruleId === "NIV-010",
  )?.severity;
}

describe("NIV-010 severity tiers", () => {
  it.each([
    "Bash(npm:*)",
    "Bash(pnpm:*)",
    "Bash(make:*)",
    "Bash(sed:*)",
    "Bash(cargo *)",
    "Bash(npm*)",
    "Bash(docker compose:*)",
  ])("%s is MEDIUM", (rule) => expect(niv010(rule)).toBe("MEDIUM"));
  it.each([
    "Bash(python:*)",
    "Bash(awk:*)",
    "Bash(npm exec:*)",
    "Bash(npx tsx:*)",
    "Bash(docker compose exec:*)",
    "Bash(uv run:*)",
    "Bash(bash:*)",
  ])("%s is HIGH", (rule) => expect(niv010(rule)).toBe("HIGH"));
  it("still reports nothing for an exact command", () => {
    expect(niv010("Bash(npm test)")).toBeUndefined();
  });
});
