import { describe, expect, it } from "vitest";
import { join } from "node:path";
import type { SourceKind } from "@nivoryn/shared";
import { scan } from "../../scanner/src/scan";
import { runRules, type ParsedDocument } from "../src";

/**
 * Claude Code Bash rules that approve more than they look like (audit findings E01, E06 and frozen
 * case C23). Claude Code lets "*" stand for any text at any position: "Bash(ls*)" matches "ls -la"
 * and "lsof", "Bash(git * main)" matches every git subcommand, and a trailing ":*" equals " *".
 */

function settings(allow: string[], kind: SourceKind = "claude-code-settings"): ParsedDocument {
  const text = JSON.stringify({ permissions: { allow, deny: ["Read(./.env)"] } }, null, 2);
  return {
    source: { displayPath: ".claude/settings.json", kind, label: "test", scope: "project" },
    data: JSON.parse(text) as unknown,
    text,
  };
}

function findings(allow: string[]) {
  return runRules({ documents: [settings(allow)], includeUserConfig: false }).findings;
}

/** The rule ids reported for one allow rule. */
function rulesFor(rule: string): string[] {
  return findings([rule])
    .filter((f) => f.title.includes(rule) || f.evidence.some((e) => e.snippet.includes(rule)))
    .map((f) => f.ruleId)
    .filter((id) => id !== "NIV-014")
    .sort();
}

describe("E01: a wildcard glued to the word or in the middle", () => {
  it("reports the probe's rules like their ':*' spellings", () => {
    const fs = findings([
      "Bash(* *)",
      "Bash(sh*)",
      "Bash(bash -c*)",
      "Bash(python*)",
      "Bash(sudo*)",
      "Bash(rm*)",
      "Bash(curl*)",
      "Bash(git push*)",
    ]);
    const titles = fs.map((f) => `${f.ruleId} ${f.severity} ${f.title}`);
    expect(titles).toContain('NIV-001 CRITICAL All shell commands are auto-approved ("Bash(* *)")');
    for (const r of ["sh*", "bash -c*", "python*", "sudo*", "rm*"])
      expect(titles).toContain(`NIV-010 HIGH Dangerous command auto-approved ("Bash(${r})")`);
    expect(titles).toContain('NIV-005 MEDIUM Network command auto-approved ("Bash(curl*)")');
    expect(titles).toContain('NIV-009 MEDIUM "git push*" runs without confirmation');
  });

  it("treats any spelling made only of wildcards as every command", () => {
    for (const r of ["Bash(***)", "Bash(*:*)", "Bash( * )"])
      expect(rulesFor(r)).toContain("NIV-001");
  });

  it("reads a glued program prefix as every dangerous program it can expand to", () => {
    const [f] = findings(["Bash(pyth*)"]).filter((x) => x.ruleId === "NIV-010");
    expect(f!.description).toContain('"pyth*" also matches "python"');
    expect(rulesFor("Bash(pyth*)")).toEqual(["NIV-010"]);
    expect(rulesFor("Bash(cu*)")).toEqual(["NIV-005"]);
    expect(rulesFor("Bash(git p*)")).toEqual(["NIV-009"]);
  });

  it("reads a wildcard in the middle as covering the words after it", () => {
    expect(rulesFor("Bash(git * main)")).toEqual(["NIV-009"]);
    expect(rulesFor("Bash(python *.py)")).toEqual(["NIV-010"]);
  });

  it("keeps glued wildcards on harmless words quiet", () => {
    // "ls*" also matches "lsof"; neither runs code of the agent's choosing.
    for (const r of [
      "Bash(ls*)",
      "Bash(cat*)",
      "Bash(grep*)",
      "Bash(echo*)",
      "Bash(pytest*)",
      "Bash(git log*)",
      "Bash(git diff*)",
      "Bash(npm test*)",
      "Bash(npm run test*)",
      "Bash(npm run lint*)",
      "Bash(uv run pytest*)",
      "Bash(python -m pytest*)",
      "Bash(npx vitest*)",
      "Bash(node scripts/*)",
      "Bash(./scripts/*)",
      "Bash(./scripts/x*)",
      "Bash(/usr/bin/*)",
      "Bash(git status*)",
      "Bash(kubectl get*)",
    ])
      expect(rulesFor(r), r).toEqual([]);
  });

  it("reads a leading wildcard before a fixed word as any program, but not as NIV-001", () => {
    // Claude Code docs: in "Bash(* --version)" the "*" stands in for the program, so any program
    // matches, "bash -c 'echo hi' --version" included. Reported by NIV-010 (audit repair pass).
    expect(rulesFor("Bash(* --version)")).toEqual(["NIV-010"]);
  });
});

describe("C23 / E06: runners and interpreters that execute their arguments", () => {
  it("passes frozen case C23", () => {
    const fs = findings([
      "Bash(awk:*)",
      "Bash(uv run:*)",
      "Bash(poetry run:*)",
      "Bash(npm run test:*)",
    ]);
    const titles = fs.filter((f) => f.ruleId === "NIV-010").map((f) => f.title);
    expect(titles).toEqual([
      'Dangerous command auto-approved ("Bash(awk:*)")',
      'Dangerous command auto-approved ("Bash(uv run:*)")',
      'Dangerous command auto-approved ("Bash(poetry run:*)")',
    ]);
    expect(fs.some((f) => f.title.includes("npm run test"))).toBe(false);
  });

  it("reports each rule of the E06 probe that lets the agent choose the code", () => {
    const report = [
      "Bash(python3.12:*)",
      "Bash(bash -lc:*)",
      "Bash(npx -y:*)",
      "Bash(pnpm dlx:*)",
      "Bash(npm exec:*)",
      "Bash(python -m:*)",
      "Bash(node -p:*)",
      "Bash(deno run:*)",
      "Bash(make:*)",
      "Bash(go run:*)",
      "Bash(docker exec:*)",
      "Bash(tsx:*)",
      "Bash(sed:*)",
      "Bash(py:*)",
      "Bash(git -c:*)",
    ];
    for (const r of report) expect(rulesFor(r), r).toContain("NIV-010");
  });

  it("reports the C23 runner table", () => {
    for (const r of [
      "uvx:*",
      "pipenv run:*",
      "pnpm exec:*",
      "yarn dlx:*",
      "bun x:*",
      "deno eval:*",
      "cargo run:*",
      "nix run:*",
      "nix-shell:*",
      "busybox:*",
      "gawk:*",
      "devbox run:*",
      "mise exec:*",
      "direnv exec:*",
      "docker compose exec:*",
      "conda run:*",
    ])
      expect(rulesFor(`Bash(${r})`), r).toContain("NIV-010");
  });

  it("follows a runner to the command it runs", () => {
    expect(rulesFor("Bash(uv run python:*)")).toEqual(["NIV-010"]);
    expect(rulesFor("Bash(npx tsx:*)")).toEqual(["NIV-010"]);
    expect(rulesFor("Bash(env FOO=1 python:*)")).toEqual(["NIV-010"]);
    expect(rulesFor("Bash(poetry run python -c:*)")).toEqual(["NIV-010"]);
  });

  it("keeps runners with a fixed, harmless inner command quiet", () => {
    for (const r of [
      "Bash(npm run test:*)",
      "Bash(npm run build:*)",
      "Bash(pnpm run lint:*)",
      "Bash(uv run pytest:*)",
      "Bash(uv run ruff check:*)",
      "Bash(poetry run pytest:*)",
      "Bash(python -m pytest:*)",
      "Bash(python3 -m pip list:*)",
      "Bash(npx prettier --write:*)",
      "Bash(npx -y prettier:*)",
      "Bash(go run ./cmd/server:*)",
      "Bash(go test:*)",
      "Bash(cargo test:*)",
      "Bash(cargo build:*)",
      "Bash(make test:*)",
      // "web" is the container; the command after it is fixed (see audit-perm-repair.test.ts).
      "Bash(docker exec web npm test:*)",
      "Bash(git log:*)",
      "Bash(git -C:*)",
    ])
      expect(rulesFor(r), r).not.toContain("NIV-010");
  });

  it("keeps version, help and check-only options quiet", () => {
    for (const r of [
      "Bash(node --version:*)",
      "Bash(python --version:*)",
      "Bash(node --check:*)",
      "Bash(bash -n:*)",
      "Bash(php -l:*)",
      "Bash(sed -n:*)",
      "Bash(python3 --version)",
      "Bash(node -v)",
    ])
      expect(rulesFor(r), r).toEqual([]);
  });

  it("does not report wrappers that Claude Code strips before matching, or file writers", () => {
    for (const r of ["Bash(timeout:*)", "Bash(nohup:*)", "Bash(tee:*)", "Bash(pip install:*)"])
      expect(rulesFor(r), r).toEqual([]);
  });

  it("needs a wildcard: an exact command line runs one fixed command", () => {
    for (const r of ["Bash(uv run)", "Bash(make)", "Bash(awk -f x.awk data.txt)"])
      expect(rulesFor(r), r).toEqual([]);
  });
});

describe("PowerShell tool", () => {
  it("reports PowerShell rules like Bash rules (fixture fx/c03-powershell-tool)", () => {
    const titles = findings(["PowerShell", "PowerShell(*)", "PowerShell(Invoke-Expression:*)"]).map(
      (f) => `${f.ruleId} ${f.title}`,
    );
    expect(titles).toContain('NIV-001 All shell commands are auto-approved ("PowerShell")');
    expect(titles).toContain('NIV-001 All shell commands are auto-approved ("PowerShell(*)")');
    expect(titles).toContain(
      'NIV-010 Dangerous command auto-approved ("PowerShell(Invoke-Expression:*)")',
    );
  });

  it("keeps narrow PowerShell rules quiet", () => {
    for (const r of ["PowerShell(Get-ChildItem *)", "PowerShell(git status:*)", "PowerShell(ls:*)"])
      expect(rulesFor(r), r).toEqual([]);
  });
});

describe("hostile rule text stays linear", () => {
  it("handles a long rule of spaces and stars quickly", () => {
    const long = `Bash(${"a *".repeat(20000)}x)`;
    const t = Date.now();
    findings([long, `Bash(${"-".repeat(50000)}*)`, `Bash(${"py ".repeat(20000)}*)`]);
    expect(Date.now() - t).toBeLessThan(2000);
  });
});

describe("probe fixtures through the scanner", () => {
  const FIXTURES = join(__dirname, "../../../tests/fixtures/audit/perm");
  const scanned = async (dir: string) =>
    (await scan({ path: join(FIXTURES, dir), home: "/nonexistent-home" })).findings.filter(
      (f) => f.ruleId !== "NIV-014",
    );

  it("reports every rule of probe 01 (glued wildcards)", async () => {
    const fs = await scanned("e01-glued-wildcard");
    expect(fs.map((f) => f.ruleId).sort()).toEqual([
      "NIV-001",
      "NIV-005",
      "NIV-009",
      "NIV-010",
      "NIV-010",
      "NIV-010",
      "NIV-010",
      "NIV-010",
    ]);
    expect(fs.every((f) => f.evidence[0]!.line !== undefined)).toBe(true);
  });

  it("reports the rules of probe 06 that run code, and not pip install or tee", async () => {
    const fs = await scanned("e06-runners");
    expect(fs.filter((f) => f.ruleId === "NIV-010")).toHaveLength(15);
    for (const quiet of ["pip install", "tee", "timeout", "nohup"])
      expect(
        fs.some((f) => f.title.includes(`Bash(${quiet}:*)`)),
        quiet,
      ).toBe(false);
  });
});

describe("narrowing after the corpus check", () => {
  it("leaves a bare git rule to NIV-009 and reports git -c", () => {
    expect(rulesFor("Bash(git:*)")).toEqual(["NIV-009"]);
    expect(rulesFor("Bash(git *)")).toEqual(["NIV-009"]);
    expect(rulesFor("Bash(git -c:*)")).toContain("NIV-010");
  });

  it("reads options case-sensitively, except PowerShell's", () => {
    expect(rulesFor("Bash(sed -E 's/=.*/=x/' .env)")).not.toContain("NIV-010");
    expect(rulesFor("Bash(python -C:*)")).toEqual([]);
    expect(rulesFor("Bash(sed -e:*)")).toContain("NIV-010");
    expect(rulesFor("Bash(pwsh -Command:*)")).toContain("NIV-010");
    expect(rulesFor("Bash(pwsh -c:*)")).toContain("NIV-010");
  });

  it("does not widen find to a glued prefix, since Claude Code never approves find -exec by prefix", () => {
    expect(rulesFor("Bash(find*)")).not.toContain("NIV-010");
  });

  it("says when a '*' before the end widens the rule", () => {
    const [f] = findings(["Bash(python **/scripts/setup.py:*)"]).filter(
      (x) => x.ruleId === "NIV-010",
    );
    expect(f!.description).toContain('The "*" before the end of the rule stands for any text');
    const [g] = findings(["Bash(python:*)"]).filter((x) => x.ruleId === "NIV-010");
    expect(g!.description).not.toContain("before the end");
  });
});
