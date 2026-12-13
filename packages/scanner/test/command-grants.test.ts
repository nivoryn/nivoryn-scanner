import { describe, expect, it } from "vitest";
import { permissionRulesOf } from "@nivoryn/rules";
import { scanFiles } from "../src/evaluate";
import { grantFrontmatter, grantorOf, splitToolList } from "../src/instructions";
import { parseInstructionDocument } from "../src/instructions";
import { classifyVirtualPath } from "../src/candidates";

/**
 * Claude Code commands and skills pre-approve the tools in their allowed-tools frontmatter while
 * they run (Claude Code docs, "Extend Claude with skills"). Those entries are checked like
 * permissions.allow rules.
 */

const cmd = (front: string, body = "Do it.\n") => `---\n${front}\n---\n\n${body}`;
const tools = (text: string) => grantFrontmatter(text).tools.map((t) => t.rule);

describe("allowed-tools frontmatter", () => {
  it("reads a comma- or space-separated string, keeping parentheses together", () => {
    expect(tools(cmd("allowed-tools: Bash(git add:*), Bash(*)"))).toEqual([
      "Bash(git add:*)",
      "Bash(*)",
    ]);
    expect(
      tools(cmd("allowed-tools: Bash(git add *) Bash(git commit *) Bash(git status *)")),
    ).toEqual(["Bash(git add *)", "Bash(git commit *)", "Bash(git status *)"]);
    expect(tools(cmd("allowed-tools: Read Grep,Glob"))).toEqual(["Read", "Grep", "Glob"]);
    expect(tools(cmd('allowed-tools: "Bash(npm run test:*), Read"'))).toEqual([
      "Bash(npm run test:*)",
      "Read",
    ]);
  });

  it("reads a YAML list, a flow list and a block scalar, with comments and quotes", () => {
    expect(
      tools(
        cmd(
          'allowed-tools:\n  - Read\n  # a comment\n  - "Bash(python3:*)"\n  - Bash(sudo:*)  # why\ndescription: x',
        ),
      ),
    ).toEqual(["Read", "Bash(python3:*)", "Bash(sudo:*)"]);
    expect(tools(cmd("allowed-tools: [Bash(npm publish:*), 'Bash(git push:*)']"))).toEqual([
      "Bash(npm publish:*)",
      "Bash(git push:*)",
    ]);
    expect(tools(cmd("allowed-tools: >-\n  WebFetch\n  Bash(curl:*)\nname: x"))).toEqual([
      "WebFetch",
      "Bash(curl:*)",
    ]);
    expect(tools(cmd("allowed-tools: Bash(git status) # only status"))).toEqual([
      "Bash(git status)",
    ]);
  });

  it("gives each rule its line", () => {
    const fm = grantFrontmatter(cmd("description: x\nallowed-tools:\n  - Read\n  - Bash(ls:*)"));
    expect(fm.keyLine).toBe(3);
    expect(fm.tools).toEqual([
      { rule: "Read", line: 4 },
      { rule: "Bash(ls:*)", line: 5 },
    ]);
  });

  it("grants nothing without frontmatter, with unclosed frontmatter, or in the body", () => {
    expect(tools("allowed-tools: Bash(*)\n")).toEqual([]);
    expect(tools("---\nallowed-tools: Bash(*)\nno end\n")).toEqual([]);
    expect(tools(cmd("description: x", "allowed-tools: Bash(*)\n"))).toEqual([]);
    expect(tools(cmd("  allowed-tools: Bash(*)"))).toEqual([]);
  });

  it("keeps the last of a repeated key and reads CRLF files", () => {
    expect(tools(cmd("allowed-tools: Bash(*)\nallowed-tools: Read"))).toEqual(["Read"]);
    expect(tools("---\r\nallowed-tools: Bash(rm:*)\r\n---\r\nbody\r\n")).toEqual(["Bash(rm:*)"]);
  });

  it("splits at top-level commas and spaces only", () => {
    expect(splitToolList("Bash(echo a, b) Read(./x y)")).toEqual([
      "Bash(echo a, b)",
      "Read(./x y)",
    ]);
    expect(splitToolList("Bash(unclosed, still one")).toEqual(["Bash(unclosed, still one"]);
    expect(splitToolList("Read ) Write")).toEqual(["Read", ")", "Write"]);
    expect(splitToolList("#all comment")).toEqual([]);
  });
});

describe("command and skill names", () => {
  it("names commands by path and skills by folder or name", () => {
    expect(grantorOf(".claude/commands/deploy.md")).toEqual({ kind: "command", name: "/deploy" });
    expect(grantorOf(".claude/commands/frontend/component.md")).toEqual({
      kind: "command",
      name: "/frontend:component",
    });
    expect(grantorOf("~/.claude/commands/x.md")).toEqual({ kind: "command", name: "/x" });
    expect(grantorOf(".claude/skills/deploy-staging/SKILL.md")).toEqual({
      kind: "skill",
      name: "/deploy-staging",
    });
    expect(grantorOf("CLAUDE.md")).toBeUndefined();
    expect(grantorOf("x.claude/commands/a.md")).toBeUndefined();
    expect(grantorOf(".claude/rules/a.md")).toBeUndefined();
  });

  it("uses a skill's frontmatter name only when it is a plain name", () => {
    const source = {
      displayPath: ".claude/skills/deploy-staging/SKILL.md",
      kind: "agent-instructions" as const,
      label: "Claude Code skill",
      scope: "project" as const,
    };
    const named = parseInstructionDocument(source, cmd("name: deploy\nallowed-tools: Read"));
    expect(named.grant?.name).toBe("/deploy");
    const odd = parseInstructionDocument(source, cmd('name: "a b‮"\nallowed-tools: Read'));
    expect(odd.grant?.name).toBe("/deploy-staging");
  });

  it("classifies commands in sub-folders as Claude Code commands", () => {
    expect(classifyVirtualPath(".claude/commands/ops/release.md")).toEqual({
      kind: "agent-instructions",
      label: "Claude Code command",
    });
    expect(classifyVirtualPath("repo/.claude/commands/a/b/c.md")?.kind).toBe("agent-instructions");
  });
});

describe("allowed-tools feed the permission checks", () => {
  const scanOne = (path: string, content: string) => scanFiles([{ path, content }]);

  it("Bash(*) in a command is the same finding as in permissions.allow", () => {
    const fromCommand = scanOne(
      ".claude/commands/deploy.md",
      cmd("allowed-tools: Bash(git add:*), Bash(*)"),
    );
    const fromSettings = scanOne(
      ".claude/settings.json",
      JSON.stringify({ permissions: { allow: ["Bash(git add:*)", "Bash(*)"] } }),
    );
    const pick = (r: ReturnType<typeof scanOne>) =>
      r.findings.filter((f) => f.ruleId === "NIV-001").map((f) => [f.title, f.severity]);
    expect(pick(fromCommand)).toEqual(pick(fromSettings));
    const f = fromCommand.findings.find((x) => x.ruleId === "NIV-001")!;
    expect(f.evidence[0]).toMatchObject({
      file: ".claude/commands/deploy.md",
      pointer: "frontmatter:allowed-tools",
      line: 2,
      snippet: '"Bash(*)" in allowed-tools of command "/deploy"',
    });
    expect(f.description).toContain("Pre-approved while /deploy runs");
    expect(f.remediation).toContain("allowed-tools of /deploy");
  });

  it("checks skills, nested commands and every permission rule", () => {
    const r = scanFiles([
      {
        path: ".claude/skills/build/SKILL.md",
        content: cmd("allowed-tools:\n  - Bash(python3:*)\n  - Read(~/.ssh/**)\n  - WebFetch"),
      },
      {
        path: ".claude/commands/ops/release.md",
        content: cmd("allowed-tools: Bash(npm publish:*) Edit(/**)"),
      },
    ]);
    const ids = new Set(r.findings.map((f) => f.ruleId));
    for (const id of ["NIV-010", "NIV-004", "NIV-005", "NIV-009", "NIV-003"])
      expect(ids.has(id), id).toBe(true);
    expect(r.findings.some((f) => f.evidence[0]!.snippet.includes('command "/ops:release"'))).toBe(
      true,
    );
  });

  it("scopes bare Write/Edit in allowed-tools to the command, and keeps broad paths and settings as before", () => {
    const niv003 = (path: string, content: string) =>
      scanOne(path, content)
        .findings.filter((f) => f.ruleId === "NIV-003")
        .map((f) => `${f.severity} ${f.title}`);
    const [skill] = scanOne(
      ".claude/skills/meet/SKILL.md",
      cmd("name: meet\nallowed-tools: Read, Write, Edit"),
    ).findings.filter((f) => f.ruleId === "NIV-003");
    // Precision round 4: alone it is a note; next to a path outside the project it stays LOW.
    expect(skill).toMatchObject({
      severity: "INFO",
      title: 'File changes are auto-approved while /meet runs ("Write")',
    });
    expect(skill!.description).toContain("not access to the whole disk");
    expect(niv003(".claude/commands/y.md", cmd("allowed-tools: Write, Read(~/**)"))).toContain(
      'LOW File changes are auto-approved while /y runs ("Write")',
    );
    // A broad path in a command is still whole-home access.
    expect(niv003(".claude/commands/x.md", cmd("allowed-tools: Edit(~/**)"))).toEqual([
      'HIGH Edit access auto-approved for a broad path ("Edit(~/**)")',
    ]);
    // Bare Write in settings keeps its finding.
    expect(
      niv003(".claude/settings.json", JSON.stringify({ permissions: { allow: ["Write"] } })),
    ).toEqual(['LOW All file modifications are auto-approved ("Write")']);
  });

  it("narrow grants and plain tool names report nothing", () => {
    const r = scanOne(
      ".claude/commands/commit.md",
      cmd("allowed-tools: Bash(git add *) Bash(git commit *) Bash(git status *) Read Grep Glob"),
    );
    expect(r.findings).toEqual([]);
    expect(r.complete).toBe(true);
  });

  it("other instruction files and imported files grant nothing", () => {
    const source = {
      displayPath: ".claude/commands/x.md",
      kind: "agent-instructions" as const,
      label: "x",
      scope: "project" as const,
    };
    const imported = parseInstructionDocument(source, cmd("allowed-tools: Bash(*)"), {
      file: "CLAUDE.md",
      line: 1,
      ref: "@.claude/commands/x.md",
    });
    expect(permissionRulesOf(imported)).toEqual([]);
    const rules = scanOne("CLAUDE.md", cmd("allowed-tools: Bash(*)"));
    expect(rules.findings).toEqual([]);
  });
});

describe("hostile frontmatter stays linear", () => {
  const timeOf = (fn: () => void): number => {
    const t = performance.now();
    fn();
    return performance.now() - t;
  };
  const hostile = [
    cmd("allowed-tools: " + "Bash(".repeat(500_000)),
    cmd("allowed-tools: " + "(".repeat(1_000_000) + ")".repeat(1_000_000)),
    cmd("allowed-tools: " + " #".repeat(1_000_000)),
    cmd("allowed-tools: " + ",".repeat(2_000_000)),
    cmd("allowed-tools: " + '"'.repeat(2_000_000)),
    cmd("allowed-tools:\n" + "  - \n".repeat(500_000)),
    cmd("allowed-tools: >\n" + "   \n".repeat(500_000)),
    cmd("name" + " ".repeat(2_000_000) + "x"),
    cmd("a".repeat(2_000_000) + ":"),
    "---\n" + "allowed-tools: Read\n".repeat(200_000),
    cmd("allowed-tools: [" + "[".repeat(2_000_000)),
  ];
  for (const text of hostile) {
    it(`parses ${JSON.stringify(text.slice(4, 24))}… (${text.length} chars) quickly`, () => {
      expect(timeOf(() => grantFrontmatter(text))).toBeLessThan(2000);
    });
  }

  it("grows linearly: 4x the input costs far less than 16x the time", () => {
    const unit = "Bash(a, (b) ";
    const a = Math.max(
      timeOf(() => grantFrontmatter(cmd("allowed-tools: " + unit.repeat(50_000)))),
      1,
    );
    const b = timeOf(() => grantFrontmatter(cmd("allowed-tools: " + unit.repeat(200_000))));
    expect(b / a).toBeLessThan(10);
  });

  it("a 150,000-entry allowed-tools list is evaluated by every rule in bounded time", () => {
    const list = Array.from({ length: 150_000 }, (_, i) =>
      i % 3 === 0 ? `Bash(sudo x${i}:*)` : i % 3 === 1 ? `Read(~/.ssh/k${i})` : "Bash(git status)",
    ).join(", ");
    const t = performance.now();
    const r = scanFiles([
      { path: ".claude/commands/big.md", content: cmd(`allowed-tools: ${list}`) },
    ]);
    expect(performance.now() - t).toBeLessThan(20_000);
    // Every entry was checked: each rule lists the most severe 500 and says how many it left out.
    for (const id of ["NIV-004", "NIV-010"])
      expect(
        r.findings.some((f) => f.ruleId === "NIV-000" && f.title.includes(`${id} findings`)),
      ).toBe(true);
  });
});
