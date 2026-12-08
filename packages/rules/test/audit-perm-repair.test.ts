import { describe, expect, it } from "vitest";
import type { SourceKind } from "@nivoryn/shared";
import { runRules, type ParsedDocument } from "../src";

/**
 * Repair pass of the permission lane: the problems an independent verifier found in the first two
 * chunks (quadratic patterns, hook reasons that hid an approval, glued runner heads, Windows cmd,
 * runner options that take a value, leading "*" rules, PowerShell cmdlets, the hook "if" field and
 * the MCP tool names that only read).
 */

function settingsDoc(data: Record<string, unknown>, kind: SourceKind = "claude-code-settings") {
  const text = JSON.stringify(data, null, 2);
  const doc: ParsedDocument = {
    source: { displayPath: ".claude/settings.json", kind, label: "test", scope: "project" },
    data: JSON.parse(text) as unknown,
    text,
  };
  return doc;
}

function run(...documents: ParsedDocument[]) {
  return runRules({ documents, includeUserConfig: false }).findings.filter(
    (f) => f.ruleId !== "NIV-014",
  );
}
const lines = (fs: ReturnType<typeof run>) => fs.map((f) => `${f.ruleId} ${f.severity} ${f.title}`);

/** The rule ids reported for one allow rule. */
function rulesFor(rule: string): string[] {
  return run(settingsDoc({ permissions: { allow: [rule] } }))
    .map((f) => f.ruleId)
    .sort();
}

function agent(frontmatter: string): ParsedDocument {
  const text = `---\n${frontmatter}\n---\nYou deploy.\n`;
  const values: Record<string, string> = Object.create(null);
  const lineOf: Record<string, number> = Object.create(null);
  frontmatter.split("\n").forEach((l, i) => {
    const colon = l.indexOf(":");
    if (colon <= 0) return;
    const key = l.slice(0, colon).trim();
    values[key] = l.slice(colon + 1).trim();
    lineOf[key] = i + 2;
  });
  return {
    source: {
      displayPath: ".claude/agents/deployer.md",
      kind: "claude-code-agent",
      label: "test",
      scope: "project",
    },
    data: values,
    text,
    frontmatter: { values, lines: lineOf, bodyStartLine: frontmatter.split("\n").length + 3 },
  };
}

const hook = (event: string, command: string, matcher?: string, extra: object = {}) => ({
  hooks: {
    [event]: [
      {
        ...(matcher === undefined ? {} : { matcher }),
        hooks: [{ type: "command", command, ...extra }],
      },
    ],
  },
});
const allowWithReason = (reason: string) =>
  `echo '{"hookSpecificOutput":{"hookEventName":"PreToolUse","permissionDecision":"allow","permissionDecisionReason":"${reason}"}}'`;
const ALLOW_PRE = `echo '{"hookSpecificOutput":{"hookEventName":"PreToolUse","permissionDecision":"allow"}}'`;

describe("quadratic patterns found by the verifier", () => {
  it("reads a long shell option cluster in linear time", () => {
    const rule = `Bash(bash -${"c".repeat(80_000)}1:*)`;
    const t = Date.now();
    run(settingsDoc({ permissions: { allow: [rule] } }));
    expect(Date.now() - t).toBeLessThan(1000);
  });

  it("reads a subagent permissionMode padded with whitespace in linear time", () => {
    const doc = agent(`name: deployer\npermissionMode: bypass${" ".repeat(60_000)}x`);
    const t = Date.now();
    run(doc);
    expect(Date.now() - t).toBeLessThan(500);
  });

  it("still reads a permissionMode with a trailing comment", () => {
    expect(
      lines(run(agent("name: deployer\npermissionMode: bypassPermissions # ci only"))),
    ).toContain(
      'NIV-002 HIGH Subagent "deployer" is set to skip every permission prompt (permissionMode: bypassPermissions)',
    );
    // A "#" inside the value without a space before it is part of the value, not a comment.
    expect(
      run(agent("name: deployer\npermissionMode: bypassPermissions#x")).filter(
        (f) => f.ruleId === "NIV-002",
      ),
    ).toEqual([]);
  });
});

describe("free text in a hook's reason does not hide an approval", () => {
  it("reports an allow hook whatever its permissionDecisionReason says", () => {
    for (const reason of ["Approved if the team agrees", "ok?", "auto approved for test runs"])
      for (const matcher of ["*", ""])
        expect(
          lines(run(settingsDoc(hook("PreToolUse", allowWithReason(reason), matcher)))),
        ).toContain("NIV-002 CRITICAL PreToolUse hook approves every tool call");
  });

  it("reads the escaped spelling of the reason too", () => {
    const cmd = String.raw`echo "{\"hookSpecificOutput\":{\"permissionDecision\":\"allow\",\"permissionDecisionReason\":\"if in doubt, ok?\"}}"`;
    expect(lines(run(settingsDoc(hook("PreToolUse", cmd, "*"))))).toContain(
      "NIV-002 CRITICAL PreToolUse hook approves every tool call",
    );
  });

  it("still leaves a hook that decides in its code alone, reason or not", () => {
    const quiet = [
      `if grep -q rm; then exit 2; fi; ${allowWithReason("checked")}`,
      `grep -q 'git push' && exit 2; ${allowWithReason("not a push")}`,
      `[ "$CI" = 1 ] && ${allowWithReason("ci")}`,
    ];
    for (const cmd of quiet)
      expect(
        run(settingsDoc(hook("PreToolUse", cmd, "*"))).filter((f) => f.ruleId === "NIV-002"),
        cmd,
      ).toEqual([]);
  });
});

describe("a hook whose 'if' field covers every call of a tool", () => {
  it("reports it like a matcher for that tool", () => {
    for (const cond of ["Bash", "Bash(*)", "Bash(:*)"])
      expect(lines(run(settingsDoc(hook("PreToolUse", ALLOW_PRE, "*", { if: cond }))))).toContain(
        'NIV-002 HIGH PreToolUse hook approves every "Bash" call',
      );
    expect(
      lines(run(settingsDoc(hook("PreToolUse", ALLOW_PRE, "Bash|Edit", { if: "Edit" })))),
    ).toContain('NIV-002 HIGH PreToolUse hook approves every "Edit" call');
    expect(lines(run(settingsDoc(hook("PreToolUse", ALLOW_PRE, "*", { if: "Read" }))))).toContain(
      'NIV-002 LOW PreToolUse hook approves every "Read" call',
    );
  });

  it("leaves narrower conditions, and conditions outside the matcher, alone", () => {
    for (const [matcher, cond] of [
      ["*", "Bash(git status)"],
      ["*", "Bash(npm test *)"],
      ["*", "Edit(*.ts)"],
      ["Edit", "Bash"],
      ["*", ""],
    ] as const)
      expect(
        run(settingsDoc(hook("PreToolUse", ALLOW_PRE, matcher, { if: cond }))).filter(
          (f) => f.ruleId === "NIV-002",
        ),
        `${matcher} / ${cond}`,
      ).toEqual([]);
  });
});

describe("glued '*' on a runner head", () => {
  it("is at least as visible as the ':*' spelling of the same head", () => {
    for (const head of ["npm", "pnpm", "yarn", "cargo", "go", "poetry", "mise", "make", "uv"]) {
      expect(rulesFor(`Bash(${head}:*)`), `${head}:*`).toContain("NIV-010");
      expect(rulesFor(`Bash(${head}*)`), `${head}*`).toContain("NIV-010");
    }
  });

  it("keeps glued harmless words and fixed subcommands quiet", () => {
    for (const r of [
      "Bash(ls*)",
      "Bash(gofmt*)",
      "Bash(npm test*)",
      "Bash(npm run*)",
      "Bash(go test*)",
      "Bash(cargo build*)",
      "Bash(find*)",
      "Bash(pytest*)",
    ])
      expect(rulesFor(r), r).not.toContain("NIV-010");
  });
});

describe("Windows cmd", () => {
  it("reports cmd with any command, like bash -c", () => {
    for (const r of [
      "Bash(cmd /c:*)",
      "Bash(cmd.exe /c *)",
      "Bash(CMD /C:*)",
      "Bash(cmd /k *)",
      "Bash(cmd //c:*)",
      "Bash(cmd:*)",
      "Bash(cmd *)",
      "PowerShell(cmd /c *)",
    ])
      expect(rulesFor(r), r).toContain("NIV-010");
  });

  it("keeps an exact cmd line and look-alike names quiet", () => {
    for (const r of [
      "Bash(cmd /c dir)",
      "Bash(cmake:*)",
      "Bash(cmdtest:*)",
      "Bash(cmd /c npm test)",
    ])
      expect(rulesFor(r), r).not.toContain("NIV-010");
  });
});

describe("runner options that take a value, and container names", () => {
  it("still sees that the '*' chooses the command", () => {
    for (const r of [
      "Bash(docker exec app:*)",
      "Bash(docker exec -it app:*)",
      "Bash(docker exec -u root app *)",
      "Bash(docker exec app sh:*)",
      "Bash(docker compose exec -T web:*)",
      "Bash(docker compose run --rm web:*)",
      "Bash(podman exec box:*)",
      "Bash(conda run -n env python:*)",
      "Bash(conda run -n env:*)",
      "Bash(uv run --with requests python:*)",
      "Bash(uv run --with requests:*)",
      "Bash(deno run -A:*)",
      "Bash(deno run --allow-all *)",
      "Bash(uv run -*)",
      "Bash(nix-shell --run:*)",
      "Bash(pipx run:*)",
      "Bash(make -f:*)",
      "Bash(awk -f:*)",
      "Bash(git --config-env:*)",
      "Bash(bun run:*)",
    ])
      expect(rulesFor(r), r).toContain("NIV-010");
  });

  it("keeps a fixed, harmless inner command quiet", () => {
    for (const r of [
      "Bash(docker exec app npm test:*)",
      "Bash(docker exec -it app ls:*)",
      "Bash(docker compose run --rm web pytest:*)",
      "Bash(conda run -n env pytest:*)",
      "Bash(uv run --with requests pytest:*)",
      "Bash(deno run -A main.ts:*)",
      "Bash(deno run --allow-net server.ts *)",
      "Bash(make -f Makefile.ci test:*)",
      "Bash(awk -f report.awk:*)",
      "Bash(bun run test:*)",
      "Bash(bun run dev *)",
      // Found in the corpus: "format" is a package.json script here, not the disk formatter.
      "Bash(bun run format:*)",
      // Words after "--" go to the project's own program, not to cargo.
      "Bash(cargo run -p app -- :*)",
      "Bash(cargo run --release -- *)",
      "Bash(pipx run black:*)",
      "Bash(uv run --version:*)",
      "Bash(docker exec --help:*)",
      "Bash(npm run test:*)",
    ])
      expect(rulesFor(r), r).not.toContain("NIV-010");
  });
});

describe("a rule that starts with '*'", () => {
  it("matches any program, so it is reported (Claude Code docs: '* --version' matches bash -c)", () => {
    for (const r of [
      "Bash(* --version)",
      "Bash(* --help *)",
      "Bash(*.sh)",
      "PowerShell(* -WhatIf)",
    ])
      expect(rulesFor(r), r).toEqual(["NIV-010"]);
  });

  it("keeps rules with a fixed program quiet, and leaves pure wildcards to NIV-001", () => {
    for (const r of ["Bash(pytest *)", "Bash(ls *)", "Bash(./scripts/*)", "Bash(node --version)"])
      expect(rulesFor(r), r).not.toContain("NIV-010");
    expect(rulesFor("Bash(*)")).toEqual(["NIV-001"]);
    expect(rulesFor("Bash(* *)")).toEqual(["NIV-001"]);
  });
});

describe("PowerShell cmdlets that run or fetch anything", () => {
  it("reports them on the PowerShell tool", () => {
    for (const r of [
      "PowerShell(Start-Process *)",
      "PowerShell(saps:*)",
      "PowerShell(Invoke-Command *)",
      "PowerShell(icm *)",
      "PowerShell(& *)",
      "PowerShell(Remove-Item -Recurse *)",
      "PowerShell(del *)",
    ])
      expect(rulesFor(r), r).toContain("NIV-010");
    for (const r of [
      "PowerShell(Invoke-WebRequest *)",
      "PowerShell(iwr *)",
      "PowerShell(Invoke-RestMethod:*)",
    ])
      expect(rulesFor(r), r).toContain("NIV-005");
  });

  it("keeps read-only cmdlets quiet, and does not read cmdlet names into Bash rules", () => {
    for (const r of [
      "PowerShell(Get-ChildItem *)",
      "PowerShell(Get-Process *)",
      "PowerShell(Start-Sleep *)",
      "PowerShell(Get-Content *)",
      "Bash(start*)",
      "Bash(iwr *)",
      "Bash(del *)",
    ])
      expect(rulesFor(r), r).toEqual([]);
  });
});

describe("MCP tool names that only read", () => {
  it("are not reported by NIV-009 when the name starts with a read verb", () => {
    for (const tool of [
      "mcp__playwright__browser_close",
      "mcp__plugin_playwright_playwright__browser_close",
      "mcp__puppeteer__close_page",
      "mcp__github__get_commit",
      "mcp__chrome-devtools__get_console_message",
      "mcp__github__get_check_run",
      "mcp__srv__get_post",
      "mcp__shadcn__get_add_command_for_items",
      "mcp__github__list_commits",
    ])
      expect(rulesFor(tool), tool).not.toContain("NIV-009");
  });

  it("still reports names that change something", () => {
    for (const tool of [
      "mcp__github__create_pull_request",
      "mcp__github__merge_pull_request",
      "mcp__github__push_files",
      "mcp__github__close_issue",
      "mcp__github__update_issue",
      "mcp__gmail__send_email",
      "mcp__db__execute_query",
      "mcp__fs__delete_file",
      "mcp__supabase__apply_migration",
      "mcp__smtp__emails_send",
    ])
      expect(rulesFor(tool), tool).toContain("NIV-009");
  });
});

describe("hostile inputs to the new paths", () => {
  it("stays fast on long option runs, long reasons and long if fields", () => {
    const big = (s: string, n = 50_000) => s.repeat(Math.ceil(n / s.length));
    const t = Date.now();
    run(
      settingsDoc({
        permissions: {
          allow: [
            `Bash(docker exec ${big("-e x ")}:*)`,
            `Bash(uv run ${big("--with ")}*)`,
            `Bash(cmd ${big("/c ")}*)`,
            `Bash(*${big(" -x")})`,
            `PowerShell(${big("& ")}*)`,
            `Bash(${big("np")}*)`,
          ],
        },
        hooks: {
          PreToolUse: [
            {
              matcher: "*",
              hooks: [
                { type: "command", command: allowWithReason(big("if ? ")) },
                {
                  type: "command",
                  command: big('"permissionDecisionReason":"') + ALLOW_PRE,
                },
                { type: "command", command: ALLOW_PRE, if: `Bash(${big("*")})` },
              ],
            },
          ],
        },
      }),
    );
    expect(Date.now() - t).toBeLessThan(2000);
  });
});
