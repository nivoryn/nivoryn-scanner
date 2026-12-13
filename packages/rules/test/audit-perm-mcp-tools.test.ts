import { describe, expect, it } from "vitest";
import { runRules, type ParsedDocument } from "../src";

/**
 * Claude Code allow rules for MCP tools (frozen case C24 and the "mcp__github__*" miss). NIV-009
 * judges a tool name with the same classifier as the n8n and MCP rules (mcpToolEffect), so one tool
 * name is judged one way everywhere.
 */

function settings(allow: string[]): ParsedDocument {
  const text = JSON.stringify({ permissions: { allow, deny: ["Read(./.env)"] } }, null, 2);
  return {
    source: {
      displayPath: ".claude/settings.json",
      kind: "claude-code-settings",
      label: "test",
      scope: "project",
    },
    data: JSON.parse(text) as unknown,
    text,
  };
}

function titles(allow: string[]): string[] {
  return runRules({ documents: [settings(allow)], includeUserConfig: false })
    .findings.filter((f) => f.ruleId !== "NIV-014")
    .map((f) => `${f.ruleId} ${f.severity} ${f.title}`);
}

describe("C24: MCP tools that change something", () => {
  it("passes frozen case C24", () => {
    const t = titles([
      "mcp__github__create_or_update_file",
      "mcp__supabase__apply_migration",
      "mcp__filesystem__edit_file",
      "mcp__gmail__send_email",
      "mcp__github__get_issue",
    ]);
    expect(t).toEqual([
      'NIV-009 MEDIUM MCP tool "mcp__github__create_or_update_file" runs without confirmation',
      'NIV-009 MEDIUM MCP tool "mcp__supabase__apply_migration" runs without confirmation',
      'NIV-009 MEDIUM MCP tool "mcp__filesystem__edit_file" runs without confirmation',
      'NIV-009 MEDIUM MCP tool "mcp__gmail__send_email" runs without confirmation',
    ]);
  });

  it("keeps the tools the old list reported", () => {
    for (const tool of [
      "mcp__db__drop_table",
      "mcp__github__merge_pull_request",
      "mcp__github__push_files",
      "mcp__stripe__create_refund",
      "mcp__supabase__execute_sql",
      "mcp__shell__run_command",
      "mcp__fs__write_file",
      "mcp__crm__deleteContact",
    ])
      expect(titles([tool]).join("\n"), tool).toMatch(
        new RegExp(`MCP tool "${tool}" runs (shell commands |code )?without`),
      );
  });

  it("keeps read-only and neutral tool names quiet", () => {
    for (const tool of [
      "mcp__github__get_issue",
      "mcp__supabase__list_tables",
      "mcp__filesystem__read_file",
      "mcp__gmail__search_emails",
      "mcp__postgres__query",
      "mcp__context7__resolve-library-id",
      "mcp__github__get_*",
      // The old substring list matched "post" in "get_posts" and "deploy" in "list_deployments".
      "mcp__blog__get_posts",
      "mcp__vercel__list_deployments",
    ])
      expect(titles([tool]), tool).toEqual([]);
  });

  it("reports a write-verb wildcard over one server's tools", () => {
    expect(titles(["mcp__github__create_*"])).toEqual([
      'NIV-009 MEDIUM MCP tool "mcp__github__create_*" runs without confirmation',
    ]);
  });
});

describe("a wildcard over every tool of one server", () => {
  it("reports mcp__github__* like mcp__github (fixture fx/c04-mcp-wildcards)", () => {
    expect(titles(["mcp__github__*", "mcp__shell__*", "mcp__github"])).toEqual([
      'NIV-008 LOW Every tool of MCP server "github" is auto-approved ("mcp__github__*")',
      'NIV-008 LOW Every tool of MCP server "shell" is auto-approved ("mcp__shell__*")',
      'NIV-008 LOW Every tool of MCP server "github" is auto-approved ("mcp__github")',
    ]);
  });

  it("does not read a server segment with a glob, or a single tool, as a whole server", () => {
    expect(titles(["mcp__git*__*"])).toEqual([]);
    expect(titles(["mcp__github__get_issue"])).toEqual([]);
    expect(titles(["mcp____*"])).toEqual([]);
  });
});
