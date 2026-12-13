import { describe, expect, it } from "vitest";
import { join } from "node:path";
import { scan } from "../../scanner/src/scan";
import type { ParsedDocument } from "../src";
import { serverAutoApprovedSensitiveTools } from "../src/rules/mcp";

/**
 * Audit C25 (scanner-evasion part 1): autoApprove / alwaysAllow / Codex approval_mode lists were
 * judged by their own word list, which missed edit_file and apply_migration and disagreed with the
 * permission rules. They now use the shared tool-name classifier (mcpToolEffect): a tool is reported
 * when its name says it writes, sends, deletes, pays or runs code; read-only names stay quiet.
 */

const FIXTURES = join(__dirname, "../../../tests/fixtures/audit/mcp");

function approved(tools: string[], key = "alwaysAllow"): string[] {
  const data = { mcpServers: { s: { command: "node", args: ["./s.js"], [key]: tools } } };
  const doc: ParsedDocument = {
    source: { displayPath: ".roo/mcp.json", kind: "generic-mcp", label: "test", scope: "project" },
    data,
    text: JSON.stringify(data),
  };
  return serverAutoApprovedSensitiveTools([doc]).map((f) => f.title);
}

describe("frozen case C25 (copied)", () => {
  it("reports the four write tools and none of the four read tools", async () => {
    const result = await scan({
      path: join(FIXTURES, "autoapprove-c25"),
      home: "/nonexistent-home",
    });
    const titles = result.findings.filter((f) => f.ruleId === "NIV-009").map((f) => f.title);
    for (const tool of ["create_or_update_file", "apply_migration", "edit_file", "send_email"])
      expect(
        titles.filter((t) => t.includes(`.${tool}"`)),
        tool,
      ).toHaveLength(1);
    for (const tool of ["get_issue", "list_tables", "read_file", "search_emails"])
      expect(
        titles.some((t) => t.includes(`.${tool}"`)),
        tool,
      ).toBe(false);
    expect(titles).toContain(
      'MCP tool "supabase.apply_migration" runs without confirmation (alwaysAllow)',
    );
  });
});

describe("tool names", () => {
  it.each([
    "edit_file",
    "apply_migration",
    "executeCommand",
    "write_query",
    "delete-issue",
    "merge_pull_request",
    "push_files",
    "upload_document",
    "slack_post_message",
    "transfer_funds",
    "run_shell",
    // No known verb, but the name still says it: a noun for running code, an un- verb.
    "code_execution",
    "python_interpreter",
    "unpublishDocumentation",
  ])("%s is reported", (tool) => {
    // Shell and code tools say so in the title (precision round 2).
    expect(approved([tool])).toEqual([
      expect.stringMatching(
        new RegExp(
          `^MCP tool "s\\.${tool}" runs (shell commands |code )?without confirmation \\(alwaysAllow\\)$`,
        ),
      ),
    ]);
    expect(approved([tool], "autoApprove")).toHaveLength(1);
  });

  it("names shell and code tools in the title", () => {
    expect(approved(["run_shell", "code_execution"])).toEqual([
      'MCP tool "s.run_shell" runs shell commands without confirmation (alwaysAllow)',
      'MCP tool "s.code_execution" runs code without confirmation (alwaysAllow)',
    ]);
  });

  it.each([
    "get_issue",
    "list_tables",
    "read_file",
    "search_emails",
    "get_posts",
    "get_updates",
    "paypal_list_invoices",
    "sendgrid_stats",
    "browser_snapshot",
    "sequentialthinking",
    "resolve-library-id",
    "get_process_execution_error_logs",
    "execution_status",
    "retrieve_skill",
    "review_changes",
    "unique_values",
    // A local rewrite names no outside service, file, code or shell (precision round 2).
    "ast_grep_rewrite",
  ])("%s is quiet", (tool) => {
    expect(approved([tool])).toEqual([]);
  });

  it("ignores entries that are not strings", () => {
    expect(approved([{ name: "delete_all" } as unknown as string, 7 as unknown as string])).toEqual(
      [],
    );
  });
});

describe("Codex approval_mode", () => {
  it("uses the same classifier", () => {
    const data = {
      mcp_servers: {
        gh: {
          command: "gh-mcp",
          tools: {
            apply_patch: { approval_mode: "approve" },
            get_issue: { approval_mode: "approve" },
            list_posts: { approval_mode: "approve" },
          },
        },
      },
    };
    const doc: ParsedDocument = {
      source: {
        displayPath: ".codex/config.toml",
        kind: "codex-config",
        label: "test",
        scope: "project",
      },
      data,
      text: "",
    };
    expect(serverAutoApprovedSensitiveTools([doc]).map((f) => f.title)).toEqual([
      'MCP tool "gh.apply_patch" runs without confirmation (approval_mode)',
    ]);
  });
});
