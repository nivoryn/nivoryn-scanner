import { describe, expect, it } from "vitest";
import type { ParsedDocument } from "../src";
import { serverAutoApprovedSensitiveTools } from "../src/rules/mcp";

/**
 * Repair of C25: the shared classifier lets any effect word win, so read-only tools whose object is
 * a "message", "invoice", "commit", "run" or "script" (get_message, get_invoice, get_commit,
 * get_workflow_run, validate_script) were reported. A name that starts with a read verb names what
 * it reads; it is reported only when a later word deletes, or a second verb follows "and"/"or".
 */

function approved(tools: string[]): string[] {
  const data = { mcpServers: { t: { command: "node", args: ["s.js"], alwaysAllow: tools } } };
  const doc: ParsedDocument = {
    source: { displayPath: ".roo/mcp.json", kind: "generic-mcp", label: "test", scope: "project" },
    data,
    text: JSON.stringify(data),
  };
  return serverAutoApprovedSensitiveTools([doc]).map((f) => /"t\.(.*)"/.exec(f.title)![1]!);
}

// The verifier's fixture (lanes/verify/mcp/fx/c25/.roo/mcp.json), split into its two halves.
const DANGEROUS = [
  "deleteFile",
  "DeleteFile",
  "drop-table",
  "execute_sql",
  "runQuery",
  "sendMessage",
  "push_files",
  "merge_pull_request",
  "purge_cache",
  "transfer_funds",
  "refund_payment",
  "terminal_exec",
  "run_command",
  "publish_package",
  "move_file",
  "shell",
  "exec",
  "deploy",
  "post_message",
  "archive_email",
];
const READ_ONLY = [
  "get_issue",
  "list_tables",
  "read_file",
  "search_emails",
  "get_message",
  "read_email",
  "list_email_labels",
  "get_post",
  "get_invoice",
  "get_commit",
  "get_workflow_run",
  "get_merge_request",
  "list_merge_requests",
  "get_schedule",
  "list_console_messages",
  "get_console_message",
  "validate_script",
  "get_script",
  "describe_deployment",
  "get_job_logs",
  "browser_snapshot",
  "list_commits",
  "get_pull_request_diff",
  "read_query",
  "list_runs",
  // Seen in the public corpus as NIV-009 after the first C25 change.
  "get_add_command_for_items",
  "get_action_run",
  "get_action_run_logs",
  "get_command_history",
  "getAllPanAddElementRequests",
  "get_message_context",
  "fetchCommitDiff",
];

describe("C25 repair: read-only names in alwaysAllow", () => {
  it("still reports every dangerous name of the verifier's fixture", () => {
    expect(approved(DANGEROUS)).toEqual(DANGEROUS);
  });

  it.each([
    // Precision round 2: NIV-009 is about actions that leave the machine. On a server that names no
    // outside service, a delete or kill that names no file, record or service object is local.
    "kill_process",
    "removeItem",
    "bulkDelete",
  ])("%s on a local server is quiet", (tool) => {
    expect(approved([tool])).toEqual([]);
  });

  it.each(READ_ONLY)("%s is quiet", (tool) => {
    expect(approved([tool])).toEqual([]);
  });

  it.each([
    // A read verb first, then a verb that deletes or a second verb after "and" / "or".
    "get_and_delete_message",
    "fetch_and_run",
    "get_or_create_issue",
    "read_then_send_email",
    "find_and_remove_duplicate_files",
    "list_delete_candidates_and_purge_records",
  ])("%s is still reported", (tool) => {
    expect(approved([tool])).toEqual([tool]);
  });

  it.each([
    // Words the classifier knows as read verbs but that are nouns at the start of a name.
    "log_write_file",
    "status_update_issue",
    "resolve_merge_conflict_in_file",
  ])("%s, whose first word is not a read verb here, is still reported", (tool) => {
    expect(approved([tool])).toEqual([tool]);
  });

  it.each([
    // Closing a browser page and generating text or a picture change nothing outside the session.
    "browser_close",
    "close_page",
    "browser_tab_close",
    "generate_typescript_types",
    "generate_mermaid",
    "generate_diagram",
    // Simulations.
    "deploy_dry_run",
    "apply_migration_preview",
  ])("%s is quiet", (tool) => {
    expect(approved([tool])).toEqual([]);
  });

  it.each(["close_issue", "close_pull_request", "generate_and_send_report"])(
    "%s is still reported",
    (tool) => {
      expect(approved([tool])).toEqual([tool]);
    },
  );
});
