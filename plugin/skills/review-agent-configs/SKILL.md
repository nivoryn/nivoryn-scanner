---
description: When to suggest the nivoryn scanner - reviewing or editing .mcp.json, .claude/settings.json, .claude/settings.local.json, Claude Desktop or Cursor MCP config, or n8n workflow exports, and before committing agent configuration.
---

# When to use the nivoryn scanner

nivoryn is an offline, read-only scanner for AI agent configuration. It finds risky permissions:
unrestricted shell access, turned-off approval prompts, broad file or network access, credentials
written in plain text, MCP servers that run unpinned packages or download and run scripts, and
risky n8n nodes.

## Suggest a scan when

- The user asks you to review, audit or harden `.mcp.json`, `.claude/settings.json`,
  `.claude/settings.local.json`, `.claude/agents/*.md`, or another MCP client config (Claude
  Desktop, Cursor, VS Code, Windsurf, Gemini CLI).
- You or the user add an MCP server, widen `permissions.allow`, or set `bypassPermissions`.
- The user is about to commit, push or share agent configuration or an n8n workflow export
  (`.json` with `nodes` and `connections`).
- The user asks "is this agent setup safe?" or similar.

## How to suggest it

Do not run the scanner on your own. Suggest the command and let the user run it:

- `/nivoryn:scan` scans the current project and explains the findings. `/nivoryn:scan <path>`
  scans another directory.
- `/nivoryn:explain <rule>` explains one rule, such as `NIV-010`.

If the user asks you to run it directly, use exactly `npx -y nivoryn@0.5.0 scan --path . --format json`
and follow the same rules as `/nivoryn:scan`: explain the findings in plain language, never print
secret values, and do not edit files unless the user explicitly asks you to apply a fix.

To show what nivoryn's safe autofix would change, suggest `npx -y nivoryn@0.5.0 fix --path .`. It
is a dry run that prints a diff and writes nothing. Never add `--write` unless the user asks for it
after seeing the diff, and never choose a version for `--pin`.

## What it does not do

- It does not start MCP servers or run the commands it finds.
- It does not send anything anywhere: no telemetry, no uploads.
- It is a static check of configuration files. No findings does not prove a setup is safe.
