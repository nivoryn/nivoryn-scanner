# nivoryn plugin for Claude Code

This plugin lets you run [nivoryn](https://www.npmjs.com/package/nivoryn), an offline scanner for
AI agent configuration, from inside Claude Code. It checks `.mcp.json`, `.claude/settings*.json`,
other MCP client configs and n8n workflow exports for risky permissions, then Claude explains each
finding in plain language and how to fix it.

## Install

In Claude Code:

```text
/plugin marketplace add nivoryn/nivoryn-scanner
/plugin install nivoryn@nivoryn-scanner
```

Or from your shell:

```bash
claude plugin marketplace add nivoryn/nivoryn-scanner
claude plugin install nivoryn@nivoryn-scanner
```

You need Node.js 20 or later, because the plugin runs the scanner with `npx`.

## Commands

| Command                   | What it does                                                                                                                                                             |
| ------------------------- | ------------------------------------------------------------------------------------------------------------------------------------------------------------------------ |
| `/nivoryn:scan [path]`    | Runs `npx -y nivoryn@0.5.0 scan --path . --format json` (or on `path`), explains the findings and how to fix each one, and offers a dry-run preview of the safe autofix. |
| `/nivoryn:explain <rule>` | Runs `npx -y nivoryn@0.5.0 explain <rule> --json` and explains one rule, such as `NIV-010`.                                                                              |

The plugin also has a skill, `review-agent-configs`, that tells Claude when a scan is worth
suggesting: when you review or change MCP or Claude Code settings, add an MCP server, or are about
to commit agent configuration or an n8n workflow. The skill only suggests the commands; it does not
run the scanner by itself.

## What it does

- Runs one pinned version of the scanner, `nivoryn@0.5.0`, so you know exactly which code runs.
- Reads configuration files in the project directory. Your home directory is only read if you ask
  for it (`--include-user-config`).
- Starts with the scanner's own plain-English summary (`plainSummary`), then explains each finding
  and its fix.
- Can preview nivoryn's safe autofix (`npx -y nivoryn@0.5.0 fix --path .`) when the scan found a
  plain-text key in an MCP config or bypass mode in Claude Code settings. This is a dry run: it
  prints a diff and changes nothing. Claude asks before running it, never adds `--write` unless you
  ask for it after seeing the diff, and never picks a version to pin.
- Claude only edits a file if you ask it to.

## What it does not do

- It has no hooks and pre-approves no tools: nothing runs automatically. A scan only starts when
  you type a command, and Claude Code asks before it runs `npx` unless you have already allowed
  that command in your own permission settings.
- It never prints secret values.
- It does not start MCP servers or run the commands it finds in your configuration.
- It does not prove a setup is safe. It is a static check, and no findings means no rule matched.

## Privacy

The scanner works offline. It sends no telemetry and uploads nothing, and it never prints secret
values. The only network request is `npx` downloading the `nivoryn@0.5.0` package from the npm
registry the first time (or from the registry your npm is configured to use). The plugin itself
contains only Markdown instructions and JSON metadata, with no code of its own. What Claude does
with the scan output follows your normal Claude Code settings.

## License

Apache-2.0.

## References

Built to the current Claude Code plugin documentation:

- Plugin manifest: <https://code.claude.com/docs/en/plugins-reference>
- Marketplaces: <https://code.claude.com/docs/en/plugin-marketplaces> and
  <https://code.claude.com/docs/en/plugins/marketplace-reference.md>
- Skills and commands: <https://code.claude.com/docs/en/skills>
- Installing: <https://code.claude.com/docs/en/plugins/install.md>
- Publishing: <https://code.claude.com/docs/en/plugins/publish.md>
- Directory checklist: <https://claude.com/docs/plugins/pre-submission-checklist>
