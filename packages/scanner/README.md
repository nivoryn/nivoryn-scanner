# nivoryn

**Every AI action must earn permission.**

Local-first security scanner for AI agent configurations: Claude Code, Claude Desktop and MCP (`.mcp.json`, Cursor, VS Code). It finds risky permissions — unrestricted shell, bypassed approvals, broad filesystem access, credential paths, unpinned packages, risky server launch commands, exposed secrets — and explains each one with evidence and a fix.

- Runs locally. No telemetry, no network requests, no uploads.
- Never executes MCP servers or commands found in configuration.
- Never prints secret values.
- Reads only documented file locations; user-level config is opt-in.

```bash
npx nivoryn scan                       # scan the current directory
npx nivoryn scan --path ./my-agent --verbose
npx nivoryn scan --format html -o report.html
npx nivoryn scan --format json > scan.json
npx nivoryn scan --fail-on high        # CI: exit 1 on HIGH or CRITICAL
npx nivoryn scan --include-user-config # also ~/.claude, Claude Desktop, Cursor
npx nivoryn rules                      # what is checked
```

Exit codes: `0` completed · `1` `--fail-on` met · `2` scan failed.

PDF output (`--format pdf`) needs a headless Chromium: install `playwright-core` and run `npx playwright install chromium`, or set `NIVORYN_CHROMIUM_PATH`.

## Not a guarantee

This is a static configuration review. A clean result means none of the specific patterns NIVORYN checks were found in the files it could read. It does not test runtime behaviour, server code, OAuth scopes or prompt-injection resilience. Every report lists what was not checked.

Need a human-verified review for a client? See https://getnivoryn.com/security-review.

License: Apache-2.0
