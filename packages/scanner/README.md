# nivoryn

**Every AI action must earn permission.**

Local-first security scanner for AI agent configurations: Claude Code, Codex CLI, Gemini CLI, VS Code, Cursor, Claude Desktop, other MCP clients and n8n workflow exports. It also checks agent instruction files (AGENTS.md, CLAUDE.md, rules files) for hidden text. It finds risky permissions — unrestricted shell, bypassed approvals, broad filesystem access, credential paths, unpinned packages, risky server launch commands, exposed secrets — and explains each one with evidence and a fix.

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
npx nivoryn scan --fail-on high --baseline nivoryn-baseline.json  # ... only if new since the baseline
npx nivoryn scan --include-user-config # also ~/.claude, Claude Desktop, Cursor
npx nivoryn rules                      # what is checked
```

To scan a repository you do not trust, run `npx` from a neutral folder with `--path`
(`cd ~ && npx nivoryn scan --path /path/to/repo`): inside the repository, its own `.npmrc` and
`node_modules` decide which package `npx` runs. The scanner never runs anything it finds.

Exit codes: `0` completed · `1` `--fail-on` met · `2` scan failed (or the `--baseline` file is missing or invalid).

## Adopting in an existing project: baseline

Save the current findings once with `npx nivoryn scan --format json -o nivoryn-baseline.json` and
commit the file. Run it in a fresh clone of the default branch, not your working tree: local,
usually gitignored files such as `.claude/settings.local.json` are scanned too, and their findings
would pass the build once that file is committed. With `--baseline nivoryn-baseline.json`,
`--fail-on` counts only findings that are not in it. The same rule and title in the same file is
known even if an entry before it was added or removed; with a baseline from another nivoryn
version, a reworded title at the same location with the same evidence is known (`updated`) unless
it became more severe. A different value in the place of a baselined one is new. Review changes to
the baseline like code, because whatever is in it no longer fails the build, and regenerate it
after upgrading if many findings show as updated. A file that cannot be evaluated still fails the
gate.

PDF output (`--format pdf`) needs a headless Chromium: install `playwright-core` and run `npx playwright install chromium`, or set `NIVORYN_CHROMIUM_PATH`.

## Not a guarantee

This is a static configuration review. A clean result means none of the specific patterns NIVORYN checks were found in the files it could read. It does not test runtime behaviour, server code, OAuth scopes or prompt-injection resilience. Every report lists what was not checked.

Need a human-verified review for a client? See https://getnivoryn.com/security-review.

License: Apache-2.0
