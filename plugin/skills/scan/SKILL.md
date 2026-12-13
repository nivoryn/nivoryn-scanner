---
description: Scan this project's AI agent, MCP and n8n configuration files with the offline nivoryn scanner (pinned to 0.5.0), explain each finding in plain language, and say how to fix each one.
argument-hint: "[path]"
disable-model-invocation: true
---

# Scan agent configuration with nivoryn

Run the nivoryn scanner on this project and explain what it found. nivoryn reads configuration
files only. It never starts MCP servers, never runs commands it finds, never prints secret values
and makes no network requests. The only download is `npx` fetching the pinned `nivoryn@0.5.0`
package from the npm registry the first time.

## 1. Choose the directory

- If the user gave a path in `$ARGUMENTS`, scan that directory. Otherwise scan `.` (the current
  project).
- Use the path exactly as a single quoted argument. If it contains a quote, a backtick, `$`, `;`,
  `|`, `&` or a newline, do not run anything and ask the user for a plain directory path.

## 2. Run the scan

Run this one command with the Bash tool (replace `.` with the chosen path if one was given):

```bash
npx -y nivoryn@0.5.0 scan --path . --format json
```

- Keep the version pinned to exactly `0.5.0`. Do not use `@latest` or drop the version.
- Do not add `--include-user-config` unless the user asks to include their home directory
  configuration.
- Exit code `0` means the scan completed, whatever it found. Exit code `2` means the scan itself
  failed: show the error and stop.
- If `npx` is not available, tell the user that nivoryn needs Node.js 20 or later and stop.

## 3. Explain the result

The JSON has these fields you need:

- `plainSummary`: up to five short plain-English sentences, most severe first, built by the
  scanner from the findings (not by AI). Start your answer with these sentences.
- `summary.counts` and `summary.highestSeverity`: how many findings at each severity.
- `findings[]`: each has `ruleId`, `severity`, `title`, `description`, `risk`, `remediation`
  and `evidence[]` (`file`, `line`, `snippet`).
- `complete`, `sources[]` and `notChecked[]`: which files were read and what was not checked.
- `limitations[]`: what a static scan cannot prove.

Write the answer in plain, short English:

1. The overall picture: the sentences from `plainSummary`, in order. If it is missing or empty,
   write one or two sentences yourself (the most severe risks first).
2. The findings grouped by severity, CRITICAL first. For each: what it means in everyday words,
   where it is (`file:line`) and the concrete fix from `remediation`. Keep each to two or three
   lines. If there are many LOW or INFO findings, summarise them in one line each.
3. If `complete` is false or some sources failed to parse, say which files could not be checked.
4. Close with one line from `limitations`: no findings does not mean the configuration is safe.

Never repeat a secret value, even if one appears in the output. Evidence snippets from nivoryn are
already redacted; keep them that way. If there are no findings, say so and list the files that were
read.

Offer `/nivoryn:explain <rule>` (for example `/nivoryn:explain NIV-010`) for more detail on any
rule.

## 4. Fixes

Explain each fix from `remediation`. Do not edit any file yourself unless the user explicitly asks
you to apply a fix, in their own words. Never move or print a secret value: if a key is stored in a
file, tell the user to move it to an environment variable or secret store and to rotate the key.

### Preview the safe autofix (dry run only)

nivoryn has a safe autofix for a few mechanical problems: a literal key in an MCP server's `env`
or `headers` becomes an environment-variable reference, and `"defaultMode": "bypassPermissions"`
is removed from Claude Code project settings. If the scan found one of these (NIV-011 in an MCP
config, or bypass mode in `.claude/settings*.json`), offer to show what it would change. Only after
the user says yes, run (with the same path as the scan):

```bash
npx -y nivoryn@0.5.0 fix --path .
```

This is a dry run: it prints a diff and changes nothing. Show the diff and the notes under it, and
repeat any "rotate this key" note: a key that was stored in a file must be replaced.

- Never add `--write` yourself. Only if the user, after seeing the diff, explicitly asks you to
  apply it, run the same command with `--write` added, then tell them which files changed.
- Never choose a package version for the user. Add `--pin <package>@<version>` only when the user
  names the exact package and version themselves, and still as a dry run first.
- If it prints "Nothing to fix automatically.", say that the fixes above are manual.
- Exit code `2` means the command failed: show the error and stop.
