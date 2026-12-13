---
description: Explain one nivoryn rule (for example NIV-010) - what it finds, why it matters, how to fix it - using the offline nivoryn CLI pinned to 0.5.0.
argument-hint: "<rule-id>"
disable-model-invocation: true
---

# Explain a nivoryn rule

The user wants to know about the nivoryn rule `$ARGUMENTS`.

## 1. Check the rule ID

A rule ID looks like `NIV-010`, `niv-10` or `10`: optional `NIV-` followed by digits, nothing else.

- If no rule was given, run `npx -y nivoryn@0.5.0 rules` and show the list of rules in a short
  table (ID, name, default severity), then ask which one to explain.
- If the argument does not match that pattern, do not run anything. Say that a rule ID looks like
  `NIV-010` and offer the list above.

## 2. Run the explain command

Run this with the Bash tool, with the rule ID in place of `NIV-010`:

```bash
npx -y nivoryn@0.5.0 explain NIV-010 --json
```

- Keep the version pinned to exactly `0.5.0`.
- Exit code `2` with "unknown rule" means the rule does not exist: say so and offer the list of
  rules.
- nivoryn makes no network requests. The only download is `npx` fetching the pinned package the
  first time.

## 3. Explain it in plain language

Using the JSON output, write:

1. **What it finds**, in one or two everyday sentences.
2. **Why it matters**: the realistic thing that could go wrong.
3. **How to fix it**: the concrete change, with a small before/after example of the configuration
   if it helps.
4. **Which files it checks**.
5. The CWE and OWASP labels, noting they are a mapping, not a certification.

If this project's earlier scan in this conversation found this rule, point to those findings
(`file:line`). Do not run a new scan unless the user asks; they can use `/nivoryn:scan`.
