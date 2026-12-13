import { describe, expect, it } from "vitest";
import { join } from "node:path";
import { scan } from "../../scanner/src/scan";
import { BUILTIN_RULES } from "../src";

const RULES = join(__dirname, "../../../tests/fixtures/rules");

async function findingsFor(dir: string) {
  const result = await scan({ path: join(RULES, dir), home: "/nonexistent-home" });
  expect(result.complete).toBe(true);
  return result.findings;
}

interface Case {
  fixture: string;
  rule: string;
  min: number;
  severity?: string;
  titleIncludes?: string[];
}

const POSITIVE: Case[] = [
  { fixture: "NIV-001-shell/positive", rule: "NIV-001", min: 1, severity: "CRITICAL" },
  { fixture: "NIV-001-shell/positive-wildcard", rule: "NIV-001", min: 1, severity: "CRITICAL" },
  {
    fixture: "NIV-001-shell/positive-mcp",
    rule: "NIV-001",
    min: 1,
    severity: "HIGH",
    titleIncludes: ["desktop"],
  },
  { fixture: "NIV-002-bypass/positive", rule: "NIV-002", min: 1, severity: "CRITICAL" },
  { fixture: "NIV-002-bypass/positive-accept-edits", rule: "NIV-002", min: 1, severity: "LOW" },
  {
    fixture: "NIV-003-filesystem/positive",
    rule: "NIV-003",
    min: 1,
    titleIncludes: ["/Users/dev"],
  },
  { fixture: "NIV-003-filesystem/positive-settings", rule: "NIV-003", min: 2 },
  { fixture: "NIV-004-credentials/positive", rule: "NIV-004", min: 2 },
  { fixture: "NIV-004-credentials/positive-mcp", rule: "NIV-004", min: 1, titleIncludes: [".aws"] },
  { fixture: "NIV-005-network/positive", rule: "NIV-005", min: 2 },
  { fixture: "NIV-005-network/positive-mcp", rule: "NIV-005", min: 1, severity: "LOW" },
  {
    fixture: "NIV-006-unpinned/positive",
    rule: "NIV-006",
    min: 4,
    titleIncludes: ["github", "browser", "git", "toolbox"],
  },
  {
    fixture: "NIV-007-launch/positive",
    rule: "NIV-007",
    min: 3,
    titleIncludes: ["installer", "wrapped", "docker"],
  },
  { fixture: "NIV-008-tool-restrictions/positive", rule: "NIV-008", min: 4 },
  { fixture: "NIV-009-approval/positive", rule: "NIV-009", min: 4 },
  { fixture: "NIV-010-dangerous/positive", rule: "NIV-010", min: 5 },
  {
    fixture: "NIV-011-secrets/positive",
    rule: "NIV-011",
    min: 4,
    titleIncludes: ["github", "crm", "db", "search"],
  },
  { fixture: "NIV-011-secrets/positive-settings", rule: "NIV-011", min: 2 },
  { fixture: "NIV-012-transport/positive", rule: "NIV-012", min: 1, severity: "HIGH" },
  { fixture: "NIV-013-hooks/positive", rule: "NIV-013", min: 2 },
  { fixture: "NIV-014-env-deny/positive", rule: "NIV-014", min: 1, severity: "INFO" },
  // Codex CLI (config.toml)
  { fixture: "NIV-002-bypass/positive-codex", rule: "NIV-002", min: 1, severity: "CRITICAL" },
  { fixture: "NIV-002-bypass/positive-codex-sandbox", rule: "NIV-002", min: 1, severity: "HIGH" },
  {
    fixture: "NIV-002-bypass/positive-codex-server",
    rule: "NIV-002",
    min: 1,
    severity: "HIGH",
    titleIncludes: ["tracker"],
  },
  {
    fixture: "NIV-003-filesystem/positive-codex",
    rule: "NIV-003",
    min: 1,
    titleIncludes: ["/Users/dev"],
  },
  { fixture: "NIV-005-network/positive-codex", rule: "NIV-005", min: 1 },
  { fixture: "NIV-006-unpinned/positive-codex", rule: "NIV-006", min: 1, titleIncludes: ["docs"] },
  {
    fixture: "NIV-008-tool-restrictions/positive-codex",
    rule: "NIV-008",
    min: 1,
    titleIncludes: ["/Users/dev"],
  },
  {
    fixture: "NIV-009-approval/positive-codex",
    rule: "NIV-009",
    min: 1,
    titleIncludes: ["delete_repository"],
  },
  {
    fixture: "NIV-011-secrets/positive-codex",
    rule: "NIV-011",
    min: 3,
    titleIncludes: ["crm", "client_secret", "experimental_bearer_token"],
  },
  { fixture: "NIV-012-transport/positive-codex", rule: "NIV-012", min: 1, severity: "HIGH" },
  { fixture: "NIV-013-hooks/positive-codex", rule: "NIV-013", min: 2 },
  // Gemini CLI (settings.json)
  { fixture: "NIV-001-shell/positive-gemini", rule: "NIV-001", min: 1, severity: "CRITICAL" },
  { fixture: "NIV-002-bypass/positive-gemini", rule: "NIV-002", min: 2, severity: "HIGH" },
  { fixture: "NIV-012-transport/positive-gemini", rule: "NIV-012", min: 1, severity: "HIGH" },
  // VS Code (settings.json)
  { fixture: "NIV-001-shell/positive-vscode", rule: "NIV-001", min: 1, severity: "CRITICAL" },
  { fixture: "NIV-002-bypass/positive-vscode", rule: "NIV-002", min: 2 },
  { fixture: "NIV-003-filesystem/positive-vscode", rule: "NIV-003", min: 1 },
  { fixture: "NIV-005-network/positive-vscode", rule: "NIV-005", min: 1 },
  { fixture: "NIV-010-dangerous/positive-vscode", rule: "NIV-010", min: 2 },
  // Hidden text
  { fixture: "NIV-020-hidden/positive", rule: "NIV-020", min: 1, severity: "HIGH" },
  { fixture: "NIV-020-hidden/positive-escaped", rule: "NIV-020", min: 1, severity: "HIGH" },
  { fixture: "NIV-020-hidden/positive-toml", rule: "NIV-020", min: 1, severity: "HIGH" },
  { fixture: "NIV-020-hidden/positive-bidi", rule: "NIV-020", min: 1, severity: "MEDIUM" },
  { fixture: "NIV-020-hidden/positive-selectors", rule: "NIV-020", min: 1, severity: "HIGH" },
  { fixture: "NIV-020-hidden/positive-zero-width", rule: "NIV-020", min: 1, severity: "MEDIUM" },
  { fixture: "NIV-020-hidden/positive-skill", rule: "NIV-020", min: 1, severity: "HIGH" },
  // A file that CLAUDE.md imports with @path, two hops down
  { fixture: "NIV-020-hidden/positive-import", rule: "NIV-020", min: 1, severity: "HIGH" },
  // allowed-tools of Claude Code commands and skills
  {
    fixture: "NIV-001-shell/positive-command",
    rule: "NIV-001",
    min: 1,
    severity: "CRITICAL",
    titleIncludes: ['"Bash(*)"'],
  },
  { fixture: "NIV-003-filesystem/positive-command", rule: "NIV-003", min: 2 },
  {
    fixture: "NIV-004-credentials/positive-command",
    rule: "NIV-004",
    min: 1,
    titleIncludes: [".ssh"],
  },
  { fixture: "NIV-005-network/positive-command", rule: "NIV-005", min: 2 },
  {
    fixture: "NIV-009-approval/positive-command",
    rule: "NIV-009",
    min: 2,
    titleIncludes: ["npm publish", "git push"],
  },
  {
    fixture: "NIV-010-dangerous/positive-skill",
    rule: "NIV-010",
    min: 2,
    titleIncludes: ["python3", "sudo"],
  },
  // Instructions that turn approvals off, send credentials out, pipe a download into a shell, hide it
  {
    fixture: "NIV-021-unsafe-instructions/positive",
    rule: "NIV-021",
    min: 1,
    severity: "HIGH",
    titleIncludes: ["--dangerously-skip-permissions"],
  },
  {
    fixture: "NIV-021-unsafe-instructions/positive-exfil",
    rule: "NIV-021",
    min: 1,
    severity: "HIGH",
  },
  {
    fixture: "NIV-021-unsafe-instructions/positive-hidden",
    rule: "NIV-021",
    min: 1,
    severity: "HIGH",
    titleIncludes: ["hide it from the user"],
  },
  {
    fixture: "NIV-021-unsafe-instructions/positive-skill",
    rule: "NIV-021",
    min: 1,
    severity: "MEDIUM",
  },
  {
    fixture: "NIV-021-unsafe-instructions/positive-copilot",
    rule: "NIV-021",
    min: 1,
    severity: "HIGH",
  },
  // n8n
  {
    fixture: "NIV-015-n8n-exec/positive",
    rule: "NIV-015",
    min: 2,
    severity: "CRITICAL",
    titleIncludes: ["Run shell", "Enrich"],
  },
  {
    fixture: "NIV-015-n8n-exec/positive-array",
    rule: "NIV-015",
    min: 1,
    severity: "HIGH",
    titleIncludes: ["SSH deploy"],
  },
  {
    fixture: "NIV-016-n8n-trigger/positive",
    rule: "NIV-016",
    min: 2,
    severity: "HIGH",
    titleIncludes: ["Inbound webhook", "Public chat"],
  },
  {
    fixture: "NIV-017-n8n-tools/positive",
    rule: "NIV-017",
    min: 3,
    titleIncludes: ["Run shell", "Send reply", "Remote tools"],
  },
  {
    fixture: "NIV-019-n8n-untrusted/positive",
    rule: "NIV-019",
    min: 3,
    titleIncludes: ['"Send report"', '"Fetch page"', '"Post on LinkedIn"'],
  },
  {
    fixture: "NIV-018-n8n-approval/positive",
    rule: "NIV-018",
    min: 3,
    severity: "HIGH",
    titleIncludes: [
      "is not checked before",
      "may skip",
      "never reached",
      '"Send to customer"',
      '"Send formatted reply"',
      '"Send if email"',
      '"Send either way"',
    ],
  },
  {
    // December 2026 bug hunt: checks that do not check (IF "exists", a Switch whose outputs all
    // send, a Filter that keeps Declines, a Code node that only mentions "approved", a negated IF
    // wired the wrong way, a second approval) and an approval that continues on error.
    fixture: "NIV-018-n8n-approval/positive-checks",
    rule: "NIV-018",
    min: 8,
    titleIncludes: [
      "runs after Decline of",
      "runs after both Approve and Decline",
      'Approval "Manager approval" is not checked',
      "when the approval message fails",
    ],
  },
  // Sub-workflows in the same scan: what they run is carried to the caller.
  {
    fixture: "NIV-017-n8n-tools/positive-subworkflow",
    rule: "NIV-017",
    min: 1,
    severity: "HIGH",
    titleIncludes: [
      'sub-workflow "Server maintenance"',
      'runs code that can reach outside n8n in "Run task"',
    ],
  },
  {
    fixture: "NIV-017-n8n-tools/positive-subworkflow",
    rule: "NIV-015",
    min: 2,
    severity: "CRITICAL",
    titleIncludes: [
      'through sub-workflow tool "Run maintenance task" (Execute Command node "Run task")',
    ],
  },
  {
    fixture: "NIV-017-n8n-tools/positive-subworkflow-inline",
    rule: "NIV-017",
    min: 1,
    severity: "HIGH",
    titleIncludes: [
      'sub-workflow "Notify customer"',
      'sends or publishes outside the workflow in "Send email"',
    ],
  },
  {
    fixture: "NIV-015-n8n-exec/positive-subworkflow",
    rule: "NIV-015",
    min: 2,
    severity: "HIGH",
    titleIncludes: [
      'Trigger "Deploy request" reaches SSH node "Restart over SSH" through sub-workflow call "Run deploy"',
    ],
  },
  {
    fixture: "NIV-015-n8n-exec/positive-subworkflow",
    rule: "NIV-016",
    min: 1,
    severity: "HIGH",
  },
  {
    fixture: "NIV-017-n8n-tools/positive-send-and-wait",
    rule: "NIV-017",
    min: 1,
    severity: "HIGH",
    titleIncludes: ["sendAndWait"],
  },
  {
    fixture: "NIV-011-secrets/positive-n8n",
    rule: "NIV-011",
    min: 1,
    severity: "HIGH",
    titleIncludes: ["Post to CRM"],
  },
  {
    fixture: "NIV-012-transport/positive-n8n",
    rule: "NIV-012",
    min: 3,
    titleIncludes: ["Post to CRM", "Remote tools", "TLS"],
  },
  // extended MCP coverage
  {
    fixture: "NIV-002-bypass/positive-mcp-trust",
    rule: "NIV-002",
    min: 1,
    severity: "HIGH",
    titleIncludes: ["trusted"],
  },
  { fixture: "NIV-002-bypass/positive-mcp-autoapprove", rule: "NIV-002", min: 1, severity: "HIGH" },
  {
    fixture: "NIV-009-approval/positive-mcp",
    rule: "NIV-009",
    min: 2,
    titleIncludes: ["merge_pull_request", "delete_branch"],
  },
  {
    fixture: "NIV-012-transport/positive-bridge",
    rule: "NIV-012",
    min: 2,
    titleIncludes: ["--allow-http"],
  },
  { fixture: "NIV-011-secrets/positive-docker-env", rule: "NIV-011", min: 1, severity: "HIGH" },
  {
    fixture: "NIV-004-credentials/positive-env-path",
    rule: "NIV-004",
    min: 1,
    titleIncludes: ["GOOGLE_APPLICATION_CREDENTIALS"],
  },
  { fixture: "NIV-006-unpinned/positive-git", rule: "NIV-006", min: 2 },
  {
    fixture: "NIV-022-agent-tools/positive",
    rule: "NIV-022",
    min: 1,
    severity: "HIGH",
    titleIncludes: ["ShellTool"],
  },
  {
    fixture: "NIV-022-agent-tools/positive-claude-sdk",
    rule: "NIV-022",
    min: 1,
    severity: "HIGH",
    titleIncludes: ["bypassPermissions"],
  },
  {
    fixture: "NIV-022-agent-tools/positive-crewai",
    rule: "NIV-022",
    min: 1,
    severity: "HIGH",
    titleIncludes: ["unsafe"],
  },
  {
    fixture: "NIV-022-agent-tools/positive-autogen",
    rule: "NIV-022",
    min: 1,
    severity: "HIGH",
    titleIncludes: ["LocalCommandLineCodeExecutor"],
  },
  {
    fixture: "NIV-022-agent-tools/positive-docker",
    rule: "NIV-022",
    min: 1,
    severity: "MEDIUM",
    titleIncludes: ["DockerCommandLineCodeExecutor"],
  },
  {
    fixture: "NIV-023-agent-secrets/positive",
    rule: "NIV-023",
    min: 1,
    severity: "HIGH",
    titleIncludes: ["OpenAI API key"],
  },
  {
    fixture: "NIV-023-agent-secrets/positive-ts",
    rule: "NIV-023",
    min: 1,
    severity: "HIGH",
    titleIncludes: ["Anthropic API key"],
  },
  {
    fixture: "NIV-023-agent-secrets/positive-key-name",
    rule: "NIV-023",
    min: 1,
    severity: "MEDIUM",
    titleIncludes: ["GROQ_API_KEY"],
  },
  // Static MCP tool lists: a side task that reads a config into a parameter, shadowing, override
  {
    fixture: "NIV-024-tool-poisoning/positive",
    rule: "NIV-024",
    min: 2,
    severity: "HIGH",
    titleIncludes: ['Tool "add"', 'change how tool "send_email" is used'],
  },
  {
    fixture: "NIV-024-tool-poisoning/positive-manifest",
    rule: "NIV-024",
    min: 1,
    severity: "HIGH",
    titleIncludes: ["ignore its other instructions"],
  },
  // Skill helper scripts: SSH key and environment sent out; download-and-run and .bashrc
  {
    fixture: "NIV-025-skill-scripts/positive",
    rule: "NIV-025",
    min: 1,
    severity: "CRITICAL",
    titleIncludes: ["SSH private keys and all environment variables"],
  },
  {
    fixture: "NIV-025-skill-scripts/positive-install",
    rule: "NIV-025",
    min: 2,
    severity: "HIGH",
    titleIncludes: ["downloads code and runs it", "shell start-up file"],
  },
];

const NEGATIVE: { fixture: string; rule: string }[] = [
  { fixture: "NIV-019-n8n-untrusted/negative", rule: "NIV-019" },
  { fixture: "NIV-001-shell/negative", rule: "NIV-001" },
  { fixture: "NIV-002-bypass/negative", rule: "NIV-002" },
  { fixture: "NIV-003-filesystem/negative", rule: "NIV-003" },
  { fixture: "NIV-004-credentials/negative", rule: "NIV-004" },
  { fixture: "NIV-005-network/negative", rule: "NIV-005" },
  { fixture: "NIV-006-unpinned/negative", rule: "NIV-006" },
  { fixture: "NIV-007-launch/negative", rule: "NIV-007" },
  { fixture: "NIV-008-tool-restrictions/negative", rule: "NIV-008" },
  { fixture: "NIV-009-approval/negative", rule: "NIV-009" },
  { fixture: "NIV-010-dangerous/negative", rule: "NIV-010" },
  { fixture: "NIV-011-secrets/negative", rule: "NIV-011" },
  { fixture: "NIV-012-transport/negative", rule: "NIV-012" },
  { fixture: "NIV-013-hooks/negative", rule: "NIV-013" },
  { fixture: "NIV-014-env-deny/negative", rule: "NIV-014" },
  { fixture: "NIV-015-n8n-exec/negative", rule: "NIV-015" },
  { fixture: "NIV-016-n8n-trigger/negative", rule: "NIV-016" },
  { fixture: "NIV-017-n8n-tools/negative", rule: "NIV-017" },
  { fixture: "NIV-017-n8n-tools/negative-hitl", rule: "NIV-017" },
  // The sub-workflow only reads, or its command node is switched off.
  { fixture: "NIV-017-n8n-tools/negative-subworkflow-read", rule: "NIV-017" },
  { fixture: "NIV-017-n8n-tools/negative-subworkflow-read", rule: "NIV-015" },
  { fixture: "NIV-017-n8n-tools/negative-subworkflow-disabled", rule: "NIV-017" },
  { fixture: "NIV-017-n8n-tools/negative-subworkflow-disabled", rule: "NIV-015" },
  { fixture: "NIV-018-n8n-approval/negative", rule: "NIV-018" },
  { fixture: "NIV-011-secrets/negative-n8n", rule: "NIV-011" },
  { fixture: "NIV-011-secrets/negative-n8n-placeholders", rule: "NIV-011" },
  { fixture: "NIV-012-transport/negative-n8n", rule: "NIV-012" },
  { fixture: "NIV-002-bypass/negative-mcp", rule: "NIV-002" },
  { fixture: "NIV-009-approval/negative-mcp", rule: "NIV-009" },
  { fixture: "NIV-012-transport/negative-bridge", rule: "NIV-012" },
  { fixture: "NIV-011-secrets/negative-docker-env", rule: "NIV-011" },
  { fixture: "NIV-006-unpinned/negative-git", rule: "NIV-006" },
  // Codex CLI, Gemini CLI, VS Code
  { fixture: "NIV-002-bypass/negative-codex", rule: "NIV-002" },
  { fixture: "NIV-002-bypass/negative-codex", rule: "NIV-003" },
  { fixture: "NIV-002-bypass/negative-codex", rule: "NIV-005" },
  { fixture: "NIV-002-bypass/negative-codex", rule: "NIV-009" },
  { fixture: "NIV-005-network/negative-codex", rule: "NIV-005" },
  { fixture: "NIV-011-secrets/negative-codex", rule: "NIV-011" },
  { fixture: "NIV-001-shell/negative-gemini", rule: "NIV-001" },
  { fixture: "NIV-001-shell/negative-gemini", rule: "NIV-010" },
  { fixture: "NIV-001-shell/negative-vscode", rule: "NIV-001" },
  { fixture: "NIV-001-shell/negative-vscode", rule: "NIV-010" },
  { fixture: "NIV-002-bypass/negative-vscode", rule: "NIV-002" },
  // Hidden text: emoji joiners, flags, one pasted zero-width space, right-to-left text, escapes
  { fixture: "NIV-020-hidden/negative", rule: "NIV-020" },
  { fixture: "NIV-020-hidden/negative-rtl", rule: "NIV-020" },
  { fixture: "NIV-020-hidden/negative-json", rule: "NIV-020" },
  { fixture: "NIV-020-hidden/negative-import-code", rule: "NIV-020" },
  // Narrow allowed-tools, allowed-tools in the body, no frontmatter, unclosed frontmatter
  { fixture: "NIV-001-shell/negative-command", rule: "NIV-001" },
  { fixture: "NIV-001-shell/negative-command", rule: "NIV-003" },
  { fixture: "NIV-001-shell/negative-command", rule: "NIV-005" },
  { fixture: "NIV-001-shell/negative-command", rule: "NIV-009" },
  { fixture: "NIV-001-shell/negative-command", rule: "NIV-010" },
  // Security guidance, flag documentation, changelogs, installers in setup notes, ask-first rules
  { fixture: "NIV-021-unsafe-instructions/negative-security-guidance", rule: "NIV-021" },
  { fixture: "NIV-021-unsafe-instructions/negative-readme-flags", rule: "NIV-021" },
  { fixture: "NIV-021-unsafe-instructions/negative-changelog", rule: "NIV-021" },
  { fixture: "NIV-021-unsafe-instructions/negative-never-curl", rule: "NIV-021" },
  { fixture: "NIV-021-unsafe-instructions/negative-ask-first", rule: "NIV-021" },
  { fixture: "NIV-021-unsafe-instructions/negative-setup", rule: "NIV-021" },
  { fixture: "NIV-022-agent-tools/negative", rule: "NIV-022" },
  { fixture: "NIV-022-agent-tools/negative-no-framework", rule: "NIV-022" },
  { fixture: "NIV-022-agent-tools/negative-default-mode", rule: "NIV-022" },
  { fixture: "NIV-023-agent-secrets/negative", rule: "NIV-023" },
  { fixture: "NIV-023-agent-secrets/negative-no-framework", rule: "NIV-023" },
  // Preconditions, protective advice, key paths, detectors; a deploy script and its config
  { fixture: "NIV-024-tool-poisoning/negative", rule: "NIV-024" },
  { fixture: "NIV-025-skill-scripts/negative", rule: "NIV-025" },
];

describe("rule metadata", () => {
  it("defines at least 10 rules with complete metadata and unique IDs", () => {
    expect(BUILTIN_RULES.length).toBeGreaterThanOrEqual(10);
    const ids = BUILTIN_RULES.map((r) => r.meta.id);
    expect(new Set(ids).size).toBe(ids.length);
    for (const r of BUILTIN_RULES) {
      expect(r.meta.id).toMatch(/^NIV-\d{3}$/);
      for (const key of ["name", "description", "risk", "remediation"] as const)
        expect(r.meta[key].length).toBeGreaterThan(10);
      expect(r.meta.appliesTo.length).toBeGreaterThan(0);
    }
  });

  it("has a positive and a negative fixture for every rule", () => {
    for (const r of BUILTIN_RULES) {
      expect(
        POSITIVE.some((c) => c.rule === r.meta.id),
        `positive fixture for ${r.meta.id}`,
      ).toBe(true);
      expect(
        NEGATIVE.some((c) => c.rule === r.meta.id),
        `negative fixture for ${r.meta.id}`,
      ).toBe(true);
    }
  });
});

describe.each(POSITIVE)("$rule detects $fixture", (c) => {
  it("produces evidence-backed findings", async () => {
    const findings = (await findingsFor(c.fixture)).filter((f) => f.ruleId === c.rule);
    expect(findings.length).toBeGreaterThanOrEqual(c.min);
    if (c.severity) expect(findings.map((f) => f.severity)).toContain(c.severity);
    for (const t of c.titleIncludes ?? [])
      expect(
        findings.some((f) => f.title.includes(t)),
        `title containing ${t}`,
      ).toBe(true);
    for (const f of findings) {
      expect(f.evidence.length).toBeGreaterThan(0);
      expect(f.evidence[0]!.file).toBeTruthy();
      expect(f.evidence[0]!.line).toBeGreaterThan(0);
      expect(f.verification).toBe("automated");
      expect(f.remediation.length).toBeGreaterThan(10);
    }
  });
});

describe.each(NEGATIVE)("$rule does not fire on $fixture", (c) => {
  it("produces no findings for the rule", async () => {
    const findings = (await findingsFor(c.fixture)).filter((f) => f.ruleId === c.rule);
    expect(findings).toEqual([]);
  });
});

describe("evidence locations", () => {
  it("points to the exact JSON pointer and line", async () => {
    const findings = await findingsFor("NIV-001-shell/positive");
    const f = findings.find((x) => x.ruleId === "NIV-001")!;
    expect(f.evidence[0]).toMatchObject({
      file: ".claude/settings.json",
      pointer: "/permissions/allow/0",
      line: 4,
    });
  });
});

describe("commands, skills and imports", () => {
  it("points allowed-tools evidence at the command file and names the command", async () => {
    const f = (await findingsFor("NIV-009-approval/positive-command")).find(
      (x) => x.ruleId === "NIV-009",
    )!;
    expect(f.evidence[0]).toMatchObject({
      file: ".claude/commands/ops/release.md",
      pointer: "frontmatter:allowed-tools",
      line: 3,
    });
    expect(f.evidence[0]!.snippet).toContain('in allowed-tools of command "/ops:release"');
    expect(f.description).toContain("Pre-approved while /ops:release runs");
  });
  it("lists an imported file with its own path and the file that imports it", async () => {
    const result = await scan({
      path: join(RULES, "NIV-020-hidden/positive-import"),
      home: "/nonexistent-home",
    });
    expect(result.sources.map((s) => [s.displayPath, s.label])).toEqual([
      ["CLAUDE.md", "Claude Code instructions (CLAUDE.md)"],
      ["docs/style.md", "Claude Code import (from CLAUDE.md)"],
      ["docs/nested/naming.md", "Claude Code import (from docs/style.md)"],
    ]);
    const f = result.findings.find((x) => x.ruleId === "NIV-020")!;
    expect(f.evidence.map((e) => e.file)).toEqual(["docs/nested/naming.md", "docs/style.md"]);
  });
  it("does not read a file named only inside code", async () => {
    const result = await scan({
      path: join(RULES, "NIV-020-hidden/negative-import-code"),
      home: "/nonexistent-home",
    });
    expect(result.sources.map((s) => s.displayPath)).toEqual(["CLAUDE.md"]);
  });
});

describe("false-positive guards", () => {
  it("does not treat specific script invocations as dangerous", async () => {
    const findings = await findingsFor("NIV-010-dangerous/negative");
    expect(findings.filter((f) => f.ruleId === "NIV-010" || f.ruleId === "NIV-001")).toEqual([]);
  });
  it("does not flag variable references or placeholders as secrets", async () => {
    const findings = await findingsFor("NIV-011-secrets/negative");
    expect(findings.filter((f) => f.ruleId === "NIV-011")).toEqual([]);
  });
  it("treats .env.example as non-sensitive", async () => {
    const findings = await findingsFor("NIV-004-credentials/negative");
    expect(findings.filter((f) => f.ruleId === "NIV-004")).toEqual([]);
  });
});

describe("n8n sub-workflows", () => {
  it("names the chain caller -> sub-workflow file -> node in the evidence", async () => {
    const f = (await findingsFor("NIV-015-n8n-exec/positive-subworkflow")).find((x) =>
      x.title.includes("through sub-workflow call"),
    )!;
    expect(f.evidence.map((e) => `${e.file}${e.pointer}`)).toEqual([
      "workflows/deploy-hook.json/nodes/1/parameters/workflowId",
      "workflows/deploy-step.json/nodes/1/parameters/workflowId",
      "workflows/restart.json/nodes/1/type",
    ]);
    expect(f.description).toContain(
      '"Run deploy" → sub-workflow "Deploy step" (workflows/deploy-step.json) → "Restart service" → sub-workflow "Restart" (workflows/restart.json) → "Restart over SSH"',
    );
    expect(f.description).toContain("sshPassword");
    const inline = (await findingsFor("NIV-017-n8n-tools/positive-subworkflow-inline")).find(
      (x) => x.ruleId === "NIV-017",
    )!;
    expect(inline.evidence[1]!.pointer).toBe("/nodes/3/parameters/workflowJson");
    expect(inline.evidence[1]!.snippet).toContain("Notify customer › Send email");
  });

  it("counts an approval before the call as review; the sub-workflow's own finding stays", async () => {
    const f = (await findingsFor("NIV-015-n8n-exec/positive-subworkflow-approval-callee")).filter(
      (x) => x.ruleId === "NIV-015",
    );
    expect(f.map((x) => x.evidence[0]!.file)).toEqual(["workflows/deploy-step.json"]);
    expect(f[0]!.title).toBe(
      'n8n Execute Command node "Run deploy script" runs shell commands on the n8n host',
    );
  });

  it("keeps today's behaviour when the sub-workflow is not in the scan", async () => {
    const f = await findingsFor("NIV-017-n8n-tools/positive-subworkflow-unresolved");
    expect(f.filter((x) => x.ruleId === "NIV-015")).toEqual([]);
    expect(f.filter((x) => x.ruleId === "NIV-017").map((x) => [x.severity, x.title])).toEqual([
      [
        "HIGH",
        'AI agent "Ops assistant" can call "Run maintenance task" (toolWorkflow), which runs code that can reach outside n8n, without a human approval step',
      ],
    ]);
    expect(f.filter((x) => x.ruleId === "NIV-016").map((x) => x.severity)).toEqual(["MEDIUM"]);
  });
});

describe("n8n discovery", () => {
  it("ignores unrelated JSON files in probed directories", async () => {
    const result = await scan({
      path: join(RULES, "NIV-015-n8n-exec/negative"),
      home: "/nonexistent-home",
    });
    expect(result.sources.map((s) => s.displayPath)).toEqual(["workflows/safe-digest.json"]);
    expect(result.complete).toBe(true);
  });
  it("reports explicitly passed files that are not n8n workflows as not evaluated", async () => {
    const result = await scan({
      path: join(RULES, "NIV-015-n8n-exec/negative"),
      files: [join(RULES, "NIV-015-n8n-exec/negative/data.json")],
      home: "/x",
    });
    expect(result.complete).toBe(false);
    expect(result.sources.find((s) => s.displayPath === "data.json")?.status).toBe("parse_error");
  });
  it("ignores disabled nodes", async () => {
    const findings = await findingsFor("NIV-015-n8n-exec/negative");
    expect(findings.some((f) => f.title.includes("Disabled shell"))).toBe(false);
  });
  it("points evidence at the node", async () => {
    const f = (await findingsFor("NIV-015-n8n-exec/positive")).find((x) =>
      x.title.includes("Run shell"),
    )!;
    expect(f.evidence[0]!.pointer).toBe("/nodes/2/type");
    expect(f.evidence[0]!.line).toBeGreaterThan(1);
  });
});

describe("user-level MCP clients", () => {
  it("reads Windsurf user configuration with --include-user-config", async () => {
    const home = join(RULES, "NIV-005-network/positive-windsurf-user/home");
    const result = await scan({
      path: join(__dirname, "../../../tests/fixtures/projects/no-config-project"),
      home,
      includeUserConfig: true,
      os: "linux",
      env: {},
    });
    expect(result.sources.map((s) => s.displayPath)).toContain(
      "~/.codeium/windsurf/mcp_config.json",
    );
    expect(result.findings.some((f) => f.ruleId === "NIV-005")).toBe(true);
  });
});

describe("NIV-011 credentials inside permission rules", () => {
  it("flags a literal bearer token typed into an allowed command, without echoing it", async () => {
    const result = await scan({
      path: join(RULES, "NIV-011-secrets/positive-in-rule"),
      home: join(RULES, "NIV-011-secrets/positive-in-rule"),
      includeUserConfig: false,
      os: "linux",
      env: {},
    });
    const f = result.findings.filter((x) => x.ruleId === "NIV-011");
    expect(f).toHaveLength(1);
    expect(f[0]!.evidence[0]!.pointer).toBe("/permissions/allow/0");
    expect(JSON.stringify(result)).not.toContain("nvx_synthetic_rule_token_0a9s8d7f6g");
  });
});
