import { describe, expect, it } from "vitest";
import { join } from "node:path";
import { mkdtemp, readFile, rm, writeFile } from "node:fs/promises";
import { tmpdir } from "node:os";
import { plainSummary, scanResultSchema, type Finding, type Severity } from "@nivoryn/shared";
import { renderHtml } from "@nivoryn/report-engine";
import { runCli } from "../src/cli";
import { scan } from "../src/scan";

const PROJECTS = join(__dirname, "../../../tests/fixtures/projects");

function finding(
  ruleId: string,
  severity: Severity,
  extra: { title?: string; file?: string; snippet?: string } = {},
): Finding {
  return {
    id: "F-001",
    ruleId,
    ruleName: `Rule ${ruleId}`,
    severity,
    title: extra.title ?? "title",
    description: "",
    risk: "",
    remediation: "",
    confidence: "high",
    method: "static",
    evidence: [{ file: extra.file ?? ".claude/settings.json", snippet: extra.snippet ?? "" }],
    verification: "automated",
  };
}

async function run(args: string[]) {
  let stdout = "";
  let stderr = "";
  const code = await runCli(args, { stdout: (s) => (stdout += s), stderr: (s) => (stderr += s) });
  return { code, stdout, stderr };
}

describe("plain-language summary", () => {
  it("maps the risky agency fixture to five fixed sentences, most severe first", async () => {
    const result = await scan({ path: join(PROJECTS, "risky-agency-project") });
    expect(result.plainSummary).toEqual([
      "An agent here can run any shell command without asking.",
      "Permission prompts are turned off, so the agent does not ask before it acts.",
      "An MCP server downloads a script and runs it.",
      "A key is stored in plain text in .mcp.json.",
      "An agent can read ~/.ssh.",
    ]);
    // Deterministic: the same input gives the same sentences.
    expect(plainSummary(result)).toEqual(result.plainSummary);
    expect(scanResultSchema.safeParse(result).success).toBe(true);
  });

  it("uses evidence for the variant and never more than five sentences", () => {
    const out = plainSummary({
      findings: [
        finding("NIV-005", "MEDIUM"),
        finding("NIV-004", "HIGH", { snippet: '"Read(~/.aws/credentials)" in permissions.allow' }),
        finding("NIV-012", "HIGH", { title: 'Remote MCP server "x" uses unencrypted HTTP' }),
        finding("NIV-009", "MEDIUM", { snippet: '"Bash(git push:*)"' }),
        finding("NIV-013", "MEDIUM", { title: "hook runs a command that contacts the network" }),
        finding("NIV-006", "MEDIUM"),
        finding("NIV-001", "CRITICAL"),
      ],
      complete: true,
    });
    expect(out).toEqual([
      "An agent here can run any shell command without asking.",
      "An agent can read ~/.aws.",
      "An MCP server is reached over plain HTTP, which is not encrypted.",
      "An agent can push code with git without asking.",
      "An agent can send data to any website.",
    ]);
  });

  it("names one file with a stored key, or counts several; MEDIUM says 'may'", () => {
    expect(plainSummary({ findings: [finding("NIV-011", "HIGH", { file: ".mcp.json" })] })).toEqual(
      ["A key is stored in plain text in .mcp.json."],
    );
    expect(
      plainSummary({
        findings: [
          finding("NIV-011", "HIGH", { file: ".mcp.json" }),
          finding("NIV-011", "HIGH", { file: ".cursor/mcp.json" }),
        ],
      }),
    ).toEqual(["Keys are stored in plain text in 2 files."]);
    expect(
      plainSummary({ findings: [finding("NIV-011", "MEDIUM", { file: ".mcp.json" })] }),
    ).toEqual(["A key or password may be stored in plain text in .mcp.json."]);
  });

  it("leaves out INFO, dismissed and diagnostic findings; says when nothing matched or a file was unread", () => {
    const dismissed = {
      ...finding("NIV-001", "CRITICAL"),
      verification: "false_positive" as const,
    };
    expect(
      plainSummary({
        findings: [finding("NIV-014", "INFO"), dismissed, finding("NIV-000", "INFO")],
        complete: true,
      }),
    ).toEqual([
      "No risky setting was found in the files that were checked. This does not prove the setup is safe.",
    ]);
    const out = plainSummary({
      findings: [1, 2, 3, 4, 5, 6].map((i) => finding(`NIV-01${i}`, "HIGH")),
      complete: false,
    });
    expect(out).toHaveLength(5);
    expect(out[4]).toBe("Some files could not be checked, so their risks are unknown.");
    expect(plainSummary({ findings: [], sources: [] })).toEqual([
      "No agent configuration was found, so nothing was checked.",
    ]);
    expect(plainSummary({ findings: [finding("NIV-999", "HIGH")] })).toEqual([
      "A risk was found: Rule NIV-999.",
    ]);
  });

  it("is at the top of terminal output, in JSON as plainSummary and in the HTML report", async () => {
    const path = join(PROJECTS, "risky-agency-project");
    const t = await run(["scan", "--path", path, "--no-color"]);
    const inShort = t.stdout.indexOf("In short");
    expect(inShort).toBeGreaterThan(0);
    expect(inShort).toBeLessThan(t.stdout.indexOf("Files"));
    expect(t.stdout).toContain("   An agent here can run any shell command without asking.");

    const j = await run(["scan", "--path", path, "--format", "json"]);
    const json = JSON.parse(j.stdout) as { plainSummary: string[]; summary: { total: number } };
    expect(json.plainSummary).toHaveLength(5);
    expect(json.summary.total).toBe(19); // the counts object is unchanged

    const result = await scan({ path });
    const html = renderHtml(result);
    expect(html).toContain('<section id="in-short">');
    expect(html.indexOf("in-short")).toBeLessThan(html.indexOf('id="summary"'));
    expect(html).toContain("<li>A key is stored in plain text in .mcp.json.</li>");

    // A report rendered from an older JSON result (no plainSummary) still gets one.
    const tmp = await mkdtemp(join(tmpdir(), "nivoryn-sum-"));
    try {
      const { plainSummary: _drop, ...old } = result;
      void _drop;
      const file = join(tmp, "old.json");
      await writeFile(file, JSON.stringify(old));
      const out = join(tmp, "r.html");
      const r = await run(["report", "--scan", file, "--format", "html", "--output", out]);
      expect(r.code).toBe(0);
      expect(await readFile(out, "utf8")).toContain(
        "<li>An agent here can run any shell command without asking.</li>",
      );
    } finally {
      await rm(tmp, { recursive: true, force: true });
    }
  });
});
