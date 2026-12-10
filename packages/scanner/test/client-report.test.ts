import { afterAll, beforeAll, describe, expect, it } from "vitest";
import { cp, mkdtemp, readFile, rm, writeFile } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { plainText, type ScanResult } from "@nivoryn/shared";
import { buildReportModel, clientSummary, renderClientHtml } from "@nivoryn/report-engine";
import { runCli } from "../src/cli";
import { IGNORE_FILE_NAME } from "../src/ignore";

const RISKY = join(__dirname, "../../../tests/fixtures/projects/risky-agency-project");
const EMPTY = join(__dirname, "../../../tests/fixtures/projects/no-config-project");
const GITHUB_TOKEN = "ghp_" + "A1b2C3d4E5f6G7h8I9j0K1l2M3n4O5p6Q7r8";
const ESC = "\u001b";
let tmp: string;
let dir: string;
let saved: string;

async function run(args: string[]) {
  let stdout = "";
  let stderr = "";
  const code = await runCli(args, { stdout: (s) => (stdout += s), stderr: (s) => (stderr += s) });
  return { code, stdout, stderr };
}

const inAMonth = () => {
  const d = new Date();
  d.setUTCDate(d.getUTCDate() + 30);
  return d.toISOString().slice(0, 10);
};

beforeAll(async () => {
  tmp = await mkdtemp(join(tmpdir(), "nivoryn-client-"));
  dir = join(tmp, "project");
  await cp(RISKY, dir, { recursive: true });
  await writeFile(
    join(dir, IGNORE_FILE_NAME),
    JSON.stringify({
      version: 1,
      entries: [
        {
          rule: "NIV-006",
          file: ".mcp.json",
          node: "browser",
          reason: `Pinned in the image</td><script>alert(1)</script> ${ESC}[31mred${ESC}[0m`,
          expires: inAMonth(),
          acceptedBy: "Jane <b>Doe</b>",
        },
      ],
    }),
  );
  saved = join(tmp, "scan.json");
  expect((await run(["scan", "-p", dir, "--format", "json", "-o", saved])).code).toBe(0);
});
afterAll(async () => {
  await rm(tmp, { recursive: true, force: true });
});

async function clientReport(args: string[]): Promise<string> {
  const out = join(tmp, `client-${Math.random().toString(36).slice(2)}.html`);
  const r = await run(["report", "-s", saved, "-o", out, ...args]);
  expect(r.stderr).toContain("HTML report written");
  expect(r.code).toBe(0);
  return readFile(out, "utf8");
}

describe("client hand-over report", () => {
  it("has a cover, a summary, findings with fixes, accepted risks and scope, and no marketing", async () => {
    const html = await clientReport(["--client", "Acme Corp", "--prepared-by", "Bright Agency"]);
    const scan = JSON.parse(await readFile(saved, "utf8")) as ScanResult;
    expect(html).toContain("<dt>Prepared for</dt><dd>Acme Corp</dd>");
    expect(html).toContain("<dt>Prepared by</dt><dd>Bright Agency</dd>");
    expect(html).toContain(scan.createdAt.slice(0, 10));
    expect(html).toContain(`<dt>Scanner version</dt><dd class="mono">${scan.tool.version}</dd>`);
    expect(html).toMatch(
      /<p class="lead">Bright Agency reviewed the AI agent configuration of Acme Corp/,
    );
    for (const id of ["summary", "findings", "accepted", "scope"])
      expect(html).toContain(`id="${id}"`);
    expect(html).toContain("What was checked");
    expect(html).toContain("What was not checked");
    expect(html).toContain("How to fix it.");
    expect(html).toContain(scan.findings[0]!.remediation.slice(0, 40).replace(/"/g, "&quot;"));
    // Severity groups in order.
    expect(html.indexOf("Critical (")).toBeLessThan(html.indexOf("High ("));
    // Accepted risks: reason, expiry and who.
    expect(html).toContain(scan.accepted![0]!.acceptance!.expires);
    expect(html).toContain("Jane &lt;b&gt;Doe&lt;/b&gt;");
    // Only the footer names the scanner.
    expect(html.match(/NIVORYN/g)).toHaveLength(1);
    expect(html).toContain(`Scanned with NIVORYN ${scan.tool.version}`);
    expect(html).not.toContain("Every AI action must earn permission");
    expect(html).not.toContain("<svg");
    expect(html).toContain("Content-Security-Policy");
  });

  it("escapes HTML and strips terminal escapes in every user-supplied text", async () => {
    const html = await clientReport([
      "--client",
      `<script>alert('c')</script>${ESC}[2J${ESC}]0;title\u0007Acme`,
      "--prepared-by",
      `"><img src=x onerror=alert(1)> \u202Eycnega`,
    ]);
    expect(html).not.toMatch(/<script|<img|<b>/);
    expect(html).not.toContain(ESC);
    expect(html).not.toContain("\u202E");
    expect(html).not.toContain("\u0007");
    expect(html).toContain("&lt;script&gt;alert(&#39;c&#39;)&lt;/script&gt;Acme");
    expect(html).toContain("&lt;/td&gt;&lt;script&gt;alert(1)&lt;/script&gt; red");
    expect(html).toContain("<title>AI agent security review — &lt;script&gt;");
  });

  it("never prints a secret given as a label", async () => {
    const html = await clientReport(["--client", `Acme ${GITHUB_TOKEN}`]);
    expect(html).not.toContain(GITHUB_TOKEN);
    expect(html).toContain("Acme");
    // Secrets in the scanned files stay redacted too.
    expect(html).not.toMatch(/ghp_[A-Za-z0-9]{36}/);
  });

  it("works on scan with --format html", async () => {
    const out = join(tmp, "from-scan.html");
    const r = await run([
      "scan",
      "-p",
      dir,
      "-f",
      "html",
      "-o",
      out,
      "--client",
      "Acme",
      "--prepared-by",
      "Agency",
    ]);
    expect(r.code).toBe(0);
    expect(await readFile(out, "utf8")).toContain("<dt>Prepared for</dt><dd>Acme</dd>");
  });

  it.each([
    [["--client", "Acme", "-f", "json"], /--format html or pdf/],
    [["--client", "Acme", "-f", "sarif"], /--format html or pdf/],
    [["--prepared-by", "Agency"], /--prepared-by needs --client/],
    [["--client", `  ${ESC}[0m\t `], /--client is empty/],
    [["--client", "x".repeat(201)], /longer than 200/],
  ])("rejects %j", async (args, message) => {
    const r = await run(["report", "-s", saved, "-o", join(tmp, "never.html"), ...args]);
    expect(r.code).toBe(2);
    expect(r.stderr).toMatch(message);
  });

  it("rejects --client with the terminal format on scan", async () => {
    const r = await run(["scan", "-p", dir, "--client", "Acme"]);
    expect(r.code).toBe(2);
    expect(r.stderr).toMatch(/--format html or pdf/);
  });

  it("summarises an empty scan honestly", async () => {
    const r = await run(["scan", "-p", EMPTY, "--format", "json"]);
    const scan = JSON.parse(r.stdout) as ScanResult;
    const summary = clientSummary(buildReportModel(scan), "Acme");
    expect(summary).toMatch(/found none .* nothing was checked/);
    const html = renderClientHtml(scan, { client: "Acme" });
    expect(html).toContain("No risks were accepted.");
    expect(html).not.toContain("Prepared by");
  });
});

describe("plainText", () => {
  it("removes CSI, OSC and lone escapes, controls and bidi characters", () => {
    expect(
      plainText(`a${ESC}[1;31mb${ESC}[0m c${ESC}]8;;http://x${ESC}\\d${ESC}]8;;${ESC}\\`),
    ).toBe("ab cd");
    expect(plainText("x\u009b31my\u0000z\u200b\u202Ew")).toBe("xyzw");
    expect(plainText("  a \n\t b\r\n")).toBe("a b");
  });
});
