import { describe, expect, it } from "vitest";
import { readFileSync } from "node:fs";
import { join } from "node:path";
import { n8nUntrustedFlows } from "../src/rules/n8n";
import { n8nDoc } from "./audit-n8n-helpers";

/**
 * Audit R3 (scanner-robustness probe 03): NIV-019 (a) reported every AI node x sender pair, so a
 * chain of k AI nodes before k senders gave k x k findings (30 KB in, 38 MB out; 122 KB crashed
 * with "Invalid string length"). It now reports each sender once: a sender reached by one AI node
 * keeps its old title, one reached by several gets one finding that names the first few.
 */

const FIXTURES = join(__dirname, "../../../tests/fixtures");
const fixture = (rel: string) => n8nDoc(readFileSync(join(FIXTURES, rel), "utf8"));

/** tri(T, L, S) of the probe: T anonymous webhooks -> chain of L AI nodes -> chain of S senders. */
function tri(T: number, L: number, S: number, sender = true): string {
  const nodes: unknown[] = [];
  const c: Record<string, unknown> = {};
  const edge = (a: string, b: string) => (c[a] = { main: [[{ node: b }]] });
  for (let i = 0; i < T; i++) {
    nodes.push({ name: `w${i}`, type: "n8n-nodes-base.webhook" });
    edge(`w${i}`, "l0");
  }
  for (let i = 0; i < L; i++) {
    nodes.push({ name: `l${i}`, type: "n8n-nodes-base.openAi" });
    edge(`l${i}`, i + 1 < L ? `l${i + 1}` : "s0");
  }
  for (let i = 0; i < S; i++) {
    nodes.push(
      sender
        ? { name: `s${i}`, type: "n8n-nodes-base.gmail", parameters: { sendTo: "={{$json.e}}" } }
        : { name: `s${i}`, type: "n8n-nodes-base.noOp" },
    );
    if (i + 1 < S) edge(`s${i}`, `s${i + 1}`);
  }
  return JSON.stringify({ name: "tri", nodes, connections: c });
}

describe("output grows with the input, not with its square", () => {
  it("the probe's 30 KB file: one finding per sender, report not much larger than the input", () => {
    const text = tri(1, 150, 150);
    const findings = n8nUntrustedFlows([n8nDoc(text)]);
    expect(findings).toHaveLength(150); // was 22,500
    expect(JSON.stringify(findings).length).toBeLessThan(20 * text.length); // was 38 MB
    // AI nodes are counted up to 50 per sender (repair pass: one labelling walk for all of them).
    expect(findings[0]!.title).toBe(
      '"s0" sends text that more than 50 AI nodes write from outside input ("w0") to a recipient set at run time, with no human review',
    );
    expect(findings[0]!.detail).toContain('AI nodes "l0", "l1", "l2", "l3", "l4" and over 45 more');
    // The sender plus at most five AI nodes as evidence.
    expect(findings[0]!.evidence).toHaveLength(6);
  });

  it("the 122 KB file that crashed the scan is fast", () => {
    const text = tri(1, 600, 600);
    const t = performance.now();
    const findings = n8nUntrustedFlows([n8nDoc(text)]);
    expect(performance.now() - t).toBeLessThan(5000);
    expect(findings).toHaveLength(600);
  });

  it("many triggers do not multiply anything", () => {
    const findings = n8nUntrustedFlows([n8nDoc(tri(200, 50, 50))]);
    expect(findings).toHaveLength(50);
    expect(findings.every((f) => f.title.includes('("w0")'))).toBe(true);
  });
});

describe("findings that existed keep their exact title", () => {
  it("a sender reached by one AI node", () => {
    expect(
      n8nUntrustedFlows([
        fixture("rules/NIV-019-n8n-untrusted/positive/workflows/form-ai-email.json"),
      ]),
    ).toMatchObject([
      {
        title:
          '"Send report" sends text that AI node "Report Writer" writes from outside input ("On form submission") to a recipient set at run time, with no human review',
        severity: "HIGH",
        evidence: [
          {
            snippet:
              'Lead magnet › Send report: n8n-nodes-base.gmail after "Report Writer" (agent)',
          },
        ],
      },
    ]);
  });
  it("a public post written by one AI node", () => {
    expect(
      n8nUntrustedFlows([
        fixture("rules/NIV-019-n8n-untrusted/positive/workflows/form-publish.json"),
      ]),
    ).toMatchObject([
      {
        title:
          '"Post on LinkedIn" publishes text that AI node "Write post" writes from outside input ("On form submission"), with no human review',
        severity: "MEDIUM",
      },
    ]);
  });
  it("the SSRF finding", () => {
    expect(
      n8nUntrustedFlows([
        fixture("rules/NIV-019-n8n-untrusted/positive/workflows/webhook-ssrf.json"),
      ]).map((f) => f.title),
    ).toEqual(['HTTP Request "Fetch page" calls a host taken from outside input ("Webhook")']);
  });
});

describe("one sender after several AI nodes", () => {
  const doc = fixture("audit/n8n/niv019-grouped/workflows/two-writers-one-sender.json");

  it("is one finding naming both AI nodes", () => {
    const findings = n8nUntrustedFlows([doc]);
    expect(findings).toHaveLength(1);
    const [f] = findings;
    expect(f!.title).toBe(
      '"Send answer" sends text that 2 AI nodes write from outside input ("Form") to a recipient set at run time, with no human review',
    );
    // One of them has a tool, so it can be told to put private data in the mail.
    expect(f!.severity).toBe("HIGH");
    expect(f!.detail).toContain('AI nodes "Draft", "Polish" write text that reaches "Send answer"');
    expect(f!.detail).toContain('"Polish" has tools or retrieval');
    expect(f!.evidence.map((e) => e.pointer)).toEqual([
      "/nodes/4/parameters",
      "/nodes/1/type",
      "/nodes/2/type",
    ]);
  });
});

describe("no new reports for ordinary flows (negative)", () => {
  it("several AI nodes before a send to a fixed address", () => {
    const text = tri(1, 5, 1).replace("={{$json.e}}", "team@example.test");
    expect(n8nUntrustedFlows([n8nDoc(text)])).toEqual([]);
  });
  it("several AI nodes before a send, behind an authenticated webhook", () => {
    const text = tri(1, 5, 3).replace(
      '"type":"n8n-nodes-base.webhook"',
      '"type":"n8n-nodes-base.webhook","parameters":{"authentication":"headerAuth"}',
    );
    expect(n8nUntrustedFlows([n8nDoc(text)])).toEqual([]);
  });
  it("several AI nodes whose text passes a Send-and-Wait approval first", () => {
    expect(
      n8nUntrustedFlows([fixture("audit/n8n/niv019-grouped/workflows/two-writers-approved.json")]),
    ).toEqual([]);
  });
  it("AI nodes followed by no sender", () => {
    expect(n8nUntrustedFlows([n8nDoc(tri(1, 50, 50, false))])).toEqual([]);
  });
});
