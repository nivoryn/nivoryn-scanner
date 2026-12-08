import { describe, expect, it } from "vitest";
import { n8nApprovalGaps } from "../src/rules/n8n";
import { n8nDoc } from "./audit-n8n-helpers";

/**
 * Same class as audit R3, found in NIV-018 while fixing it: every Approve/Decline approval reported
 * every unguarded action after it, so k chained approvals before k actions gave k x k findings
 * (44 KB in, 22,500 findings, 11 MB out). Each approval now reports at most ten actions one by one
 * and sums up the rest in one finding. In the public corpus no approval has more than three.
 */

const approval = (name: string) => ({
  name,
  type: "n8n-nodes-base.slack",
  parameters: {
    operation: "sendAndWait",
    approvalOptions: { values: { approvalType: "double" } },
  },
});
const send = (name: string) => ({
  name,
  type: "n8n-nodes-base.gmail",
  parameters: { operation: "send", sendTo: "team@example.test" },
});
const hook = { name: "Hook", type: "n8n-nodes-base.webhook", parameters: { path: "x" } };
const to = (...names: string[]) => names.map((node) => ({ node }));

/** Hook -> a0 -> a1 -> ... -> a(A-1) -> [s0 ... s(B-1)] in parallel. */
function chain(A: number, B: number): string {
  const nodes: unknown[] = [hook];
  const c: Record<string, unknown> = { Hook: { main: [to("a0")] } };
  const sends = Array.from({ length: B }, (_, j) => `s${j}`);
  for (let i = 0; i < A; i++) {
    nodes.push(approval(`a${i}`));
    c[`a${i}`] = { main: [i + 1 < A ? to(`a${i + 1}`) : to(...sends)] };
  }
  for (const s of sends) nodes.push(send(s));
  return JSON.stringify({ name: "chain", nodes, connections: c });
}

describe("output grows with the input, not with its square", () => {
  it("150 chained approvals before 150 sends", () => {
    const text = chain(150, 150);
    const t = performance.now();
    const findings = n8nApprovalGaps([n8nDoc(text)]);
    expect(performance.now() - t).toBeLessThan(5000);
    expect(findings).toHaveLength(150 * 11); // was 22,500
    expect(JSON.stringify(findings).length).toBeLessThan(40 * text.length);
    const first = findings.filter((f) => f.title.includes('"a0"'));
    expect(first).toHaveLength(11);
    expect(
      first
        .slice(0, 10)
        .every((f) => /^Approval "a0" is not checked before "s\d+" runs$/.test(f.title)),
    ).toBe(true);
    expect(first[10]).toMatchObject({
      title: 'Approval "a0" does not stop 140 more actions after Decline',
      severity: "HIGH",
    });
    expect(first[10]!.detail).toMatch(
      /"s\d+", "s\d+", "s\d+", "s\d+", "s\d+" and 135 more also run/,
    );
  });

  it("thirty actions started beside an approval that guards nothing", () => {
    const sends = Array.from({ length: 30 }, (_, j) => `s${j}`);
    const text = JSON.stringify({
      name: "beside",
      nodes: [hook, approval("Ask"), ...sends.map(send)],
      connections: { Hook: { main: [to("Ask", ...sends)] } },
    });
    const findings = n8nApprovalGaps([n8nDoc(text)]);
    expect(findings).toHaveLength(11);
    expect(
      findings.filter((f) =>
        f.title.endsWith('runs beside approval "Ask" without waiting for the answer'),
      ),
    ).toHaveLength(10);
    expect(findings[10]!.title).toBe(
      '20 more actions run beside approval "Ask" without waiting for the answer',
    );
  });
});

describe("ordinary workflows are reported as before (negative)", () => {
  it("one approval before three sends: three findings, no summary", () => {
    const findings = n8nApprovalGaps([n8nDoc(chain(1, 3))]);
    expect(findings.map((f) => f.title).sort()).toEqual([
      'Approval "a0" is not checked before "s0" runs',
      'Approval "a0" is not checked before "s1" runs',
      'Approval "a0" is not checked before "s2" runs',
    ]);
  });

  it("an approval whose answer is checked before fifteen sends: nothing", () => {
    const sends = Array.from({ length: 15 }, (_, j) => `s${j}`);
    const text = JSON.stringify({
      name: "checked",
      nodes: [
        hook,
        approval("Ask"),
        {
          name: "Approved?",
          type: "n8n-nodes-base.if",
          parameters: {
            conditions: {
              conditions: [
                {
                  leftValue: "={{ $json.data.approved }}",
                  rightValue: "",
                  operator: { type: "boolean", operation: "true", singleValue: true },
                },
              ],
            },
          },
        },
        ...sends.map(send),
      ],
      connections: {
        Hook: { main: [to("Ask")] },
        Ask: { main: [to("Approved?")] },
        "Approved?": { main: [to(...sends), []] },
      },
    });
    expect(n8nApprovalGaps([n8nDoc(text)])).toEqual([]);
  });

  it("exactly ten unguarded sends: ten findings, no summary", () => {
    const findings = n8nApprovalGaps([n8nDoc(chain(1, 10))]);
    expect(findings).toHaveLength(10);
    expect(findings.some((f) => f.title.includes("more actions"))).toBe(false);
  });
});
