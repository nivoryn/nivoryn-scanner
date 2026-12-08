import { describe, expect, it, vi } from "vitest";
import { join } from "node:path";

// Simulate EACCES on one file. (Tests often run as root, where chmod 000 has no effect.)
vi.mock("node:fs/promises", async (importOriginal) => {
  const actual = await importOriginal<typeof import("node:fs/promises")>();
  return {
    ...actual,
    // The scanner opens files with open() (bounded read), so the error is raised there.
    open: vi.fn(async (p: Parameters<typeof actual.open>[0], ...rest: unknown[]) => {
      if (String(p).endsWith(".mcp.json")) {
        const err = new Error("EACCES: permission denied") as NodeJS.ErrnoException;
        err.code = "EACCES";
        throw err;
      }
      return (actual.open as (...a: unknown[]) => Promise<unknown>)(p, ...rest);
    }),
  };
});

const { scan } = await import("../src/scan");

describe("permission errors", () => {
  it("records unreadable files and marks the scan incomplete without crashing", async () => {
    const result = await scan({
      path: join(__dirname, "../../../tests/fixtures/projects/risky-agency-project"),
      home: "/nonexistent-home",
    });
    const mcp = result.sources.find((s) => s.displayPath === ".mcp.json")!;
    expect(mcp.status).toBe("unreadable");
    expect(mcp.detail).toContain("EACCES");
    expect(result.complete).toBe(false);
    expect(
      result.findings.some((f) => f.ruleId === "NIV-000" && f.title.includes(".mcp.json")),
    ).toBe(true);
    // Other files are still evaluated
    expect(result.findings.some((f) => f.ruleId === "NIV-002")).toBe(true);
  });
});
