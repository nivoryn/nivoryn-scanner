import { describe, expect, it } from "vitest";
import { tmpdir } from "node:os";
import { PathRefused, resolveDirectory } from "../src/paths";

// Audit of 13 December 2026 (docs/quality/audit-2026-12-13.md), A10: on Windows, even an lstat of
// \\server\share connects to that server over SMB and can send the user's NTLM credentials.
describe("A10: network (UNC) and device paths are refused before any file system call", () => {
  for (const p of [
    "\\\\attacker.example\\share",
    "//attacker.example/share",
    "\\\\?\\UNC\\attacker.example\\share",
    "\\\\.\\pipe\\x",
    "\\/attacker.example/share",
  ])
    it(JSON.stringify(p), async () => {
      const err = await resolveDirectory(p, tmpdir()).catch((e: unknown) => e);
      expect(err).toBeInstanceOf(PathRefused);
      expect((err as Error).message).toContain("Network (UNC) and device paths are refused");
    });

  it("a normal absolute path still works", async () => {
    await expect(resolveDirectory(tmpdir(), tmpdir())).resolves.toBeTruthy();
  });
});
