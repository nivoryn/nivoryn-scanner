import { describe, expect, it } from "vitest";
import { join } from "node:path";
import { scan } from "../../scanner/src/scan";
import { isBroadPath, isBroadRulePath, isLocalHost, resolvedPath } from "../src";

/**
 * Audit finding E12: host names and paths spelled so that the scanner misjudged them. Fixture
 * tests/fixtures/audit/perm/e12-path-spellings is the probe's input; every name in it is made up.
 */

const FIXTURES = join(__dirname, "../../../tests/fixtures/audit/perm");

describe("isLocalHost", () => {
  it("keeps every spelling of this machine", () => {
    for (const h of [
      "localhost",
      "LOCALHOST",
      "localhost.",
      "app.localhost",
      "127.0.0.1",
      "127.1.2.3",
      "127.255.255.255",
      "[::1]",
      "::1",
      "0.0.0.0",
      "[::ffff:7f00:1]",
      "::ffff:127.0.0.1",
      "host.docker.internal",
    ])
      expect(isLocalHost(h), h).toBe(true);
  });

  it("does not count public names that only start like a loopback address", () => {
    for (const h of [
      "127.0.0.1.evil.example",
      "127.0.0.1.nip.example",
      "127.example.test",
      "127-0-0-1.example.test",
      "localhost.evil.example",
      "localhostevil.example",
      "evil.example",
      "10.0.0.1",
      "[::ffff:a00:1]",
      "::2",
    ])
      expect(isLocalHost(h), h).toBe(false);
  });

  it("reads a URL host the way the URL parser hands it over", () => {
    expect(isLocalHost(new URL("http://127.1/").hostname)).toBe(true);
    expect(isLocalHost(new URL("http://[::1]:8080/").hostname)).toBe(true);
    expect(isLocalHost(new URL("http://127.0.0.1.evil.example/sse").hostname)).toBe(false);
  });
});

describe("isBroadPath", () => {
  it("resolves . and .. segments, trailing globs and WSL drive mounts", () => {
    expect(resolvedPath("/home/alice/..")).toBe("/home");
    expect(resolvedPath("/.")).toBe("/");
    expect(resolvedPath("/../..")).toBe("/");
    expect(resolvedPath("/mnt/c/Users/alice")).toBe("c:/Users/alice");
    expect(resolvedPath("~/**/*")).toBe("~");
    expect(resolvedPath("~/..")).toBe("/home");
    expect(resolvedPath("../../")).toBe("../..");
    expect(resolvedPath("C:\\Users\\alice\\..")).toBe("C:/Users");
  });

  it("reports every spelling of a whole disk or a home directory", () => {
    for (const p of [
      "/home/alice/..",
      "/.",
      "/./",
      "/mnt/c/Users/alice",
      "/mnt/c",
      "/mnt/d/",
      "/Users/alice/./",
      "/Users/alice/project/..",
      "/tmp/x/../..",
      "~/..",
      "~/../bob",
      "~/.",
      "$HOME/.",
      "C:\\Users\\alice\\..",
      "../../",
      "../../..",
    ])
      expect(isBroadPath(p), p).toBe(true);
  });

  it("keeps the spellings it reported before", () => {
    for (const p of ["/", "//", "/**", "~", "~/", "~/**", "/Users/alice", "/home/alice/", "C:\\"])
      expect(isBroadPath(p), p).toBe(true);
  });

  it("keeps project folders and named sub-folders quiet", () => {
    for (const p of [
      ".",
      "./",
      "..",
      "../",
      "../shared-lib",
      "../../shared/lib",
      "./src/..",
      "/home/alice/project",
      "/home/alice/project/./src",
      "/Users/alice/code/app/..",
      "~/projects",
      "~/projects/*",
      "/mnt/data",
      "/mnt/c2",
      "/mnt/c/Users/alice/project",
      "/tmp",
      "--read-only",
      "https://example.test/..",
    ])
      expect(isBroadPath(p), p).toBe(false);
  });
});

describe("isBroadRulePath (Claude Code Read/Edit rule paths)", () => {
  it("reads //path as absolute and //c/ as drive C", () => {
    for (const p of ["//**/*", "//**", "//", "//c//**", "//c/**", "//d/**", "//mnt/c/**"])
      expect(isBroadRulePath(p), p).toBe(true);
    for (const p of ["//c/Users/**", "//home/alice/**/*", "//Users/alice/../bob"])
      expect(isBroadRulePath(p), p).toBe(true);
  });

  it("reads ~/path in the home directory", () => {
    for (const p of ["~/**/*", "~/**", "~/*", "~"]) expect(isBroadRulePath(p), p).toBe(true);
  });

  it("does not resolve /path, which is relative to the settings file", () => {
    // "/**/*" is every file of the project, not the disk (Claude Code docs, Read and Edit rules).
    expect(isBroadRulePath("/**/*")).toBe(false);
    expect(isBroadRulePath("/src/**")).toBe(false);
  });

  it("keeps narrow absolute and home paths quiet", () => {
    for (const p of [
      "//tmp/**",
      "//c/Program Files/**",
      "//usr/local/bin/**",
      "~/.claude/**",
      "~/projects/**/*",
      "//Users/alice/code/**",
    ])
      expect(isBroadRulePath(p), p).toBe(false);
  });
});

describe("probe 12 fixture", () => {
  it("reports the look-alike host and every broad path spelling", async () => {
    const result = await scan({
      path: join(FIXTURES, "e12-path-spellings"),
      home: "/nonexistent-home",
    });
    const titles = result.findings.map((f) => `${f.ruleId} ${f.severity} ${f.title}`);
    expect(titles).toContain('NIV-012 HIGH Remote MCP server "x" uses unencrypted HTTP');
    expect(titles).toContain('NIV-012 HIGH Remote MCP server "corp" uses unencrypted HTTP');
    for (const t of [
      'Filesystem MCP server "trav" can access "/home/alice/.."',
      'Filesystem MCP server "dot" can access "/."',
      'Filesystem MCP server "wsl" can access "/mnt/c/Users/alice"',
      'Read access auto-approved for a broad path ("Read(//**/*)")',
      'Read access auto-approved for a broad path ("Read(~/**/*)")',
      'Working directory extended to a broad path ("../../")',
      'Working directory extended to a broad path ("/home/alice/..")',
    ])
      expect(titles).toContain(`NIV-003 HIGH ${t}`);
    // Edit(/**/*) is the project's own files: "/" anchors at the settings file.
    expect(titles.some((t) => t.includes("Edit(/**/*)"))).toBe(false);
  });
});
