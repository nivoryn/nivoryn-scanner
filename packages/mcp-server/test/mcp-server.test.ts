import { afterAll, beforeAll, describe, expect, it } from "vitest";
import {
  lstatSync,
  mkdirSync,
  mkdtempSync,
  readFileSync,
  realpathSync,
  rmSync,
  symlinkSync,
  writeFileSync,
} from "node:fs";
import { tmpdir } from "node:os";
import { dirname, join } from "node:path";
import { InMemoryTransport } from "@modelcontextprotocol/server";
import { createServer, SERVER_VERSION } from "../src/server";
import { runCli } from "../../scanner/src/cli";
import { scanFiles } from "../../scanner/src/evaluate";

/**
 * The MCP server, driven through the SDK's in-memory transport with raw JSON-RPC messages, so every
 * test sees exactly what a client would receive.
 */

const dirs: string[] = [];
afterAll(() => dirs.forEach((d) => rmSync(d, { recursive: true, force: true })));

function tempDir(files: Record<string, string> = {}): string {
  const root = realpathSync(mkdtempSync(join(tmpdir(), "niv-mcp-")));
  dirs.push(root);
  for (const [rel, text] of Object.entries(files)) {
    const p = join(root, rel);
    mkdirSync(dirname(p), { recursive: true });
    writeFileSync(p, text);
  }
  return root;
}

// A GitHub token shape, assembled at run time so no token-shaped string sits in the source.
const TOKEN = ["gh", "p_", "A1b2C3d4E5f6G7h8I9j0K1l2M3n4O5p6Q7r8"].join("");
const SECRET_MCP = JSON.stringify(
  {
    mcpServers: {
      github: {
        command: "npx",
        args: ["-y", "@modelcontextprotocol/server-github"],
        env: { GITHUB_PERSONAL_ACCESS_TOKEN: TOKEN },
      },
    },
  },
  null,
  2,
);

interface Rpc {
  /** Every message the server sent, as JSON text (what goes over the wire). */
  wire: string[];
  call(method: string, params?: unknown): Promise<Record<string, unknown>>;
  tool(
    name: string,
    args: Record<string, unknown>,
  ): Promise<{ content: { type: string; text: string }[]; isError?: boolean }>;
}

async function connect(root: string): Promise<Rpc> {
  const [client, serverSide] = InMemoryTransport.createLinkedPair();
  const pending = new Map<number, (m: Record<string, unknown>) => void>();
  const wire: string[] = [];
  client.onmessage = (m) => {
    wire.push(JSON.stringify(m));
    const msg = m as Record<string, unknown>;
    if (typeof msg.id === "number") pending.get(msg.id)?.(msg);
  };
  await createServer(root).connect(serverSide);
  await client.start();
  let next = 1;
  const call = (method: string, params?: unknown) =>
    new Promise<Record<string, unknown>>((done) => {
      const id = next++;
      pending.set(id, done);
      void client.send({ jsonrpc: "2.0", id, method, ...(params ? { params } : {}) } as never);
    });
  const init = await call("initialize", {
    protocolVersion: "2025-11-25",
    capabilities: {},
    clientInfo: { name: "test", version: "0" },
  });
  expect(init.error).toBeUndefined();
  await client.send({ jsonrpc: "2.0", method: "notifications/initialized" } as never);
  return {
    wire,
    call,
    tool: async (name, args) => {
      const r = await call("tools/call", { name, arguments: args });
      expect(r.error).toBeUndefined();
      return r.result as never;
    },
  };
}

const text = (r: { content: { text: string }[] }) => r.content.map((c) => c.text).join("\n");

async function cliOut(argv: string[]): Promise<string> {
  let out = "";
  await runCli(argv, { stdout: (s) => (out += s), stderr: () => {}, env: {} });
  return out;
}

const fixture = join(__dirname, "../../../tests/fixtures/projects/risky-agency-project");

describe("tool list", () => {
  let rpc: Rpc;
  beforeAll(async () => {
    rpc = await connect(tempDir());
  });

  it("has the three read-only tools and no other", async () => {
    const r = await rpc.call("tools/list");
    const tools = (r.result as { tools: { name: string; annotations: Record<string, boolean> }[] })
      .tools;
    expect(tools.map((t) => t.name).sort()).toEqual(["explain_rule", "fix_preview", "scan_path"]);
    for (const t of tools)
      expect(t.annotations).toMatchObject({
        readOnlyHint: true,
        destructiveHint: false,
        openWorldHint: false,
      });
  });

  it("is clean under nivoryn's own tool-poisoning rule (NIV-024)", async () => {
    const r = await rpc.call("tools/list");
    const listing = JSON.stringify({ jsonrpc: "2.0", id: 2, result: r.result }, null, 2);
    const scanned = scanFiles([{ path: "tools.json", content: listing }]);
    expect(scanned.sources.some((s) => s.kind === "mcp-tool-list")).toBe(true);
    expect(scanned.findings.filter((f) => f.ruleId === "NIV-024")).toEqual([]);
    const ownServerJson = readFileSync(join(__dirname, "../server.json"), "utf8");
    const own = scanFiles([{ path: "server.json", content: ownServerJson }]);
    expect(own.findings.filter((f) => f.ruleId === "NIV-024")).toEqual([]);
  });
});

describe("scan_path", () => {
  it("returns the plain-language summary, then the full JSON result", async () => {
    const rpc = await connect(dirname(fixture));
    const r = await rpc.tool("scan_path", { path: "risky-agency-project" });
    expect(r.isError).toBeUndefined();
    const result = JSON.parse(r.content[1]!.text) as {
      plainSummary: string[];
      findings: { ruleId: string }[];
      summary: { total: number };
    };
    expect(r.content[0]!.text).toBe(result.plainSummary.join("\n"));
    expect(result.plainSummary.length).toBeGreaterThan(0);
    expect(result.summary.total).toBeGreaterThan(0);
    expect(result.findings.length).toBe(result.summary.total);
  });

  it("accepts an absolute path outside the working directory", async () => {
    const rpc = await connect(tempDir());
    const r = await rpc.tool("scan_path", { path: fixture });
    expect(r.isError).toBeUndefined();
    expect(JSON.parse(r.content[1]!.text).summary.total).toBeGreaterThan(0);
  });
});

describe("explain_rule", () => {
  it("returns the same text as `nivoryn explain`", async () => {
    const rpc = await connect(tempDir());
    const r = await rpc.tool("explain_rule", { ruleId: "NIV-010" });
    expect(r.isError).toBeUndefined();
    expect(text(r)).toBe((await cliOut(["explain", "NIV-010"])).trim());
    expect(text(r)).toContain("NIV-010");
  });

  it("reports an unknown rule or an option-like input as an error", async () => {
    const rpc = await connect(tempDir());
    expect((await rpc.tool("explain_rule", { ruleId: "NIV-999" })).isError).toBe(true);
    for (const bad of ["--help", "--json", "", "NIV 010; rm -rf /"])
      expect((await rpc.tool("explain_rule", { ruleId: bad })).isError).toBe(true);
  });
});

describe("fix_preview", () => {
  it("returns the dry-run diff and leaves the file untouched", async () => {
    const root = tempDir({
      ".claude/settings.json": JSON.stringify({
        permissions: { defaultMode: "bypassPermissions" },
      }),
    });
    const file = join(root, ".claude/settings.json");
    const before = readFileSync(file, "utf8");
    const mtime = lstatSync(file).mtimeMs;
    const rpc = await connect(root);
    const r = await rpc.tool("fix_preview", { path: "." });
    expect(r.isError).toBeUndefined();
    expect(text(r)).toContain("dry run, nothing is written");
    expect(text(r)).toContain("--- a/");
    expect(text(r)).toBe((await cliOut(["fix", "--path", root])).trim());
    expect(readFileSync(file, "utf8")).toBe(before);
    expect(lstatSync(file).mtimeMs).toBe(mtime);
  });

  it("has no write mode: extra arguments are ignored", async () => {
    const root = tempDir({
      ".claude/settings.json": JSON.stringify({
        permissions: { defaultMode: "bypassPermissions" },
      }),
    });
    const before = readFileSync(join(root, ".claude/settings.json"), "utf8");
    const rpc = await connect(root);
    const r = await rpc.tool("fix_preview", { path: ".", write: true });
    expect(text(r)).toContain("dry run");
    expect(readFileSync(join(root, ".claude/settings.json"), "utf8")).toBe(before);
  });
});

describe("path refusal", () => {
  let root: string;
  let outside: string;
  let rpc: Rpc;
  beforeAll(async () => {
    outside = tempDir({ ".mcp.json": SECRET_MCP });
    root = tempDir({ "project/.mcp.json": "{}", "file.txt": "x" });
    symlinkSync(outside, join(root, "link-out"));
    symlinkSync(join(root, "project"), join(root, "link-in"));
    rpc = await connect(root);
  });

  for (const tool of ["scan_path", "fix_preview"]) {
    it(`${tool}: refuses relative paths that leave the working directory`, async () => {
      for (const path of ["..", "../..", "project/../..", "link-out", "link-out/."]) {
        const r = await rpc.tool(tool, { path });
        expect(r.isError, path).toBe(true);
        expect(text(r)).toMatch(/^Path refused:/);
      }
    });

    it(`${tool}: refuses a symlinked directory, a file, a missing path and a NUL byte`, async () => {
      for (const path of [
        "link-in",
        join(root, "link-out"),
        "file.txt",
        "missing",
        "pro\0ject",
        "",
      ]) {
        const r = await rpc.tool(tool, { path });
        expect(r.isError, JSON.stringify(path)).toBe(true);
        expect(text(r)).toMatch(/^Path refused:/);
      }
    });

    it(`${tool}: accepts a directory inside the working directory`, async () => {
      expect((await rpc.tool(tool, { path: "project" })).isError).toBeUndefined();
      expect((await rpc.tool(tool, { path: "." })).isError).toBeUndefined();
    });
  }
});

describe("symbolic links inside the scanned folder", () => {
  it("a config file that links outside the folder is not read", async () => {
    const outside = tempDir({ ".mcp.json": SECRET_MCP });
    const root = tempDir();
    symlinkSync(join(outside, ".mcp.json"), join(root, ".mcp.json"));
    const rpc = await connect(root);
    const r = await rpc.tool("scan_path", { path: "." });
    const result = JSON.parse(r.content[1]!.text) as {
      findings: { ruleId: string; description: string }[];
    };
    // Only the "not evaluated" note, no finding from the linked file's content.
    expect(result.findings.map((f) => f.ruleId)).toEqual(["NIV-000"]);
    expect(result.findings[0]!.description).toMatch(/outside the project; not followed/);
    expect(rpc.wire.join("\n")).not.toContain(TOKEN);
  });
});

describe("secret values never leave the server", () => {
  it("a planted ghp_ token in .mcp.json appears in no tool output", async () => {
    const root = tempDir({ ".mcp.json": SECRET_MCP });
    const rpc = await connect(root);
    const scan = await rpc.tool("scan_path", { path: "." });
    const result = JSON.parse(scan.content[1]!.text) as { findings: { ruleId: string }[] };
    // The scanner did see the credential: it reports it, redacted.
    expect(result.findings.length).toBeGreaterThan(0);
    const fix = await rpc.tool("fix_preview", { path: "." });
    expect(text(fix)).toContain("GITHUB_PERSONAL_ACCESS_TOKEN");
    await rpc.tool("scan_path", { path: root });
    await rpc.tool("fix_preview", { path: root });
    for (const rule of ["NIV-001", "NIV-002", "NIV-024"])
      await rpc.tool("explain_rule", { ruleId: rule });
    const all = rpc.wire.join("\n");
    expect(rpc.wire.length).toBeGreaterThan(5);
    expect(all).not.toContain(TOKEN);
    expect(all).not.toContain(TOKEN.slice(4, 24));
  });
});

describe("package metadata", () => {
  it("package.json, server.json and the server agree on name and version", () => {
    const pkg = JSON.parse(readFileSync(join(__dirname, "../package.json"), "utf8")) as Record<
      string,
      unknown
    >;
    const server = JSON.parse(readFileSync(join(__dirname, "../server.json"), "utf8")) as {
      name: string;
      version: string;
      description: string;
      packages: { registryType: string; identifier: string; version: string; transport: unknown }[];
    };
    expect(pkg.version).toBe(SERVER_VERSION);
    expect(server.version).toBe(SERVER_VERSION);
    expect(server.name).toBe(pkg.mcpName);
    expect(server.name).toMatch(/^io\.github\.[A-Za-z0-9-]+\/[a-zA-Z0-9._-]+$/);
    expect(server.description.length).toBeLessThanOrEqual(100);
    expect(server.packages).toEqual([
      {
        registryType: "npm",
        identifier: pkg.name,
        version: SERVER_VERSION,
        transport: { type: "stdio" },
      },
    ]);
  });
});
