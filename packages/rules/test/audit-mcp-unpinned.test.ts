import { describe, expect, it } from "vitest";
import { join } from "node:path";
import { scan } from "../../scanner/src/scan";
import type { McpServer, ParsedDocument } from "../src";
import { packageExecution } from "../src/rules/mcp";

/**
 * Audit E07 (scanner-evasion 07): an unpinned package started through env … npx, bun x, deno run
 * npm:, podman run, docker container run, npm x, pnpx or uv run --with was not reported. Pinned
 * versions and image digests stay quiet. Package names are made up.
 */

const FIXTURES = join(__dirname, "../../../tests/fixtures/audit/mcp");

async function niv006(dir: string) {
  const result = await scan({ path: join(FIXTURES, dir), home: "/nonexistent-home" });
  expect(result.complete).toBe(true);
  return result.findings.filter((f) => f.ruleId === "NIV-006");
}

function server(command: string, args: string[]): McpServer {
  const data = { mcpServers: { s: { command, args } } };
  const doc: ParsedDocument = {
    source: { displayPath: ".mcp.json", kind: "claude-code-mcp", label: "test", scope: "project" },
    data,
    text: JSON.stringify(data),
  };
  return {
    name: "s",
    doc,
    path: ["mcpServers", "s"],
    command,
    args,
    env: {},
    urlKey: "url",
    headers: {},
    headersKey: "headers",
    disabled: false,
    raw: data.mcpServers.s,
  };
}

describe("probe fixture", () => {
  it("reports each runner spelling of the probe, pointing at the package argument", async () => {
    const found = await niv006("unpinned-runner-evade");
    const byServer = Object.fromEntries(found.map((f) => [f.server, f]));
    expect(Object.keys(byServer).sort()).toEqual([
      "bunx",
      "dcr",
      "deno",
      "envwrap",
      "npmx",
      "pnpx",
      "podman",
      "uvrun",
    ]);
    expect(byServer.envwrap!.title).toBe(
      'MCP server "envwrap" runs an unpinned package (npx some-mcp-server)',
    );
    expect(byServer.envwrap!.evidence[0]!.pointer).toBe("/mcpServers/envwrap/args/3");
    expect(byServer.bunx!.title).toContain("(bun x some-mcp-server)");
    expect(byServer.deno!.title).toContain("(deno run npm:some-mcp-server)");
    expect(byServer.deno!.evidence[0]!.pointer).toBe("/mcpServers/deno/args/2");
    expect(byServer.podman!.title).toContain("(podman run ghcr.io/acme/mcp:latest)");
    expect(byServer.dcr!.title).toContain("(docker container run acme/mcp)");
    expect(byServer.dcr!.evidence[0]!.pointer).toBe("/mcpServers/dcr/args/4");
    expect(byServer.npmx!.title).toContain("(npm x some-mcp-server)");
    expect(byServer.npmx!.description).toContain("-y/--yes");
    expect(byServer.pnpx!.title).toContain("(pnpx some-mcp-server)");
    expect(byServer.uvrun!.title).toContain("(uv run --with some-mcp-server)");
    expect(byServer.uvrun!.evidence[0]!.pointer).toBe("/mcpServers/uvrun/args/2");
  });

  it("npx -c runs a command string and installs nothing by itself: not reported", async () => {
    // npm's libnpmexec only installs the positional package or --package; with -c alone the
    // command runs with the binaries already on the PATH.
    const found = await niv006("unpinned-runner-evade");
    expect(found.some((f) => f.server === "npxc")).toBe(false);
  });

  it("the same runners with pinned versions, digests, local scripts or project scripts are quiet", async () => {
    expect(await niv006("unpinned-runner-pinned")).toEqual([]);
  });
});

describe("packageExecution", () => {
  it.each([
    [["env", "-u", "HOME", "FOO=1", "npx", "pkg-a"], "npx", "pkg-a", false],
    [["sudo", "-E", "uvx", "pkg-b"], "uvx", "pkg-b", false],
    [["nerdctl", "run", "--rm", "-i", "acme/x:latest"], "nerdctl run", "acme/x:latest", false],
    [["podman", "container", "run", "acme/x:2.1"], "podman container run", "acme/x:2.1", true],
    [
      ["deno", "run", "--config", "deno.json", "jsr:@example/mcp"],
      "deno run",
      "jsr:@example/mcp",
      false,
    ],
    [
      ["deno", "run", "https://deno.land/x/mcp@v1.2.3/mod.ts"],
      "deno run",
      "https://deno.land/x/mcp@v1.2.3/mod.ts",
      true,
    ],
    [
      ["deno", "run", "https://raw.example.test/main/mod.ts"],
      "deno run",
      "https://raw.example.test/main/mod.ts",
      false,
    ],
    [["uv", "run", "--with=pkg-c>=1.0", "pkg-c"], "uv run --with", "pkg-c>=1.0", false],
    [
      ["uv", "run", "--with", "pkg-d==2.0", "--with", "pkg-e", "x"],
      "uv run --with",
      "pkg-e",
      false,
    ],
    [["npm", "x", "--", "pkg-f@1.0.0"], "npm x", "pkg-f@1.0.0", true],
  ] as const)("%j", (words, runner, spec, pinned) => {
    const pe = packageExecution(server(words[0], words.slice(1)));
    expect(pe).toMatchObject({ runner, spec, pinned });
  });

  it("finds the image after options that take a value (health checks, labels)", () => {
    const args = [
      "run",
      "-i",
      "--rm",
      "--init",
      "--health-cmd",
      "node -e 'x'",
      "--health-interval",
      "30s",
      "--health-retries",
      "3",
      "--label",
      "a=b",
      "--cpus",
      "1",
      "acme/mcp:1.2.0",
    ];
    expect(packageExecution(server("docker", args))).toMatchObject({
      spec: "acme/mcp:1.2.0",
      pinned: true,
      argIndex: 14,
    });
  });

  it.each([
    [["env", "NODE_ENV=production"]],
    [["env", "node", "server.js"]],
    [["bun", "run", "start"]],
    [["bun", "server.ts"]],
    [["deno", "run", "-A", "main.ts"]],
    [["deno", "task", "dev"]],
    [["uv", "run", "server.py"]],
    [["npm", "run", "x"]],
    [["docker", "container", "ls"]],
    [["podman", "ps"]],
    [["npx", "-c", "some-mcp-server --stdio"]],
  ] as const)("%j is not a package launch", (words) => {
    expect(packageExecution(server(words[0], words.slice(1)))).toBeUndefined();
  });
});
