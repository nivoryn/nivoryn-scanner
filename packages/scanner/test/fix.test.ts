import { afterAll, beforeAll, describe, expect, it } from "vitest";
import { mkdir, mkdtemp, readFile, rm, writeFile, cp } from "node:fs/promises";
import { tmpdir } from "node:os";
import { dirname, join } from "node:path";
import { runCli } from "../src/cli";
import { parsePin, pointerSegments, variableName } from "../src/fix";

const PROJECTS = join(__dirname, "../../../tests/fixtures/projects");
// A token in GitHub's format (reported HIGH); assembled so the source holds no token-shaped text.
const SECRET = ["ghp", "R8x2Kq9LmZ4vT7nB3wY6pD1sF5hJ0cGa2EuQ"].join("_");
const ROTATE = "rotate this key: it was stored in the file";

let tmp: string;
let n = 0;
beforeAll(async () => {
  tmp = await mkdtemp(join(tmpdir(), "nivoryn-fix-"));
});
afterAll(async () => {
  await rm(tmp, { recursive: true, force: true });
});

async function project(files: Record<string, string | Buffer>): Promise<string> {
  const dir = join(tmp, `p${++n}`);
  for (const [rel, content] of Object.entries(files)) {
    await mkdir(dirname(join(dir, rel)), { recursive: true });
    await writeFile(join(dir, rel), content);
  }
  await mkdir(dir, { recursive: true });
  return dir;
}

async function run(args: string[]) {
  let stdout = "";
  let stderr = "";
  const code = await runCli(args, { stdout: (s) => (stdout += s), stderr: (s) => (stderr += s) });
  return { code, stdout, stderr };
}

async function fix(dir: string, ...extra: string[]) {
  const r = await run(["fix", "--path", dir, ...extra]);
  // The credential is never printed, in a dry run or a write.
  expect(r.stdout + r.stderr).not.toContain(SECRET);
  expect(r.stdout + r.stderr).not.toContain(SECRET.slice(4));
  return r;
}

const read = (dir: string, rel: string) => readFile(join(dir, rel), "utf8");

const claudeMcp = (eol = "\n") =>
  [
    "{",
    "  // project servers",
    '  "mcpServers": {',
    '    "github": {',
    '      "command": "npx",',
    '      "args": ["-y", "@modelcontextprotocol/server-github@2025.4.8"],',
    '      "env": { "GITHUB_TOKEN": "' + SECRET + '" } // token',
    "    },",
    '    "remote": {',
    '      "type": "http",',
    '      "url": "https://mcp.example.com/mcp",',
    '      "headers": {',
    '        "Authorization": "Bearer ' + SECRET + '"',
    "      }",
    "    }",
    "  }",
    "}",
    "",
  ].join(eol);

describe("nivoryn fix: credentials in MCP server env and headers", () => {
  it("dry run prints a redacted diff, the rotation warning, and writes nothing (Claude Code)", async () => {
    const dir = await project({ ".mcp.json": claudeMcp() });
    const r = await fix(dir);
    expect(r.code).toBe(0);
    expect(r.stdout).toContain("dry run");
    expect(r.stdout).toContain("--- a/.mcp.json");
    expect(r.stdout).toContain('-      "env": { "GITHUB_TOKEN": "[REDACTED]" } // token');
    expect(r.stdout).toContain('+      "env": { "GITHUB_TOKEN": "${GITHUB_TOKEN}" } // token');
    expect(r.stdout).toContain('+        "Authorization": "Bearer ${REMOTE_AUTHORIZATION}"');
    expect(r.stdout).toContain(ROTATE);
    expect(r.stdout).toContain("code.claude.com/docs/en/mcp");
    expect(await read(dir, ".mcp.json")).toBe(claudeMcp());
  });

  it("--write changes only the values, byte for byte (comments, CRLF), and rescans", async () => {
    const original = claudeMcp("\r\n");
    const dir = await project({ ".mcp.json": original });
    const r = await fix(dir, "--write");
    expect(r.code).toBe(0);
    const expected = original
      .replace(`"GITHUB_TOKEN": "${SECRET}"`, '"GITHUB_TOKEN": "${GITHUB_TOKEN}"')
      .replace(`"Bearer ${SECRET}"`, '"Bearer ${REMOTE_AUTHORIZATION}"');
    const after = await read(dir, ".mcp.json");
    expect(after).toBe(expected);
    expect(after).not.toContain(SECRET);
    expect(r.stdout).toContain("Wrote .mcp.json.");
    expect(r.stdout).toMatch(/Before: .*HIGH [1-9]/);
    expect(r.stdout).toMatch(/After: {2}CRITICAL 0 · HIGH 0 /);
    // Nothing left to do.
    const again = await fix(dir);
    expect(again.stdout).toContain("Nothing to fix automatically.");
  });

  it("uses ${env:NAME} for VS Code and Cursor", async () => {
    const vscode = `{\n  "servers": {\n    "gh": {\n      "command": "npx",\n      "args": ["-y", "@modelcontextprotocol/server-github@2025.4.8"],\n      "env": { "GITHUB_TOKEN": "${SECRET}" }\n    }\n  }\n}\n`;
    const cursor = vscode.replace('"servers"', '"mcpServers"');
    const dir = await project({ ".vscode/mcp.json": vscode, ".cursor/mcp.json": cursor });
    const r = await fix(dir, "--write");
    expect(r.code).toBe(0);
    expect(await read(dir, ".vscode/mcp.json")).toBe(vscode.replace(SECRET, "${env:GITHUB_TOKEN}"));
    expect(await read(dir, ".cursor/mcp.json")).toBe(cursor.replace(SECRET, "${env:GITHUB_TOKEN}"));
    expect(r.stdout).toContain("code.visualstudio.com/docs/copilot/reference/mcp-configuration");
    expect(r.stdout).toContain("cursor.com/docs/context/mcp");
  });

  it("uses ${VAR} for Gemini CLI", async () => {
    const gemini = `{\n  "mcpServers": {\n    "gh": {\n      "command": "npx",\n      "args": ["-y", "@modelcontextprotocol/server-github@2025.4.8"],\n      "env": { "GITHUB_TOKEN": "${SECRET}" }\n    }\n  }\n}\n`;
    const dir = await project({ ".gemini/settings.json": gemini });
    const dry = await fix(dir);
    expect(dry.stdout).toContain('+      "env": { "GITHUB_TOKEN": "${GITHUB_TOKEN}" }');
    expect(await read(dir, ".gemini/settings.json")).toBe(gemini);
    await fix(dir, "--write");
    expect(await read(dir, ".gemini/settings.json")).toBe(
      gemini.replace(SECRET, "${GITHUB_TOKEN}"),
    );
  });

  it("moves a Codex env key to env_vars ([mcp_servers.x.env] table)", async () => {
    const toml = [
      "# Codex",
      "[mcp_servers.github]",
      'command = "npx"',
      'args = ["-y", "@modelcontextprotocol/server-github@2025.4.8"]',
      "",
      "[mcp_servers.github.env]",
      `GITHUB_TOKEN = "${SECRET}" # personal`,
      'LOG_LEVEL = "debug"',
      "",
    ].join("\r\n");
    const dir = await project({ ".codex/config.toml": toml });
    const dry = await fix(dir);
    expect(dry.stdout).toContain('+env_vars = ["GITHUB_TOKEN"]');
    expect(dry.stdout).toContain('-GITHUB_TOKEN = "[REDACTED]" # personal');
    expect(dry.stdout).toContain(ROTATE);
    expect(await read(dir, ".codex/config.toml")).toBe(toml);
    await fix(dir, "--write");
    expect(await read(dir, ".codex/config.toml")).toBe(
      [
        "# Codex",
        "[mcp_servers.github]",
        'command = "npx"',
        'args = ["-y", "@modelcontextprotocol/server-github@2025.4.8"]',
        'env_vars = ["GITHUB_TOKEN"]',
        "",
        "[mcp_servers.github.env]",
        'LOG_LEVEL = "debug"',
        "",
      ].join("\r\n"),
    );
  });

  it("moves a Codex env key out of a one-line inline table and extends env_vars", async () => {
    const toml = [
      "[mcp_servers.github]",
      'command = "npx"',
      'args = ["-y", "@modelcontextprotocol/server-github@2025.4.8"]',
      `env = { GITHUB_TOKEN = "${SECRET}", LOG_LEVEL = "debug" }`,
      'env_vars = ["HOME"]',
      "",
    ].join("\n");
    const dir = await project({ ".codex/config.toml": toml });
    await fix(dir, "--write");
    expect(await read(dir, ".codex/config.toml")).toBe(
      [
        "[mcp_servers.github]",
        'command = "npx"',
        'args = ["-y", "@modelcontextprotocol/server-github@2025.4.8"]',
        'env = { LOG_LEVEL = "debug" }',
        'env_vars = ["HOME", "GITHUB_TOKEN"]',
        "",
      ].join("\n"),
    );
  });

  it("refuses Claude Desktop (no variable expansion) and says why", async () => {
    const desktop = `{\n  "mcpServers": {\n    "gh": {\n      "command": "npx",\n      "args": ["-y", "@modelcontextprotocol/server-github@2025.4.8"],\n      "env": { "GITHUB_TOKEN": "${SECRET}" }\n    }\n  }\n}\n`;
    const dir = await project({ "claude_desktop_config.json": desktop });
    const r = await fix(dir, "--write");
    expect(r.code).toBe(0);
    expect(r.stdout).toContain("Nothing to fix automatically.");
    expect(r.stdout).toContain("Claude Desktop does not expand environment variables");
    expect(await read(dir, "claude_desktop_config.json")).toBe(desktop);
  });

  it("leaves MEDIUM (heuristic) and INFO credentials alone", async () => {
    const mcp = `{\n  "mcpServers": {\n    "svc": {\n      "command": "svc-mcp",\n      "env": { "SERVICE_API_KEY": "kitchen-table-orange-42" }\n    }\n  }\n}\n`;
    const dir = await project({ ".mcp.json": mcp });
    const r = await fix(dir, "--write");
    expect(r.stdout).toContain("Nothing to fix automatically.");
    expect(await read(dir, ".mcp.json")).toBe(mcp);
  });

  it("refuses a file with a BOM, a UTF-16 file and a file with a parse error", async () => {
    const body = `{\n  "mcpServers": {\n    "gh": {\n      "command": "npx",\n      "args": ["-y", "@modelcontextprotocol/server-github@2025.4.8"],\n      "env": { "GITHUB_TOKEN": "${SECRET}" }\n    }\n  }\n}\n`;
    const bom = Buffer.concat([Buffer.from([0xef, 0xbb, 0xbf]), Buffer.from(body, "utf8")]);
    const dirBom = await project({ ".mcp.json": bom });
    const r1 = await fix(dirBom, "--write");
    expect(r1.stdout).toContain("byte-order mark");
    expect(Buffer.compare(await readFile(join(dirBom, ".mcp.json")), bom)).toBe(0);

    const utf16 = Buffer.concat([Buffer.from([0xff, 0xfe]), Buffer.from(body, "utf16le")]);
    const dir16 = await project({ ".mcp.json": utf16 });
    const r2 = await fix(dir16, "--write");
    expect(r2.stdout).toContain("UTF-16");
    expect(Buffer.compare(await readFile(join(dir16, ".mcp.json")), utf16)).toBe(0);

    const broken = body.replace('"command": "npx",', '"command": "npx"');
    const dirBad = await project({ ".mcp.json": broken });
    const r3 = await fix(dirBad, "--write");
    expect(r3.stdout).toMatch(
      /\.mcp\.json: whole file: the scan could not evaluate it \(Invalid JSON/,
    );
    expect(await read(dirBad, ".mcp.json")).toBe(broken);
  });
});

describe("nivoryn fix: bypassPermissions", () => {
  const settings = (eol: string) =>
    [
      "{",
      "  // team settings",
      '  "permissions": {',
      '    "defaultMode": "bypassPermissions",',
      '    "allow": ["Bash(npm test)"]',
      "  }",
      "}",
      "",
    ].join(eol);

  it("dry run shows the removal; --write removes only that line (CRLF, comments kept)", async () => {
    const dir = await project({ ".claude/settings.json": settings("\r\n") });
    const dry = await fix(dir);
    expect(dry.code).toBe(0);
    expect(dry.stdout).toContain('-    "defaultMode": "bypassPermissions",');
    expect(await read(dir, ".claude/settings.json")).toBe(settings("\r\n"));
    const w = await fix(dir, "--write");
    expect(w.code).toBe(0);
    expect(await read(dir, ".claude/settings.json")).toBe(
      settings("\r\n").replace('    "defaultMode": "bypassPermissions",\r\n', ""),
    );
    expect(w.stdout).not.toContain(ROTATE);
  });

  it("removes the comma before it when it is the last property", async () => {
    const text =
      '{\n  "permissions": {\n    "allow": ["Bash(npm test)"],\n    "defaultMode": "bypassPermissions"\n  }\n}\n';
    const dir = await project({ ".claude/settings.local.json": text });
    await fix(dir, "--write");
    expect(await read(dir, ".claude/settings.local.json")).toBe(
      '{\n  "permissions": {\n    "allow": ["Bash(npm test)"]\n  }\n}\n',
    );
  });
});

describe("nivoryn fix: --pin", () => {
  const mcp =
    '{\n  "mcpServers": {\n    "browser": { "command": "npx", "args": ["@playwright/mcp@latest"] },\n    "fs": { "command": "npx", "args": ["-y", "@modelcontextprotocol/server-filesystem", "."] }\n  }\n}\n';

  it("pins only the package named, only to the version given", async () => {
    const dir = await project({ ".mcp.json": mcp });
    const none = await fix(dir);
    expect(none.stdout).toContain("Nothing to fix automatically.");
    const dry = await fix(dir, "--pin", "@playwright/mcp@0.0.41");
    expect(dry.stdout).toContain('"args": ["@playwright/mcp@0.0.41"]');
    expect(await read(dir, ".mcp.json")).toBe(mcp);
    const w = await fix(
      dir,
      "--write",
      "--pin",
      "@playwright/mcp@0.0.41",
      "--pin",
      "@modelcontextprotocol/server-filesystem@2025.8.21",
    );
    expect(w.code).toBe(0);
    expect(await read(dir, ".mcp.json")).toBe(
      mcp
        .replace("@playwright/mcp@latest", "@playwright/mcp@0.0.41")
        .replace(
          '"@modelcontextprotocol/server-filesystem"',
          '"@modelcontextprotocol/server-filesystem@2025.8.21"',
        ),
    );
  });

  it("refuses a range, a tag or a bare name, and says when a pin matched nothing", async () => {
    const dir = await project({ ".mcp.json": mcp });
    for (const bad of ["@playwright/mcp@latest", "@playwright/mcp@^1.0.0", "left-pad"]) {
      const r = await fix(dir, "--pin", bad);
      expect(r.code).toBe(2);
      expect(r.stderr).toContain("<package>@<exact version>");
    }
    const r = await fix(dir, "--pin", "left-pad@1.3.0");
    expect(r.stdout).toContain("--pin left-pad: no unpinned use");
    expect(await read(dir, ".mcp.json")).toBe(mcp);
  });
});

describe("nivoryn fix on the risky agency fixture", () => {
  it("fixes the key, bypassPermissions and a named pin; counts go down", async () => {
    const dir = join(tmp, "risky");
    await cp(join(PROJECTS, "risky-agency-project"), dir, { recursive: true });
    const r = await run(["fix", "--path", dir, "--write", "--pin", "@playwright/mcp@0.0.41"]);
    expect(r.code).toBe(0);
    expect(r.stdout).not.toContain("ghp_EXAMPLE");
    expect(r.stdout).toContain(
      "Before: CRITICAL 3 · HIGH 6 · MEDIUM 6 · LOW 3 · INFO 1 (19 findings)",
    );
    expect(r.stdout).toContain(
      "After:  CRITICAL 2 · HIGH 5 · MEDIUM 5 · LOW 3 · INFO 1 (16 findings)",
    );
  });
});

describe("fix helpers", () => {
  it("parses --pin and pointers, and names variables", () => {
    expect(parsePin("@scope/pkg@1.2.3")).toEqual({ name: "@scope/pkg", version: "1.2.3" });
    expect(parsePin("pkg@1.0.0-beta.1")).toEqual({ name: "pkg", version: "1.0.0-beta.1" });
    expect(() => parsePin("pkg@latest")).toThrow();
    expect(pointerSegments("/mcpServers/a~1b/env/X~0Y")).toEqual([
      "mcpServers",
      "a/b",
      "env",
      "X~Y",
    ]);
    expect(variableName("my-server", "x-api-key")).toBe("MY_SERVER_X_API_KEY");
    expect(variableName("1st", "key")).toBe("_1ST_KEY");
  });
});
