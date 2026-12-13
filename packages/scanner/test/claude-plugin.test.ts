import { describe, expect, it } from "vitest";
import { existsSync, readdirSync, readFileSync, statSync } from "node:fs";
import { join, relative } from "node:path";

// The Claude Code plugin lives in public-repo/ here; in the public repository those files sit at
// the root (.claude-plugin/marketplace.json and plugin/). Check whichever layout this checkout has.
const ROOT = join(__dirname, "../../..");
const BASE = existsSync(join(ROOT, "public-repo")) ? join(ROOT, "public-repo") : ROOT;
const PRESENT = existsSync(join(BASE, ".claude-plugin/marketplace.json"));
const PRIVATE = existsSync(join(ROOT, "apps/web"));

const SCANNER_VERSION: string = JSON.parse(
  readFileSync(join(ROOT, "packages/scanner/package.json"), "utf8"),
).version;

function readJson(path: string): Record<string, unknown> {
  return JSON.parse(readFileSync(path, "utf8")) as Record<string, unknown>;
}

function filesUnder(dir: string): string[] {
  return readdirSync(dir).flatMap((name) => {
    const p = join(dir, name);
    return statSync(p).isDirectory() ? filesUnder(p) : [p];
  });
}

describe.skipIf(!PRESENT && !PRIVATE)("Claude Code plugin", () => {
  const marketplacePath = join(BASE, ".claude-plugin/marketplace.json");

  it("has a marketplace.json with the required fields", () => {
    const m = readJson(marketplacePath);
    expect(m.name).toBe("nivoryn-scanner");
    expect((m.owner as { name?: string }).name).toBeTruthy();
    const plugins = m.plugins as { name: string; source: string; version?: string }[];
    expect(plugins).toHaveLength(1);
    expect(plugins[0]!.name).toBe("nivoryn");
    expect(plugins[0]!.source).toMatch(/^\.\//);
    expect(plugins[0]!.source).not.toContain("..");
    // plugin.json carries the version; a second one in the entry only causes a validate warning.
    expect(plugins[0]!.version).toBeUndefined();
  });

  const m = PRESENT ? readJson(marketplacePath) : { plugins: [{ source: "./plugin" }] };
  const pluginDir = join(BASE, (m.plugins as { source: string }[])[0]!.source);

  it("has a plugin.json whose name matches the marketplace entry and a version below 1.0", () => {
    const p = readJson(join(pluginDir, ".claude-plugin/plugin.json"));
    expect(p.name).toBe("nivoryn");
    expect(p.version).toMatch(/^0\.\d+\.\d+$/);
    expect(p.description).toBeTruthy();
    expect((p.author as { name?: string }).name).toBeTruthy();
    expect(p.license).toBe("Apache-2.0");
    // No automatic behaviour: no hooks, MCP servers, LSP servers or monitors.
    for (const key of ["hooks", "mcpServers", "lspServers", "experimental", "commands"]) {
      expect(p, key).not.toHaveProperty(key);
    }
    for (const path of ["hooks", ".mcp.json", ".lsp.json", "monitors", "bin", ".npmrc"]) {
      expect(existsSync(join(pluginDir, path)), path).toBe(false);
    }
  });

  it("pins every nivoryn invocation to the scanner's package.json version", () => {
    const files = filesUnder(pluginDir).filter((f) => f.endsWith(".md"));
    expect(files.length).toBeGreaterThanOrEqual(4);
    let pins = 0;
    for (const file of files) {
      const text = readFileSync(file, "utf8");
      const where = relative(BASE, file);
      for (const [, version] of text.matchAll(/nivoryn@(\d[^\s`"')]*)/g)) {
        expect(version, where).toBe(SCANNER_VERSION);
        pins++;
      }
      expect(text, where).not.toMatch(/nivoryn@(latest|next|\^|~)/);
      // Any npx call to nivoryn names an exact version.
      for (const [call] of text.matchAll(/npx\s+(?:-y\s+)?nivoryn[^\s`]*/g)) {
        expect(call, where).toBe(`npx -y nivoryn@${SCANNER_VERSION}`);
      }
    }
    expect(pins).toBeGreaterThan(0);
  });

  it("has skills with a description, no pre-approved tools and no --write in a command", () => {
    const skills = readdirSync(join(pluginDir, "skills"));
    expect(skills.sort()).toEqual(["explain", "review-agent-configs", "scan"]);
    for (const skill of skills) {
      const text = readFileSync(join(pluginDir, "skills", skill, "SKILL.md"), "utf8");
      const fm = /^---\n([\s\S]*?)\n---\n/.exec(text)?.[1];
      expect(fm, skill).toBeDefined();
      expect(fm, skill).toMatch(/^description: \S/m);
      expect(fm, skill).not.toMatch(/allowed-tools|hooks:/);
      // No `!`command`` injection: nothing runs before the user's request reaches Claude.
      expect(text, skill).not.toMatch(/!`|```!/);
      for (const [block] of text.matchAll(/```bash\n[\s\S]*?```/g)) {
        expect(block, skill).not.toContain("--write");
      }
    }
    // The scan and explain commands only run when the user types them.
    for (const skill of ["scan", "explain"]) {
      const text = readFileSync(join(pluginDir, "skills", skill, "SKILL.md"), "utf8");
      expect(text, skill).toMatch(/^disable-model-invocation: true$/m);
    }
  });

  it("has a README of at least 40 words outside code blocks", () => {
    const text = readFileSync(join(pluginDir, "README.md"), "utf8").replace(/```[\s\S]*?```/g, "");
    expect(text.split(/\s+/).filter(Boolean).length).toBeGreaterThanOrEqual(40);
  });
});
