import { describe, expect, it } from "vitest";
import { existsSync, readFileSync } from "node:fs";
import { join } from "node:path";
import { BUILTIN_RULES } from "@nivoryn/rules";
import {
  CONFIG_DIRS,
  INSTRUCTION_DIRS,
  INSTRUCTION_FILES,
  MAX_FILES_PER_INSTRUCTION_DIR,
  PROJECT_CANDIDATES,
  SKILL_DIRS,
  USER_SKILL_DIRS,
} from "../src/candidates";
import { N8N_DIRS, N8N_FOLDER_MAX_FILES, USER_CONFIG_DIRS, userCandidates } from "../src/discovery";

const ROOT = join(__dirname, "../../..");
// The public scanner repository holds only README.md of these; the private repository (the one with
// apps/web) must have all of them, so a deleted document cannot make the check pass by skipping.
const PRIVATE = existsSync(join(ROOT, "apps/web"));
const inScope = (doc: string): boolean => PRIVATE || existsSync(join(ROOT, doc));
const DOCS = ["README.md", "public-repo/README.md", "docs/security/data-handling.md"].filter(
  inScope,
);

/** The shared "what it reads" table between the read-paths markers. */
function table(doc: string): string {
  const text = readFileSync(join(ROOT, doc), "utf8");
  const start = text.indexOf("<!-- read-paths:begin");
  const end = text.indexOf("<!-- read-paths:end -->");
  expect(start, `${doc} has no read-paths block`).toBeGreaterThan(-1);
  return text.slice(start, end);
}

/** Every location the code reads, spelled the way the documents spell it. */
function expectedLocations(): string[] {
  const home = "/H";
  const out = [
    ...PROJECT_CANDIDATES.map((c) => c.relPath),
    ...INSTRUCTION_FILES.map((f) => f.relPath),
    ...INSTRUCTION_DIRS.map((d) => `${d.dir}/`),
    ...SKILL_DIRS.map((d) => `${d}/*/SKILL.md`),
    ...N8N_DIRS.map((d) => `${d}/`),
    ...CONFIG_DIRS.map((d) => `${d.dir}/`),
    ...USER_CONFIG_DIRS.map((d) => `~/${d.dir}/`),
    ".devcontainer/*/devcontainer.json",
    "~/.codex/<name>.config.toml",
    "~/.claude/plugins/cache/",
    "~/.claude/agents/*.md",
    "~/.claude/CLAUDE.md",
    "~/.codex/AGENTS.md",
    "~/.gemini/GEMINI.md",
    "~/.claude/commands/*.md",
    ...USER_SKILL_DIRS.map((d) => `~/${d}/*/SKILL.md`),
  ];
  for (const c of userCandidates(home, "linux", {})) {
    const p = c.absPath;
    if (p.startsWith("/H/.config/")) out.push(p.slice("/H/.config/".length));
    else if (p.startsWith("/H/")) out.push(`~/${p.slice(3)}`);
  }
  return [...new Set(out)];
}

describe("documents match what the scanner reads", () => {
  for (const doc of DOCS) {
    it(`${doc} lists every location the scanner reads`, () => {
      const t = table(doc);
      const missing = expectedLocations().filter((p) => !t.includes(p));
      expect(missing).toEqual([]);
      expect(t).toContain(`at most ${N8N_FOLDER_MAX_FILES} files`);
      expect(t).toContain(`at most ${MAX_FILES_PER_INSTRUCTION_DIR} per folder`);
    });
  }

  it.skipIf(!PRIVATE)(
    "the site's list (apps/web/src/lib/read-paths.ts) names every location the scanner reads",
    () => {
      const site = readFileSync(join(ROOT, "apps/web/src/lib/read-paths.ts"), "utf8");
      const missing = expectedLocations().filter((p) => !site.includes(p));
      expect(missing).toEqual([]);
    },
  );

  it.skipIf(DOCS.length < 2)("the three read-paths tables are identical", () => {
    // Prettier pads each copy to its own column widths; compare the words only.
    const words = (t: string) => t.replace(/[\s|-]+/g, " ").trim();
    const [a, ...rest] = DOCS.map((d) => words(table(d)));
    for (const t of rest) expect(t).toBe(a);
  });

  for (const doc of ["README.md", "public-repo/README.md", "docs/product/rules.md"].filter(
    inScope,
  )) {
    it(`${doc} lists every rule`, () => {
      const text = readFileSync(join(ROOT, doc), "utf8");
      const missing = BUILTIN_RULES.map((r) => r.meta.id).filter(
        (id) => !text.includes(`| ${id} `),
      );
      expect(missing).toEqual([]);
    });
  }
});
