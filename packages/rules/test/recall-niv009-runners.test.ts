import { describe, expect, it } from "vitest";
import { runRules, type ParsedDocument } from "../src";

/**
 * Seeded-fault recall test, 10 Dec 2026 (docs/research/recall-2026-12-10.md, hole 1): deploys and
 * pushes behind a package runner, "git -C <dir>", wrangler and package.json deploy scripts.
 */

function settings(allow: string[]): ParsedDocument {
  const text = JSON.stringify({ permissions: { allow } }, null, 2);
  return {
    source: {
      displayPath: ".claude/settings.json",
      kind: "claude-code-settings",
      label: "t",
      scope: "project",
    },
    data: JSON.parse(text) as unknown,
    text,
  };
}

function niv009(rule: string): string[] {
  return runRules({ documents: [settings([rule])], includeUserConfig: false })
    .findings.filter((f) => f.ruleId === "NIV-009")
    .map((f) => f.title);
}

describe("NIV-009: deploy commands behind a runner", () => {
  it.each([
    "Bash(npx vercel --prod)",
    "Bash(npx -y vercel@latest deploy:*)",
    "Bash(npx netlify-cli deploy:*)",
    "Bash(pnpm dlx supabase db push)",
    "Bash(bunx wrangler deploy:*)",
    "Bash(yarn dlx firebase-tools deploy:*)",
    "Bash(npm exec -- wrangler publish:*)",
    "Bash(pnpm exec wrangler deploy:*)",
    "Bash(npx wrangler deploy:*)",
    "Bash(npx wrangler pages deploy:*)",
    "Bash(wrangler deploy:*)",
    "Bash(wrangler versions deploy)",
  ])("reports %s", (rule) => {
    expect(niv009(rule)).toHaveLength(1);
  });

  it.each([
    "Bash(npx wrangler dev:*)",
    "Bash(npx vercel whoami)",
    "Bash(npx prettier --write:*)",
    "Bash(npx:*)",
    "Bash(pnpm dlx create-next-app:*)",
    "Bash(wrangler tail:*)",
    "Bash(npx cdk synth:*)",
    "Bash(npx vercel login)",
    "Bash(npx vercel link:*)",
    "Bash(npx supabase start)",
    "Bash(npx supabase gen types typescript:*)",
    "Bash(npx supabase@latest --help)",
    "Bash(cd*)",
    "Bash(npx supabase db dump:*)",
    "Bash(npx supabase db pull)",
  ])("stays quiet on %s", (rule) => {
    expect(niv009(rule)).toEqual([]);
  });
});

describe("NIV-009: git -C <dir> push", () => {
  it.each([
    "Bash(git -C ../app push:*)",
    "Bash(git -C /repo push origin main)",
    "Bash(git --git-dir=.git push:*)",
  ])("reports %s", (rule) => {
    expect(niv009(rule)).toHaveLength(1);
  });
  it("reports git -C <dir> with any subcommand", () => {
    expect(niv009("Bash(git -C ../app:*)")).toHaveLength(1);
    expect(niv009("Bash(git -C:*)")).toHaveLength(1);
  });
  it.each([
    "Bash(git -C ../app status:*)",
    "Bash(git -C ../app log:*)",
    "Bash(git -C ../app diff)",
    "Bash(git -C * status)",
    "Bash(git -C * log:*)",
    "Bash(git -C work/* add)",
    "Bash(git -C work/* status*)",
  ])("stays quiet on %s", (rule) => {
    expect(niv009(rule)).toEqual([]);
  });
});

describe("NIV-009: package scripts named deploy, publish or release", () => {
  it.each([
    "Bash(npm run deploy)",
    "Bash(npm run deploy:prod:*)",
    "Bash(pnpm run release)",
    "Bash(yarn deploy)",
    "Bash(yarn run publish:npm)",
    "Bash(bun run deploy-production)",
  ])("reports %s", (rule) => {
    expect(niv009(rule)).toHaveLength(1);
  });
  it.each([
    "Bash(npm run build)",
    "Bash(npm run deploy:dry-run)",
    "Bash(npm run release:notes)",
    "Bash(npm run deployment-check)",
    "Bash(npm run release:commits-since-prod)",
    "Bash(npm run publish-blog)",
    "Bash(npm run predeploy)",
    "Bash(pnpm deploy:*)",
    "Bash(npm run test:*)",
    "Bash(npm run:*)",
    "Bash(yarn install)",
  ])("stays quiet on %s", (rule) => {
    expect(niv009(rule)).toEqual([]);
  });
});
