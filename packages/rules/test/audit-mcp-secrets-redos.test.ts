import { describe, expect, it } from "vitest";
import { detectSecretFormats, secretMatches } from "@nivoryn/shared";
import type { ParsedDocument } from "../src";
import { classifySecret, exposedSecrets } from "../src/rules/secrets";
import { n8nSecrets } from "../src/rules/n8n";

/**
 * Audit R4 (scanner-robustness 04), NIV-011 part: the "embeds a variable reference" test in
 * classifySecret (`\$\{[^}]+\}`) and the `{{ … }}` scans in n8nSecrets were quadratic in the length
 * of one string ("${" or "{" repeated: 80 KB took over a second, 1 MB minutes).
 */

function mcpDoc(env: Record<string, string>, args: string[] = ["x.js"]): ParsedDocument {
  const data = { mcpServers: { s: { command: "node", args, env } } };
  return {
    source: { displayPath: ".mcp.json", kind: "claude-code-mcp", label: "test", scope: "project" },
    data,
    text: JSON.stringify(data),
  };
}

function n8nDoc(parameters: Record<string, unknown>): ParsedDocument {
  const data = {
    nodes: [{ name: "a", type: "n8n-nodes-base.set", parameters }],
    connections: {},
  };
  return {
    source: {
      displayPath: "workflows/w.json",
      kind: "n8n-workflow",
      label: "test",
      scope: "project",
    },
    data,
    text: JSON.stringify(data),
  };
}

function timeOf(fn: () => void): number {
  const t = performance.now();
  fn();
  return performance.now() - t;
}

const MB = 1_000_000;

describe("hostile strings run in linear time", () => {
  const values = [
    "${".repeat(MB / 2),
    "${a".repeat(MB / 3),
    "$A".repeat(MB / 2),
    "{".repeat(MB),
    "{{".repeat(MB / 2),
    "={{".repeat(MB / 3),
    "=" + "{{ x ".repeat(MB / 5),
    "a=b&".repeat(MB / 4),
    "key='".repeat(MB / 5),
    "apiKey: '".repeat(MB / 9),
    "<a".repeat(MB / 2),
  ];
  for (const v of values) {
    it(`classifySecret on ${JSON.stringify(v.slice(0, 8))}… (${v.length} chars)`, () => {
      const ms = timeOf(() => classifySecret("API_TOKEN", v));
      expect(ms).toBeLessThan(1500);
    });
    it(`NIV-011 MCP env and args on ${JSON.stringify(v.slice(0, 8))}…`, () => {
      const ms = timeOf(() => exposedSecrets([mcpDoc({ API_TOKEN: v }, ["--token=" + v, v])]));
      expect(ms).toBeLessThan(3000);
    });
    it(`NIV-011 n8n parameter on ${JSON.stringify(v.slice(0, 8))}…`, () => {
      const ms = timeOf(() => n8nSecrets([n8nDoc({ v, jsCode: v, url: v })]));
      expect(ms).toBeLessThan(3000);
    });
  }

  it("grows linearly: 4x the input costs far less than 16x the time", () => {
    const run = (n: number) =>
      Math.max(
        timeOf(() => {
          n8nSecrets([n8nDoc({ v: "{".repeat(n) })]);
          exposedSecrets([mcpDoc({ API_TOKEN: "${".repeat(n / 2) })]);
        }),
        1,
      );
    run(10_000); // warm-up
    // The fastest of three runs, so a garbage-collection pause in the parallel suite does not count.
    const best = (n: number) => Math.min(run(n), run(n), run(n));
    const a = best(50_000);
    const b = best(200_000);
    expect(b / a).toBeLessThan(10);
  });
});

describe("references are still recognised", () => {
  it.each(["Bearer ${TOKEN}", "${env:API_KEY}", "token-${SUFFIX}-v1", "${{ secrets.API_KEY }}"])(
    "%s is a reference, not a literal",
    (v) => {
      expect(classifySecret("API_TOKEN", v)).toBeUndefined();
    },
  );
});

describe("credential formats stay linear on a whole value (audit E09 removed the 8 KB window)", () => {
  const openers = [
    "-----BEGIN RSA PRIVATE KEY-----<",
    "<a",
    "sk-",
    "eyJabcdefgh.",
    "postgres://a:",
    "https://a:",
    "mysql://a:",
    ";password=",
    ";Password=abcd1234 ",
    "Host=localhost;Password=abcd1234;",
    ";AccountKey=",
    "1234567890:AA",
    "discord.com/api/webhooks/1234567/",
    "hooks.slack.com/services/TABCDEF/BABCDEF/",
    "mysql -p",
    " -u a:",
    "DB_PASS=",
    "authorization: ",
    "Bearer ",
    "Bearer x",
  ];
  for (const o of openers) {
    it(`detectSecretFormats and secretMatches on ${JSON.stringify(o)} repeated to 1 MB`, () => {
      const text = o.repeat(Math.ceil(MB / o.length));
      const ms = timeOf(() => {
        detectSecretFormats(text);
        secretMatches(text);
      });
      expect(ms).toBeLessThan(3000);
    });
  }

  it("code assignments, form bodies and expression literals stay linear", () => {
    for (const v of [
      "a='".repeat(MB / 3),
      "apiKey: '" + "x".repeat(MB),
      "a=b&".repeat(MB / 4) + " ",
      "={{ '" + "' + '".repeat(MB / 5) + " }}",
      "={{ " + "\\".repeat(MB) + " }}",
    ]) {
      const ms = timeOf(() => n8nSecrets([n8nDoc({ jsCode: v, body: v, value: v })]));
      expect(ms).toBeLessThan(3000);
    }
  });

  it("pinned and static data with many credentials give a bounded number of findings", () => {
    const headers: Record<string, string> = {};
    for (let i = 0; i < 2000; i++) headers[`x-api-key-${i}`] = `FAKEq8Lm2Vx7Rt4Wz9Ny5Pc${i}`;
    const data = {
      nodes: [{ name: "a", type: "n8n-nodes-base.webhook", parameters: {} }],
      connections: {},
      pinData: { a: [{ json: { headers } }] },
    };
    const doc: ParsedDocument = {
      source: {
        displayPath: "workflows/w.json",
        kind: "n8n-workflow",
        label: "test",
        scope: "project",
      },
      data,
      text: JSON.stringify(data),
    };
    const found = n8nSecrets([doc]);
    expect(found).toHaveLength(10);
    expect(found[9]!.detail).toContain("1990 more");
  });
});
