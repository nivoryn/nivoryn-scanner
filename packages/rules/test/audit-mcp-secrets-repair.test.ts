import { describe, expect, it } from "vitest";
import { join } from "node:path";
import { scan } from "../../scanner/src/scan";
import type { ParsedDocument } from "../src";
import { n8nSecrets } from "../src/rules/n8n";
import { classifySecret, exposedSecrets } from "../src/rules/secrets";

/**
 * Repair pass of the NIV-011 fixes (C19, E05, C17, E09), from the verifier's findings: a slow path
 * on URLs with many path segments, well-known example passwords in leetspeak, a cookie header in
 * pinned data, pagination tokens and session names taken for credentials, and a hosted MCP URL
 * with a key inside a shell string. Every value is made up.
 */

const FIXTURES = join(__dirname, "../../../tests/fixtures/audit/mcp");

function mcp(server: Record<string, unknown>): ParsedDocument {
  const data = { mcpServers: { s: server } };
  return {
    source: { displayPath: ".mcp.json", kind: "claude-code-mcp", label: "test", scope: "project" },
    data,
    text: JSON.stringify(data),
  };
}

function wf(extra: Record<string, unknown>, nodes: unknown[] = []): ParsedDocument {
  const data = {
    name: "W",
    nodes: [{ name: "Hook", type: "n8n-nodes-base.webhook", parameters: { path: "x" } }, ...nodes],
    connections: {},
    ...extra,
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
const n8nTitles = (doc: ParsedDocument) => n8nSecrets([doc]).map((f) => f.title);

describe("URLs with many path segments are scanned quickly", () => {
  const rep = (u: string, n: number) => u.repeat(Math.ceil(n / u.length)).slice(0, n);
  const cases: [string, string][] = [];
  for (const unit of ["a/", "\\'", "ab1/", "abcdefgh/", "Zq8vR2mL7xT4bN9cK1pW6/"])
    for (const host of ["https://mcp.zapier.com/api/", "https://a.example/"])
      cases.push([unit, host + rep(unit, 1_000_000)]);
  // Query strings and URLs inside a shell string go through the same code.
  for (const unit of ["a=1&", "api_key=FAKEq8vR2mL7xT4bN9cK1pW6&", "token=x&"])
    cases.push([unit, "https://a.example/mcp?" + rep(unit, 1_000_000)]);
  cases.push(["shell", "npx mcp-remote " + rep("https://a.example/a?k=1 ", 1_000_000)]);
  it.each(cases)("%j repeated to 1 MB, as url and as argument", (_unit, url) => {
    for (const server of [
      { type: "http", url },
      { command: "npx", args: ["-y", "mcp-remote", url] },
    ]) {
      const t = performance.now();
      exposedSecrets([mcp(server)]);
      expect(performance.now() - t).toBeLessThan(1000);
    }
  });

  it("still finds a key in a path segment after many short ones", () => {
    const url = `https://a.example/${"a/".repeat(5000)}sk-ant-FAKE0123456789abcdefABCDEF/mcp`;
    expect(exposedSecrets([mcp({ type: "http", url })]).map((f) => f.title)).toEqual([
      'Credential embedded in MCP server "s" URL',
    ]);
  });
});

describe("well-known example passwords in leetspeak", () => {
  it.each(["P@ssw0rd", "MyP@ss123", "P@ssword1", "Adm1n!234", "W3lc0me!", "S3cr3t!x", "dev@1234"])(
    "%s under a password key is quiet",
    (v) => {
      expect(classifySecret("PGPASSWORD", v)).toBeUndefined();
      expect(classifySecret("APP_PASSWORD", v)).toBeUndefined();
    },
  );
  it.each(["Kettle#94x", "Zebra7!Moon", "tR9#vLq2w"])(
    "%s under a password key is reported",
    (v) => {
      expect(classifySecret("PGPASSWORD", v)?.reason).toBe(
        "literal password under a password key name",
      );
    },
  );
});

describe("a Cookie header with several cookies in pinned data", () => {
  const headers = (h: Record<string, string>) =>
    wf({ pinData: { Hook: [{ json: { headers: h, body: {} } }] } });

  it("is reported, and its value is not in the finding", () => {
    const cookie = "session=FAKEk2Jd8Qx7Lm4Np9Rt1Vw3Yz5Ab7C; theme=dark";
    const found = n8nSecrets([headers({ cookie })]);
    expect(found.map((f) => f.title)).toEqual([
      'Credential in pinned data of n8n node "Hook" (cookie)',
    ]);
    expect(found[0]!.severity).toBe("HIGH");
    expect(found[0]!.secretValues).toContain("FAKEk2Jd8Qx7Lm4Np9Rt1Vw3Yz5Ab7C");
    expect(JSON.stringify({ ...found[0], secretValues: [] })).not.toContain(
      "FAKEk2Jd8Qx7Lm4Np9Rt1Vw3Yz5Ab7C",
    );
  });

  it.each(["theme=dark; lang=en-US", "_ga=GA1.2.1234.5678; consent=yes", "session=abc"])(
    "%s is quiet",
    (cookie) => {
      expect(n8nTitles(headers({ cookie }))).toEqual([]);
    },
  );
});

describe("pagination tokens and session names are not credentials", () => {
  const stat = (s: Record<string, unknown>) => n8nTitles(wf({ staticData: { global: s } }));

  it.each([
    ["pageToken", "CAoQAA7Xk2Lm9Pq4Rs8Tv1Wy3Za5"],
    ["nextPageToken", "AHWqTUm8Xk2Lm9Pq4Rs8Tv1Wy3Za5Bc7"],
    ["nextSyncToken", "CPDAlvWDx70CEPDAlvWDx70CGAU="],
    ["startPageToken", "48213Xk2Lm9Pq4Rs8T"],
    ["next_cursor", "dXNlcjpVMEc5V0ZYTlo="],
    ["resumeToken", "8264A1B2C3D4E5F6A7B8C9D0E1F2"],
  ])("staticData %s is quiet", (key, value) => {
    expect(stat({ [key]: value })).toEqual([]);
  });

  it("a cached access token in staticData is still reported", () => {
    expect(stat({ accessToken: "FAKEa9Xk2Lm9Pq4Rs8Tv1Wy3Za5Bc7De" })).toEqual([
      "Credential in n8n workflow static data (accessToken)",
    ]);
  });

  const code = (jsCode: string) =>
    n8nTitles(wf({}, [{ name: "N", type: "n8n-nodes-base.code", parameters: { jsCode } }]));

  it("a WAHA session name in a Code node is quiet, the webhook secret next to it is not", () => {
    expect(
      code(
        "return [{ json: { wahaSession: 'session_FAKE8k2Lm9Pq4Rs8Tv1Wy3Za5', webhookSecret: 'FAKEd8f2c71a9e4b4c3f8a6e2b1d7c9f0a' } }];",
      ),
    ).toEqual(['Literal credential in n8n node "N" (webhookSecret)']);
  });

  it.each(["sessionToken", "session_id", "sessionKey2"])(
    "%s with a generated value in a Code node is still reported",
    (key) => {
      expect(code(`const ${key} = 'FAKE8k2Lm9Pq4Rs8Tv1Wy3Za5Bc';`)).toHaveLength(1);
    },
  );
});

describe("a hosted MCP URL with a key inside a shell string", () => {
  it("is reported, and the key appears nowhere in the result", async () => {
    const result = await scan({
      path: join(FIXTURES, "secrets-shell-url"),
      home: "/nonexistent-home",
    });
    const titles = result.findings.filter((f) => f.ruleId === "NIV-011").map((f) => f.title);
    expect(titles.sort()).toEqual([
      'Credential embedded in a URL argument of MCP server "e5"',
      'Credential embedded in a URL argument of MCP server "enc"',
    ]);
    const json = JSON.stringify(result);
    for (const raw of [
      "FAKEq8vR2mL7xT4bN9cK1pW6yH3jD5sA0eT",
      "FAKEv8R2mL7x%2BT4bN9cK1pW6yH3jD5sA0eU",
      "FAKEv8R2mL7x+T4bN9cK1pW6yH3jD5sA0eU",
    ])
      expect(json).not.toContain(raw);
  });
});
