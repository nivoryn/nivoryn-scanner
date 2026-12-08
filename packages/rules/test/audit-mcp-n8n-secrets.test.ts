import { describe, expect, it } from "vitest";
import { join } from "node:path";
import { scan } from "../../scanner/src/scan";
import type { ParsedDocument } from "../src";
import { n8nSecrets } from "../src/rules/n8n";

/**
 * Literal credentials in n8n workflow exports that NIV-011 missed (audit: frozen case C17,
 * scanner-evasion probe 09): pinned test data and workflow static data, assignments in Code nodes
 * and expressions, a key after the first 8,192 characters, form bodies, Telegram bot tokens and
 * Discord webhook URLs. Sample payloads in pinned data are full of harmless "token"-like field
 * names, so pinned data is only read for known formats and for credential headers.
 */

const FIXTURES = join(__dirname, "../../../tests/fixtures/audit/mcp");

async function scanFixture(name: string) {
  const result = await scan({ path: join(FIXTURES, name), home: "/nonexistent-home" });
  const niv011 = result.findings.filter((f) => f.ruleId === "NIV-011");
  return { niv011, titles: niv011.map((f) => f.title), json: JSON.stringify(result) };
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

const titlesOf = (doc: ParsedDocument) => n8nSecrets([doc]).map((f) => f.title);
const node = (parameters: Record<string, unknown>, type = "n8n-nodes-base.code") => ({
  name: "N",
  type,
  parameters,
});
const code = (jsCode: string) => titlesOf(wf({}, [node({ jsCode })]));

describe("frozen case C17 (copied)", () => {
  it("reports the webhook secret and the bearer token in pinned data", async () => {
    const { titles, niv011, json } = await scanFixture("n8n-secrets-c17");
    expect(titles.sort()).toEqual(
      [
        'Credential in pinned data of n8n node "Incoming request" (authorization)',
        'Credential in pinned data of n8n node "Incoming request" (x-webhook-secret)',
      ].sort(),
    );
    expect(niv011.find((f) => f.title.includes("authorization"))?.severity).toBe("HIGH");
    for (const raw of ["d8f2c71a9e4b4c3f8a6e2b1d7c9f0a35", "k2Jd8Qx7Lm4Np9Rt1Vw3Yz5Ab7Cd9Ef1"])
      expect(json).not.toContain(raw);
  });
});

describe("probe 09: n8n secret forms", () => {
  it("reports every form, and no raw value reaches the result", async () => {
    const { titles, json } = await scanFixture("n8n-secrets-evade");
    const expected = [
      'Literal credential in n8n node "code generic" (API_KEY)',
      'Literal credential in n8n node "code generic" (password)',
      'Literal credential in n8n node "code long" (jsCode)',
      'Literal credential in n8n node "form body" (client_secret)',
      'Literal credential in n8n node "tg path" (url)',
      'Literal credential in n8n node "discord hook" (url)',
      'Literal credential in n8n node "expr literal" (value)',
      'Literal credential in n8n node "Set cfg" (apiKey)',
      "Credential in n8n workflow static data (accessToken)",
      "Credential in n8n workflow static data (refresh_token)",
    ];
    expect(titles.sort()).toEqual(expected.sort());
    for (const raw of [
      "9f2c7b1e4a6d8f03b5c7e9a1d3f5b7c9FAKE",
      "FAKEpassw0rd!2024xyz",
      "sk-proj-FAKEFAKEFAKEFAKEFAKEFAKEFAKEFAKEFAKE1234",
      "AAFAKEfakeFAKEfakeFAKEfakeFAKEfake123",
      "FAKEfakeFAKEfakeFAKEfakeFAKEfakeFAKEfakeFAKEfakeFAKEfakeFAKEfakeFAKE",
      "FAKE9f2c7b1e4a6d8f03b5c7e9a1d3f5b7c9",
      "FAKE1f2c7b1e4a6d8f03b5c7e9a1d3f5b7c9",
    ])
      expect(json, raw).not.toContain(raw);
  });

  it("stays quiet on placeholders, references and sample payload fields", async () => {
    const { titles } = await scanFixture("n8n-secrets-quiet");
    expect(titles).toEqual([]);
  });
});

describe("pinned data", () => {
  const pinned = (json: Record<string, unknown>) => titlesOf(wf({ pinData: { Hook: [{ json }] } }));

  it.each([
    [{ headers: { authorization: "Bearer FAKEq8Lm2Vx7Rt4Wz9Ny5Pc3Kd" } }, "authorization"],
    [{ headers: { "x-api-key": "FAKEq8Lm2Vx7Rt4Wz9Ny5Pc3Kd" } }, "x-api-key"],
    [{ headers: { cookie: "sid=FAKEq8Lm2Vx7Rt4Wz9Ny5Pc3Kd" } }, "cookie"],
    [{ body: { note: "ghp_FAKEq8Lm2Vx7Rt4Wz9Ny5Pc3KdLm" } }, "note"],
    [{ body: { nested: [{ k: "sk-proj-FAKEq8Lm2Vx7Rt4Wz9Ny5Pc3Kd" }] } }, "k"],
  ])("%j is reported", (json, key) => {
    expect(pinned(json)).toEqual([`Credential in pinned data of n8n node "Hook" (${key})`]);
  });

  it.each([
    { body: { token: "tok_9f2c7b1e4a6d8f03b5c7e9a1", password: "Winter2024!x" } },
    { body: { api_key: "ak_9f2c7b1e4a6d8f03b5c7e9", secret: "9f2c7b1e4a6d8f03b5c7e9a1" } },
    { query: { access_token: "FAKEq8Lm2Vx7Rt4Wz9Ny5Pc3Kd" } },
    { headers: { authorization: "Bearer <token>", "x-request-id": "req_9f2c7b1e4a6d8f03" } },
    { headers: { "user-agent": "curl/8.4.0", host: "n8n.acme.test" } },
    { headers: { "x-api-key": "${API_KEY}" } },
    { message: "my password is hunter2, please reset it" },
  ])("%j stays quiet", (json) => {
    expect(pinned(json)).toEqual([]);
  });

  it("ignores pinned data that is not an object", () => {
    expect(titlesOf(wf({ pinData: "x" }))).toEqual([]);
    expect(titlesOf(wf({ pinData: { Hook: "x" }, staticData: [1, 2] }))).toEqual([]);
    expect(titlesOf(wf({ pinData: Object.create(null), staticData: null }))).toEqual([]);
  });
});

describe("static data", () => {
  const stat = (s: Record<string, unknown>) => titlesOf(wf({ staticData: { global: s } }));

  it.each([
    [{ accessToken: "FAKEq8Lm2Vx7Rt4Wz9Ny5Pc3Kd" }, "accessToken"],
    [{ refresh_token: "FAKEq8Lm2Vx7Rt4Wz9Ny5Pc3Kd" }, "refresh_token"],
    [{ cache: { note: "xoxb-FAKE0123456789-abcdefghij" } }, "note"],
  ])("%j is reported", (s, key) => {
    expect(stat(s)).toEqual([`Credential in n8n workflow static data (${key})`]);
  });

  it.each([
    { lastTimeChecked: "2026-12-01T10:00:00.000Z", lastItemId: "9f2c7b1e4a6d8f03b5c7" },
    { accessToken: "YOUR_ACCESS_TOKEN" },
    { tokenExpiry: "2026-12-01T11:00:00.000Z" },
    { token: "pending" },
    { sessionKey: "chat-9f2c7b1e4a6d8f03b5c7" },
  ])("%j stays quiet", (s) => {
    expect(stat(s)).toEqual([]);
  });
});

describe("assignments in code and expressions", () => {
  it.each([
    "const API_KEY = '9f2c7b1e4a6d8f03b5c7e9a1d3f5b7c9FAKE';",
    'let apiKey = "FAKEq8Lm2Vx7Rt4Wz9Ny5Pc3Kd";',
    "const password = 'FAKEpassw0rd!2024xyz';",
    "const cfg = { clientSecret: 'FAKEq8Lm2Vx7Rt4Wz9Ny5Pc3Kd' };",
    "const headers = { 'x-api-key': 'FAKEq8Lm2Vx7Rt4Wz9Ny5Pc3Kd' };",
    "API_TOKEN = 'FAKEq8Lm2Vx7Rt4Wz9Ny5Pc3Kd'",
  ])("%s is reported", (js) => {
    expect(code(js)).toHaveLength(1);
  });

  it.each([
    "const apiKey = $env.API_KEY;",
    "const password = 'changeme';",
    "const token = 'Bearer ';",
    "if (token === 'refresh_token_grant_type') return [];",
    "if (apiKey == 'FAKEq8Lm2Vx7Rt4Wz9Ny5Pc3Kd') return [];",
    "const sessionKey = 'chat-9f2c7b1e4a6d8f03';",
    "const tokenUrl = 'https://auth.example.test/oauth/token';",
    "const secretName = 'prod-db-9f2c7b1e4a6d';",
    "const tokenType = 'Bearer';",
    "const secret = process.env.SECRET || 'YOUR_SECRET_HERE';",
    "const passwordField = 'password_confirmation';",
    "const token = 'access_token_cache_key';",
    "const apiKey = '<your-api-key>';",
    "// const apiKey = 'FAKE'; documented elsewhere",
    "const tokenizer = 'FAKEq8Lm2Vx7Rt4Wz9Ny5Pc3Kd';",
  ])("%s stays quiet", (js) => {
    expect(code(js)).toEqual([]);
  });

  it("reads assignments inside an expression", () => {
    const set = (value: string) =>
      titlesOf(
        wf({}, [
          node(
            { assignments: { assignments: [{ name: "cfg", value, type: "object" }] } },
            "n8n-nodes-base.set",
          ),
        ]),
      );
    expect(set("={{ { apiKey: 'FAKEq8Lm2Vx7Rt4Wz9Ny5Pc3Kd' } }}")).toEqual([
      'Literal credential in n8n node "N" (apiKey)',
    ]);
    expect(set("={{ { apiKey: $json.key } }}")).toEqual([]);
    expect(set("={{ { tokenUrl: 'https://auth.acme.example/token' } }}")).toEqual([]);
  });

  it("joins string literals in an expression", () => {
    const header = (value: string) =>
      titlesOf(
        wf({}, [
          node(
            { headerParameters: { parameters: [{ name: "Authorization", value }] } },
            "n8n-nodes-base.httpRequest",
          ),
        ]),
      );
    expect(header("={{ 'Bearer ' + 'FAKEq8Lm2Vx7Rt4Wz9Ny5Pc3Kd' }}")).toHaveLength(1);
    expect(header('={{ "Bearer " + "FAKEq8Lm2Vx7Rt4Wz9Ny5Pc3Kd" }}')).toHaveLength(1);
    expect(header("={{ 'Bearer ' + $json.token }}")).toEqual([]);
    expect(header("={{ 'Bearer ' + ($json.token || 'none') }}")).toEqual([]);
  });
});

describe("long values, form bodies and new formats", () => {
  it("finds a known key after the first 8,192 characters", () => {
    const js = "// padding\n".repeat(2000) + "const k = 'sk-proj-FAKEq8Lm2Vx7Rt4Wz9Ny5Pc3Kd';";
    expect(code(js)).toEqual(['Literal credential in n8n node "N" (jsCode)']);
  });

  const http = (params: Record<string, unknown>) =>
    titlesOf(wf({}, [node(params, "n8n-nodes-base.httpRequest")]));

  it.each([
    ["grant_type=client_credentials&client_id=acme&client_secret=FAKEq8Lm2Vx7Rt4Wz9Ny5Pc3Kd", 1],
    ["grant_type=password&username=agent&password=FAKEq8Lm2Vx7Rt4Wz9", 1],
    ["=grant_type=client_credentials&client_secret={{ $json.secret }}", 0],
    ["grant_type=password&username=agent&password=<password>", 0],
    ["a=1&b=2&token=", 0],
    ["text=reset my token please&lang=en", 0],
  ])("form body %s gives %i finding(s)", (body, n) => {
    expect(http({ body, contentType: "raw" })).toHaveLength(n);
  });

  it.each([
    "https://api.telegram.org/bot1234567890:AAFAKEfakeFAKEfakeFAKEfakeFAKEfake12/sendMessage",
    "https://discord.com/api/webhooks/123456789012345678/FAKEfakeFAKEfakeFAKEfakeFAKEfakeFAKEfakeFAKEfakeFAKEfakeFAKE",
    "https://hooks." + "slack.com/services/T0FAKE123/B0FAKE456/FAKEq8Lm2Vx7Rt4Wz9Ny5Pc3",
  ])("%s is reported", (url) => {
    expect(http({ url })).toEqual(['Literal credential in n8n node "N" (url)']);
  });

  it.each([
    "=https://api.telegram.org/bot{{ $json.token }}/sendMessage",
    "https://api.telegram.org/bot123456789:AAxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxx/sendMessage",
    "https://api.telegram.org/bot<token>/getUpdates",
    "https://discord.com/api/webhooks/123456789012345678/YOUR_WEBHOOK_TOKEN",
    "https://hooks." + "slack.com/services/T00000000/B00000000/XXXXXXXXXXXXXXXXXXXXXXXX",
    "https://api.example.test/v1/items/1234567890:AB",
  ])("%s stays quiet", (url) => {
    expect(http({ url })).toEqual([]);
  });
});

describe("corpus look-alikes (public n8n templates, 8 Dec 2026)", () => {
  it.each([
    "const CONFIG = { webhookSecret: 'CHANGE_ME_IN_PROD_2024+_SECRET' };",
    "const headers = { 'postman-token': '3f6c2a1e-9b7d-4e8f-a2c5-1d0b6e9f4a73' };",
    "const cfg = { auth_adapter: 'basicauth_2024_bridge_mode' };",
    "const cfg = { syncSecret: 'trending_sync_secret_key_2024' };",
    'const token = "0x833589fcd6edb6e08f4c7c32d4f71b54bda02913"; // a token contract',
    "const paymentTokens = [{ tokenAddress: '7xKXtg2CW87d97TXJSDpbD5jBkheTqA83TZRuJosgAsU' }];",
  ])("%s stays quiet", (js) => {
    expect(code(js)).toEqual([]);
  });

  it("an expression that reads another node after 'Bearer ' is not a token", () => {
    const value = "={{ 'Bearer ' + $('Authenticate to Wazuh API').item.json.data.token }}";
    expect(
      titlesOf(
        wf({}, [
          node(
            { headerParameters: { parameters: [{ name: "Authorization", value }] } },
            "n8n-nodes-base.httpRequest",
          ),
        ]),
      ),
    ).toEqual([]);
  });
});
