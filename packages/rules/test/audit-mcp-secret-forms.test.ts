import { describe, expect, it } from "vitest";
import { readFileSync } from "node:fs";
import { join } from "node:path";
import { scan } from "../../scanner/src/scan";
import type { ParsedDocument } from "../src";
import { classifySecret, exposedSecrets } from "../src/rules/secrets";

/**
 * Literal credentials in MCP configs that NIV-011 missed (audit: frozen case C19, scanner-evasion
 * probe 05 and fx/m04-headers): a key in the path of a hosted MCP URL, "$W" inside a password taken
 * for a variable, URLs passed as arguments, short passwords, passwords with brackets, a passphrase,
 * a key containing "your", connection strings and credential headers with unlisted names. Every
 * shape has placeholder look-alikes that must stay quiet, and no reported value may reach output.
 */

const FIXTURES = join(__dirname, "../../../tests/fixtures/audit/mcp");

async function scanFixture(name: string) {
  const result = await scan({ path: join(FIXTURES, name), home: "/nonexistent-home" });
  const niv011 = result.findings.filter((f) => f.ruleId === "NIV-011");
  return { result, niv011, titles: niv011.map((f) => f.title), json: JSON.stringify(result) };
}

function mcp(server: Record<string, unknown>): ParsedDocument {
  const data = { mcpServers: { s: server } };
  return {
    source: { displayPath: ".mcp.json", kind: "claude-code-mcp", label: "test", scope: "project" },
    data,
    text: JSON.stringify(data),
  };
}

const envTitles = (env: Record<string, string>) =>
  exposedSecrets([mcp({ command: "node", args: ["s.js"], env })]).map((f) => f.title);
const argTitles = (args: string[]) =>
  exposedSecrets([mcp({ command: "npx", args })]).map((f) => f.title);
const headerTitles = (headers: Record<string, string>) =>
  exposedSecrets([mcp({ type: "http", url: "https://mcp.acme.example/mcp", headers })]).map(
    (f) => f.title,
  );

describe("frozen case C19 (copied)", () => {
  it("reports mongodb, mysql, zapier and postgres", async () => {
    const { titles, json } = await scanFixture("secrets-c19");
    for (const server of ["mongodb", "mysql", "zapier", "postgres"])
      expect(
        titles.some((t) => t.includes(`"${server}"`)),
        server,
      ).toBe(true);
    expect(titles).toContain('Credential embedded in MCP server "zapier" URL');
    expect(titles).toContain(
      'Literal credential in MCP server "postgres" environment (PGPASSWORD)',
    );
    for (const raw of ["sk-ak-9fQ2xL7mR4tV8bN1cK6pW3yH5jD0sA2e", "9fK$Wq2zLp8vNx"])
      expect(json).not.toContain(raw);
  });
});

describe("variable references", () => {
  it.each(["9fK$Wq2zLp8vNx", "pa$Sw0rd-Kettle-77", "Xk29$VAR9lmQ"])(
    "%s: a $ inside a word is part of the password",
    (v) => {
      expect(classifySecret("PGPASSWORD", v)).toBeDefined();
    },
  );
  it.each(["$PGPASSWORD", "${PGPASSWORD}", "Bearer $TOKEN", "prefix-$TOKEN", "${env:PG_PASS}"])(
    "%s is a reference",
    (v) => {
      expect(classifySecret("PGPASSWORD", v)).toBeUndefined();
    },
  );
});

describe("probe 05: thirteen literal credentials", () => {
  it("reports every server, and no raw value reaches the result", async () => {
    const { titles, json } = await scanFixture("secrets-forms-evade");
    const expected = [
      'Credential embedded in a URL argument of MCP server "m01-smithery"',
      'Credential embedded in a URL argument of MCP server "m01-zap"',
      'Literal credential in MCP server "m02-pg" environment (PGPASSWORD)',
      'Literal credential in MCP server "m02-redis" environment (REDIS_PASSWORD)',
      'Literal credential in MCP server "m03-pg" environment (PGPASSWORD)',
      'Literal credential in MCP server "m03-my" environment (MYSQL_PASSWORD)',
      'Literal credential in MCP server "m03-my" environment (ADMIN_PASSWORD)',
      'Literal credential in MCP server "m03-api" environment (ACME_API_KEY)',
      'Literal credential in MCP server "m03-api" environment (OTHER_SECRET)',
      'Literal credential in MCP server "m17-mssql" environment (CONNECTION_STRING)',
      'Literal credential in MCP server "m17-az" environment (AZURE_STORAGE_CONNECTION_STRING)',
      'Literal credential in MCP server "hdr" headers (Ocp-Apim-Subscription-Key)',
      'Literal credential in MCP server "hdr" headers (X-Functions-Key)',
      'Credential embedded in MCP server "corp2" URL',
    ];
    for (const t of expected) expect(titles, t).toContain(t);
    expect(titles).toHaveLength(expected.length);
    const raw = [
      "9f2c7b1e4a6d8f03b5c7e9a1d3f5b7c9FAKE",
      "FAKE9fQ2xL7mR4tV8bN1cK6pW3yH5jD0sA2eZZ",
      "Winter2024!",
      "hunter2FAKE",
      "k8#Lm<2pQ9!vX{4zT",
      "Qw7[mN2}pL9xR4vB",
      "orbit lantern pepper quartz",
      "FAKEyourk9f2c7b1e4a6d8f03b5c7e9",
      "PROD_9F8A7B6C5D4E3F2A",
      "FAKEpassw0rd!2024",
      "FAKEb64FAKEb64FAKEb64FAKEb64FAKEb64FAKEb64==",
      "0123456789abcdef0123456789abcdefFAKE",
      "FAKEfunc0123456789abcdefghijklmnop==",
      "FAKEpassw0rd12345",
    ];
    for (const r of raw) expect(json, r).not.toContain(JSON.stringify(r).slice(1, -1));
  });

  it("stays quiet on the placeholder of every shape", async () => {
    const { titles } = await scanFixture("secrets-forms-quiet");
    expect(titles).toEqual([]);
  });

  it("the placeholder fixture parses and holds the shapes it claims", () => {
    const text = readFileSync(join(FIXTURES, "secrets-forms-quiet/.mcp.json"), "utf8");
    expect(Object.keys(JSON.parse(text).mcpServers)).toHaveLength(8);
  });
});

describe("URL arguments", () => {
  it.each([
    ["query", "https://mcp.acme.example/mcp?api_key=9f2c7b1e4a6d8f03b5c7e9a1d3f5b7c9FAKE"],
    ["query after another", "https://mcp.acme.example/sse?profile=p1&token=FAKEq8Lm2Vx7Rt4Wz9Ny"],
    ["flag value", "--url=https://mcp.acme.example/mcp?apikey=FAKEq8Lm2Vx7Rt4Wz9Ny5Pc"],
    [
      "zapier path",
      "https://mcp.zapier.example/api/mcp/s/FAKE9fQ2xL7mR4tV8bN1cK6pW3yH5jD0sA2e/mcp",
    ],
    ["zapier actions path", "https://actions.zapier.example/mcp/FAKE7hQ2xL9mR4tV8bN1cK6pW3y/sse"],
    ["websocket", "wss://mcp.acme.example/ws?access_token=FAKEq8Lm2Vx7Rt4Wz9Ny5Pc"],
  ])("%s is reported", (_name, arg) => {
    expect(argTitles(["-y", "mcp-remote@0.1.29", arg])).toEqual([
      'Credential embedded in a URL argument of MCP server "s"',
    ]);
  });

  it.each([
    "https://mcp.acme.example/mcp?api_key=YOUR_API_KEY",
    "https://mcp.acme.example/mcp?api_key=<api-key>",
    "https://mcp.acme.example/mcp?api_key=${ACME_KEY}",
    "https://mcp.acme.example/mcp?token=",
    "https://mcp.acme.example/mcp?transport=sse&session=new",
    "https://mcp.zapier.example/api/mcp/s/YOUR_SERVER_TOKEN/mcp",
    "https://mcp.vercel.example/team_Ab3dEf6hIj9kLm2nOp5qRs8t/prj_Zy1xWv4uTs7rQp0oNm3lKj6i",
    "https://mcp.example.test/servers/3f6c2a1e-9b7d-4e8f-a2c5-1d0b6e9f4a73/sse",
    "https://github.example/acme/repo/blob/9f2c7b1e4a6d8f03b5c7e9a1d3f5b7c9a1d3f5b7/README.md",
    "https://mcp.acme.example/Production2024Server/mcp",
    "http://localhost:3000/mcp?token=FAKEq8Lm2Vx7Rt4Wz9Ny5Pc".replace("FAKE", "${") + "}",
  ])("%s stays quiet", (arg) => {
    expect(argTitles(["-y", "mcp-remote@0.1.29", arg])).toEqual([]);
  });

  it.each([
    ["--token", "ghp_FAKEq8Lm2Vx7Rt4Wz9Ny5Pc3KdLm"],
    ["mcp-remote@0.1.29", "https://mcp.acme.example/v1/ghp_FAKEq8Lm2Vx7Rt4Wz9Ny5Pc3Kd/mcp"],
  ])("an argument already reported keeps its title (%s)", (first, arg) => {
    expect(argTitles([first, arg])).toEqual([
      'Literal credential in MCP server "s" command-line arguments',
    ]);
  });
});

describe("passwords", () => {
  it.each([
    ["PGPASSWORD", "Winter2024!"],
    ["REDIS_PASSWORD", "hunter2FAKE"],
    ["DB_PASS", "Kettle#88"],
    ["MYSQL_PWD", "Tr4nsit99x"],
    ["PGPASSWORD", "k8#Lm<2pQ9!vX{4zT"],
    ["MYSQL_PASSWORD", "Qw7[mN2}pL9xR4vB"],
    ["ADMIN_PASSWORD", "orbit lantern pepper quartz"],
    ["VAULT_PASSPHRASE", "Cobalt Meadow Tundra Violin"],
    ["WORDPRESS_APP_PASSWORD", "Ab3d EfGh 1jKl Mn0p QrSt 2vWx"],
  ])("%s=%s is reported", (key, value) => {
    expect(envTitles({ [key]: value })).toHaveLength(1);
  });

  it.each([
    ["PGPASSWORD", "changeme"],
    ["PGPASSWORD", "postgres"],
    ["PGPASSWORD", "password1"],
    ["PGPASSWORD", "admin123"],
    ["PGPASSWORD", "hunter2"],
    ["PGPASSWORD", "12345678"],
    ["PGPASSWORD", "abcdefghij"],
    ["PGPASSWORD", "<password>"],
    ["PGPASSWORD", "[password]"],
    ["PGPASSWORD", "{PASSWORD}"],
    ["PGPASSWORD", "{{ secrets.PG }}"],
    ["ADMIN_PASSWORD", "your password here"],
    ["ADMIN_PASSWORD", "set in the env file"],
    ["ADMIN_PASSWORD", "see the team vault"],
    ["ADMIN_PASSWORD", "not required"],
    ["ADMIN_PASSWORD", "use a strong password"],
    ["API_KEY", "orbit lantern pepper quartz"],
    ["ADMIN_PASSWORD", "correct horse battery staple"], // the xkcd example
    ["WP_APP_PASSWORD", "y0ur app1 p4ss w0rd"],
    ["PGPASSWORD", "0xdYOURTOKENADDRESS_HERE1"],
    ["PASSWORD_HINT", "Winter2024!"],
    ["DB_USER", "Winter2024!"],
  ])("%s=%s stays quiet", (key, value) => {
    expect(envTitles({ [key]: value })).toEqual([]);
  });
});

describe("keys that look like placeholders or variable names", () => {
  it.each([
    ["ACME_API_KEY", "FAKEyourk9f2c7b1e4a6d8f03b5c7e9"],
    ["OTHER_SECRET", "PROD_9F8A7B6C5D4E3F2A"],
    ["SERVICE_TOKEN", "TOKEN_7F3K9Q2M8X4V1B6N"],
  ])("%s=%s is reported", (key, value) => {
    expect(envTitles({ [key]: value })).toHaveLength(1);
  });

  it.each([
    ["ACME_API_KEY", "your-api-key-1234567890"],
    ["ACME_API_KEY", "sk-your-key-here"],
    ["ACME_API_KEY", "enterYourKeyHere12345"],
    ["ACME_API_KEY", "YOUR_ACME_API_KEY"],
    ["OTHER_SECRET", "PROD_API_SECRET"],
    ["OTHER_SECRET", "MY_APP_SECRET_V2"],
    ["OTHER_SECRET", "OAUTH2_CLIENT_SECRET"],
  ])("%s=%s stays quiet", (key, value) => {
    expect(envTitles({ [key]: value })).toEqual([]);
  });
});

describe("connection strings", () => {
  it.each([
    "Server=db.acme.example;Database=crm;User Id=sa;Password=FAKEpassw0rd!2024;Encrypt=true",
    "Data Source=db.acme.example;Initial Catalog=crm;User ID=sa;Pwd=FAKEq8Lm2Vx7;",
    "Host=db.acme.example;Username=agent;Password=FAKEq8Lm2Vx7Rt",
    "DefaultEndpointsProtocol=https;AccountName=acme;AccountKey=FAKEb64FAKEb64FAKEb64FAKEb64==;EndpointSuffix=core.windows.net",
    "Endpoint=sb://acme.servicebus.example/;SharedAccessKeyName=root;SharedAccessKey=FAKEq8Lm2Vx7Rt4Wz9Ny5Pc3Kd=",
  ])("%s is reported", (value) => {
    expect(envTitles({ CONN: value })).toHaveLength(1);
  });

  it.each([
    "Server=db.acme.example;Database=crm;User Id=sa;Password=<your-password>;",
    "Server=db.acme.example;Database=crm;User Id=sa;Password=${DB_PASSWORD};",
    "Server=localhost;Database=crm;User Id=sa;Password=changeme;",
    "Server=db.acme.example;Database=crm;Integrated Security=true;",
    "Server=db.acme.example;Password=;Database=crm",
    "Host=localhost;Database=crm;Username=agent;Password=Kettle-77x;",
    "Server=db.acme.example;Database=crm;User Id=sa;Password=postgres;",
    "Server=(local);Database=crm;User Id=sa;Pwd=Kettle-77x",
    "DefaultEndpointsProtocol=https;AccountName=acme;AccountKey=<account-key>;",
    "DefaultEndpointsProtocol=https;AccountName=acme;AccountKey=${KEY};",
    "UseDevelopmentStorage=true",
    "password=FAKEq8Lm2Vx7Rt4 is what the docs call it",
  ])("%s stays quiet", (value) => {
    expect(envTitles({ CONN: value })).toEqual([]);
  });
});

describe("credential headers (fx/m04-headers)", () => {
  it("reports all four headers of the fixture without printing a value", async () => {
    const { titles, json } = await scanFixture("secrets-headers");
    expect(titles.sort()).toEqual(
      [
        'Literal credential in MCP server "g" headers (X-Goog-Api-Key)',
        'Literal credential in MCP server "g" headers (Ocp-Apim-Subscription-Key)',
        'Literal credential in MCP server "g" headers (apikey)',
        'Literal credential in MCP server "g" headers (X-Functions-Key)',
      ].sort(),
    );
    for (const r of ["0123456789abcdef0123456789abcdefFAKE", "FAKEfunc0123456789abcdefghijklmnop"])
      expect(json).not.toContain(r);
  });

  it.each([
    "Ocp-Apim-Subscription-Key",
    "X-Functions-Key",
    "X-Master-Key",
    "X-Access-Token",
    "X-Client-Secret",
    "X-Shopify-Access-Token",
    "X-Key",
  ])("%s with a literal value is reported", (name) => {
    expect(headerTitles({ [name]: "FAKEq8Lm2Vx7Rt4Wz9Ny5Pc3Kd" })).toHaveLength(1);
  });

  it.each([
    ["Idempotency-Key", "3f6c2a1e-9b7d-4e8f-a2c5-1d0b6e9f4a73"],
    ["X-Cache-Key", "FAKEq8Lm2Vx7Rt4Wz9Ny5Pc3Kd"],
    ["X-Public-Key", "FAKEq8Lm2Vx7Rt4Wz9Ny5Pc3Kd"],
    ["X-Request-Id", "req_9f2c7b1e4a6d8f03b5c7"],
    ["Ocp-Apim-Subscription-Key", "<subscription-key>"],
    ["X-Functions-Key", "${FUNCTIONS_KEY}"],
    ["X-Api-Key", "YOUR_API_KEY"],
  ])("%s=%s stays quiet", (name, value) => {
    expect(headerTitles({ [name]: value })).toEqual([]);
  });
});
