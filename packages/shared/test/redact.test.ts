import { describe, expect, it } from "vitest";
import {
  detectSecretFormats,
  isSecretLikeKey,
  isVariableReference,
  keyWords,
  looksLikeCredential,
  redactArgs,
  redactText,
  redactUrl,
  REDACTED,
  scrubValues,
} from "../src";

describe("redactText", () => {
  const samples: [string, string][] = [
    ["Anthropic", "key sk-ant-test-FAKE00000000000000000000"],
    ["GitHub", "token ghp_EXAMPLEexampleEXAMPLEexample00000000"],
    ["Stripe", "sk_test_" + "a".repeat(10) + "B".repeat(14)],
    ["AWS", "AKIAIOSFODNN7EXAMPLE"],
    ["Slack", "xoxb-1234567890-abcdefghij"],
    ["JWT", "eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0.c2lnbmF0dXJlc2lnbmF0dXJl"],
  ];
  it.each(samples)("removes %s credentials", (_name, text) => {
    const out = redactText(text);
    expect(out).toContain(REDACTED);
    expect(out).not.toMatch(
      /sk-ant-test-FAKE|ghp_EXAMPLE|aaaaaaaaaaBBBB|AKIAIOSFODNN7EXAMPLE|xoxb-1234|eyJhbGci/,
    );
  });

  it("keeps connection-string structure but removes the password", () => {
    const out = redactText("postgresql://admin:SyntheticPass123@db.example.internal:5432/crm");
    expect(out).toBe(`postgresql://admin:${REDACTED}@db.example.internal:5432/crm`);
  });

  it("redacts inline flag assignments", () => {
    expect(redactText("--api-key=abc123def456")).toBe(`--api-key=${REDACTED}`);
    expect(redactText("TOKEN=${TOKEN}")).toBe("TOKEN=${TOKEN}");
  });

  it("redacts bearer tokens", () => {
    expect(redactText("Authorization: Bearer abcdefghijklmnop")).toBe(
      `Authorization: Bearer ${REDACTED}`,
    );
  });

  it("leaves ordinary text untouched", () => {
    expect(redactText("npx -y @modelcontextprotocol/server-github@2025.4.8")).toBe(
      "npx -y @modelcontextprotocol/server-github@2025.4.8",
    );
  });
});

describe("redactArgs", () => {
  it("masks values following secret-like flags", () => {
    expect(redactArgs(["--api-key", "synthk_9a8s7d6f5g4h3j2k1l0", "--verbose"])).toEqual([
      "--api-key",
      REDACTED,
      "--verbose",
    ]);
  });
});

describe("helpers", () => {
  it("recognises variable references", () => {
    for (const v of [
      "${GITHUB_TOKEN}",
      "$TOKEN",
      "${env:API_KEY}",
      "${input:token}",
      "%APPDATA%",
      "op://vault/item/field",
    ]) {
      expect(isVariableReference(v), v).toBe(true);
    }
    expect(isVariableReference("abc123")).toBe(false);
  });
  it("does not treat a credential used as a ${VAR:-default} fallback as a reference", () => {
    const token = "ghp_" + "a1B2c3D4e5F6g7H8i9J0k1L2m3N4o5P6q7R8";
    expect(isVariableReference("${GITHUB_PERSONAL_ACCESS_TOKEN:-" + token + "}")).toBe(false);
    expect(isVariableReference("${API_KEY:-9f8a7b6c5d4e3f2a1b0c9d8e7f6a5b4c}")).toBe(false);
    expect(isVariableReference("${PORT:-3000}")).toBe(true);
    expect(isVariableReference("${LOG_LEVEL:-info}")).toBe(true);
    expect(isVariableReference("${TOKEN:-}")).toBe(true);
    expect(isVariableReference("${TOKEN:-your-token-here}")).toBe(true);
    // A password in a URL to this machine or a compose service is a local dev default.
    expect(isVariableReference("${DB_URL:-postgres://postgres:postgres@localhost:5432/app}")).toBe(
      true,
    );
    expect(isVariableReference("${DB_URL:-postgresql://app:Xk92mQ7vLp3Rt8Zw@db:5432/app}")).toBe(
      true,
    );
    // The same password to a hosted database is a committed secret.
    expect(
      isVariableReference(
        "${DB_URL:-postgresql://app:Xk92mQ7vLp3Rt8Zw@db.example-host.io:5432/app}",
      ),
    ).toBe(false);
  });
  it("detects formats without returning values", () => {
    expect(detectSecretFormats("AKIAIOSFODNN7EXAMPLE")).toEqual(["AWS access key ID"]);
  });
  it("estimates credential-like literals", () => {
    expect(looksLikeCredential("9f8a7b6c5d4e3f2a1b0c9d8e7f6a5b4c")).toBe(true);
    expect(looksLikeCredential("hello-world")).toBe(false);
    expect(looksLikeCredential("/usr/local/bin/something-long-1")).toBe(false);
  });
});

describe("command-line and non-Postgres passwords", () => {
  const cases: [string, string, string][] = [
    ["mysql -p", "mysql -u root -pHunter2Secret db", `mysql -u root -p${REDACTED} db`],
    [
      "mysqldump -p",
      "mysqldump -uadmin -pS3cr3tValue shop",
      `mysqldump -uadmin -p${REDACTED} shop`,
    ],
    [
      "curl -u",
      "curl -u admin:S3cr3tValue https://api.test",
      `curl -u admin:${REDACTED} https://api.test`,
    ],
    ["DB_PASS", "DB_PASS=S3cr3tValue node app.js", `DB_PASS=${REDACTED} node app.js`],
    ["mysql URI", "mysql://app:S3cr3tValue@db:3306/x", `mysql://app:${REDACTED}@db:3306/x`],
    [
      "mongodb+srv URI",
      "mongodb+srv://app:S3cr3tValue@c0.mongodb.net",
      `mongodb+srv://app:${REDACTED}@c0.mongodb.net`,
    ],
    ["redis empty user", "redis://:S3cr3tValue@cache:6379", `redis://:${REDACTED}@cache:6379`],
  ];
  it.each(cases)("redacts %s", (_n, input, expected) => {
    expect(redactText(input)).toBe(expected);
    expect(redactText(input)).not.toContain("S3cr3tValue");
    expect(redactText(input)).not.toContain("Hunter2Secret");
  });

  it("leaves ports, variable references and prompts alone", () => {
    expect(redactText("mysql -h db -P3306 -p")).toBe("mysql -h db -P3306 -p");
    expect(redactText("mysql -u root -p$MYSQL_PWD")).toBe("mysql -u root -p$MYSQL_PWD");
    expect(redactText("ssh -p 2222 host")).toBe("ssh -p 2222 host");
    expect(redactText("docker run -p 8080:80 img")).toBe("docker run -p 8080:80 img");
    expect(redactText("DB_PASS=${DB_PASS}")).toBe("DB_PASS=${DB_PASS}");
  });

  it("detects the new formats as literal credentials, but not doc placeholders", () => {
    expect(detectSecretFormats("mongodb://app:S3cr3tValue@db/x")).toContain(
      "Connection string password",
    );
    expect(detectSecretFormats("mysql -u root -pHunter2Secret")).toContain(
      "MySQL command-line password",
    );
    expect(detectSecretFormats("mongodb://user:password@localhost/x")).toEqual([]);
  });
});

// Synthetic values, built from parts so that no secret scanner reads this file as a leak.
const FAKE_B64 = "ZmFrZS11c2VyOmZha2Ut" + "cGFzc3dvcmQtMDAwMQ==";
const FAKE_HEX = "0123456789abcdef" + "0123456789abcdef";
const FAKE_KEY = "Zx9Qw7Lm2Ks8Vb4N" + "p6Rt1Yc3Hd5Jf0Ga";

describe("isSecretLikeKey", () => {
  it("splits key names into words", () => {
    expect(keyWords("X-Api-Key")).toEqual(["x", "api", "key"]);
    expect(keyWords("authToken")).toEqual(["auth", "token"]);
    expect(keyWords("OPENAI_API_KEY")).toEqual(["openai", "api", "key"]);
    expect(keyWords("HTTPSProxyURL")).toEqual(["https", "proxy", "url"]);
  });

  it.each([
    "api_key",
    "apiKey",
    "X-API-Key",
    "OPENAI_API_KEY",
    "openaiApiKey",
    "OPENAI_APIKEY",
    "access_token",
    "accessToken",
    "GITHUB_PERSONAL_ACCESS_TOKEN",
    "client_secret",
    "webhookSecret",
    "DB_PASSWORD",
    "PGPASSWORD",
    "DB_PASS",
    "Authorization",
    "auth",
    "oauth_token",
    "AWS_SECRET_ACCESS_KEY",
    "vault_secret_id",
    "WALLET_PRIVATE_KEY",
    "privateKey",
    "SESSION_COOKIE",
    "cookie",
    "session",
    "session_id",
    "PHPSESSID",
    "signing_secret",
    "credentials",
    "--access-token",
    "bearer",
  ])("treats %s as a secret name", (key) => {
    expect(isSecretLikeKey(key)).toBe(true);
  });

  it.each([
    "authority",
    "author",
    "author_email",
    "authorId",
    "tokenizer",
    "max_tokens",
    "maxTokens",
    "max_tokens_model",
    "sessionTitle",
    "token_url",
    "TOKEN_ENDPOINT",
    "auth_type",
    "authMode",
    "PASSWORD_MIN_LENGTH",
    "secret_name",
    "private_key_path",
    "GOOGLE_APPLICATION_CREDENTIALS_FILE",
    "session_timeout",
    "aws_access_key_id",
    "api_key_header_name",
    "credentials.json",
    "service-account-key.pem",
    "keyboard",
    "passenger",
    "compass",
    "",
  ])("does not treat %s as a secret name", (key) => {
    expect(isSecretLikeKey(key)).toBe(false);
  });
});

describe("Authorization and Cookie headers in text", () => {
  it("masks a Basic credential and keeps the scheme", () => {
    const out = redactText(`curl -H "Authorization: Basic ${FAKE_B64}" https://api.example.test`);
    expect(out).not.toContain(FAKE_B64);
    expect(out).toContain(`Authorization: Basic ${REDACTED}`);
  });

  it("masks Token, vendor schemes and raw keys", () => {
    for (const text of [
      `Authorization: Token ${FAKE_HEX}`,
      `authorization: Klaviyo-API-Key ${FAKE_KEY}`,
      `"Authorization": "${FAKE_KEY}"`,
      `Proxy-Authorization: Basic ${FAKE_B64}`,
      `Authorization=${FAKE_HEX}`,
    ]) {
      const out = redactText(text);
      expect(out, text).not.toContain(FAKE_B64);
      expect(out, text).not.toContain(FAKE_HEX);
      expect(out, text).not.toContain(FAKE_KEY);
      expect(out, text).toContain(REDACTED);
    }
  });

  it("reports a literal Authorization value as a credential, but not prose or references", () => {
    expect(detectSecretFormats(`Authorization: Basic ${FAKE_B64}`)).toContain(
      "Authorization header",
    );
    expect(detectSecretFormats("Authorization: Basic authentication is required")).toEqual([]);
    expect(detectSecretFormats("Authorization: Basic $BASIC_AUTH")).toEqual([]);
    expect(detectSecretFormats("Authorization: Bearer ${API_TOKEN}")).toEqual([]);
    expect(detectSecretFormats("Authorization: <your-token-here-0000>")).toEqual([]);
    expect(redactText("Authorization: Negotiate $KERBEROS_TICKET")).toBe(
      "Authorization: Negotiate $KERBEROS_TICKET",
    );
  });

  it("masks a whole Cookie header without calling it a detected credential", () => {
    const text = `curl -H "Cookie: sid=${FAKE_HEX}; theme=dark" https://app.example.test`;
    const out = redactText(text);
    expect(out).not.toContain(FAKE_HEX);
    expect(out).toContain("https://app.example.test");
    expect(detectSecretFormats(text)).toEqual([]);
  });

  it("leaves variable references in headers alone", () => {
    const text = 'curl -H "Authorization: Bearer $TOKEN" -H "Cookie: $COOKIE"';
    expect(redactText(text)).toBe(text);
  });
});

describe("inline assignments use the word-aware key check", () => {
  it("masks secret-named assignments of every shape", () => {
    for (const text of [
      `WALLET_PRIVATE_KEY=${FAKE_HEX}`,
      `SESSION_COOKIE=${FAKE_HEX}`,
      `--access-token=${FAKE_KEY}`,
      `X-Api-Key: ${FAKE_KEY}`,
      `export DB_PASS="${FAKE_KEY}"`,
    ]) {
      const out = redactText(text);
      expect(out, text).not.toContain(FAKE_HEX);
      expect(out, text).not.toContain(FAKE_KEY);
    }
  });

  it("no longer masks values of keys that only contain a secret word", () => {
    expect(redactText("max_tokens=4096 tokenizer=cl100k author: jane")).toBe(
      "max_tokens=4096 tokenizer=cl100k author: jane",
    );
    expect(redactText("token_url=https://login.example.test/oauth/token")).toBe(
      "token_url=https://login.example.test/oauth/token",
    );
  });
});

describe("redactArgs: command lines of MCP servers", () => {
  it("masks the value after a secret-like flag", () => {
    expect(redactArgs(["server", "--access-token", FAKE_KEY])).toEqual([
      "server",
      "--access-token",
      REDACTED,
    ]);
    expect(redactArgs(["--api-key", "short1"])).toEqual(["--api-key", REDACTED]);
    expect(redactArgs(["--key", FAKE_KEY])).toEqual(["--key", REDACTED]);
    expect(redactArgs(["--auth", "user:hunter2hunter2"])).toEqual(["--auth", REDACTED]);
  });

  it("masks NAME=value pairs given to docker -e or an env wrapper", () => {
    const out = redactArgs([
      "run",
      "-e",
      `WALLET_PRIVATE_KEY=${FAKE_HEX}`,
      "-e",
      `SESSION_COOKIE=${FAKE_HEX}`,
      "-e",
      "LOG_LEVEL=debug",
      `--token=${FAKE_KEY}`,
      "image:1.2.3",
    ]);
    expect(out.join(" ")).not.toContain(FAKE_HEX);
    expect(out.join(" ")).not.toContain(FAKE_KEY);
    expect(out).toContain(`WALLET_PRIVATE_KEY=${REDACTED}`);
    expect(out).toContain("LOG_LEVEL=debug");
    expect(out).toContain("image:1.2.3");
  });

  it("masks credential headers but keeps the header name and scheme", () => {
    expect(redactArgs(["--header", `Authorization: Basic ${FAKE_B64}`])).toEqual([
      "--header",
      `Authorization: Basic ${REDACTED}`,
    ]);
    expect(redactArgs(["-H", `X-Api-Key: ${FAKE_KEY}`])).toEqual(["-H", `X-Api-Key: ${REDACTED}`]);
    expect(redactArgs(["--header", "Authorization: Bearer ${TOKEN}"])).toEqual([
      "--header",
      "Authorization: Bearer ${TOKEN}",
    ]);
    expect(redactArgs(["--header", "Accept: application/json"])).toEqual([
      "--header",
      "Accept: application/json",
    ]);
  });

  it("masks credentials inside URLs", () => {
    const out = redactArgs([
      "mcp-remote",
      `https://mcp.example.test/${FAKE_KEY}/sse?api_key=${FAKE_HEX}&mode=fast`,
    ]);
    expect(out[1]).not.toContain(FAKE_KEY);
    expect(out[1]).not.toContain(FAKE_HEX);
    expect(out[1]).toContain("https://mcp.example.test/");
    expect(out[1]).toContain("mode=fast");
  });

  it("leaves variable references, packages and paths alone", () => {
    const args = [
      "-y",
      "@modelcontextprotocol/server-filesystem@2025.1.14",
      "--api-key",
      "${API_KEY}",
      "-e",
      "GITHUB_TOKEN",
      "/Users/me/Documents/project-notes",
      "TOKEN=$TOKEN",
    ];
    expect(redactArgs(args)).toEqual(args);
  });
});

describe("redactUrl and scrubValues", () => {
  it("keeps host and path of an ordinary URL", () => {
    expect(redactUrl("https://api.example.test/v1/items?page=2")).toBe(
      "https://api.example.test/v1/items?page=2",
    );
  });

  it("masks the password of a URL with credentials", () => {
    expect(redactUrl("https://bob:hunter2hunter2@host.example.test/x")).toBe(
      `https://bob:${REDACTED}@host.example.test/x`,
    );
  });

  it("removes every occurrence of a known secret value", () => {
    expect(scrubValues(`a ${FAKE_KEY} b ${FAKE_KEY}`, [FAKE_KEY])).toBe(
      `a ${REDACTED} b ${REDACTED}`,
    );
    expect(scrubValues("short abc", ["abc"])).toBe("short abc");
  });
});

describe("hostile input stays fast", () => {
  it.each([
    ["postgres prefix", "postgres://a:"],
    ["scheme prefix", "redis://a:"],
    ["jwt prefix", "eyJhbGciOiJIUzI1NiJ9-"],
    ["curl user", " -u a"],
    ["mysql", "mysql "],
    ["authorization", "authorization: a "],
    ["assignment", "a=b "],
    ["cookie", " cookie: "],
  ])("handles a megabyte of %s", (_name, unit) => {
    const text = unit.repeat(Math.ceil(1_000_000 / unit.length));
    const start = performance.now();
    redactText(text);
    detectSecretFormats(text);
    // About 1 s locally, about 2 s on a GitHub runner. Catastrophic backtracking takes minutes,
    // so 5 s still catches it without failing a release build on a slow runner.
    expect(performance.now() - start).toBeLessThan(5000);
  });
});

// Found by the blind head-to-head labelling (7 Dec 2026): three "literal credential" findings in n8n
// sticky notes were documentation, not keys.
describe("format matches that are not credentials", () => {
  const hex = "2a9b4c7d8e0f1a2b3c4d5e6f7a8b9c0d";
  it("does not read a key prefix inside a word (Notion page slug) as a key", () => {
    expect(detectSecretFormats(`see https://acme.notion.site/My-Task-${hex}`)).toEqual([]);
    expect(detectSecretFormats(`key: sk-${hex}`)).toEqual(["OpenAI API key"]);
    expect(detectSecretFormats(`"sk-${hex}"`)).toEqual(["OpenAI API key"]);
  });
  it("treats a format example cut short with ... or … as an example", () => {
    expect(detectSecretFormats("Authorization: Bearer sk-or-v1-...")).toEqual([]);
    expect(detectSecretFormats("Authorization: `Bearer spd_live_…`")).toEqual([]);
    expect(detectSecretFormats("Authorization: Bearer spd_live_9f8e7d6c5b4a")).toEqual([
      "Bearer token",
    ]);
  });
});

describe("keys with a prefix glued to sk-", () => {
  it("still reports Context7 keys and an Anthropic key with a stray leading character", () => {
    expect(detectSecretFormats("--api-key ctx7sk-0f1e2d3c-4b5a-6978-8a9b-0c1d2e3f4a5b")).toEqual([
      "Context7 API key",
    ]);
    expect(detectSecretFormats(`Ask-ant-api03-${"Ab3dE5gH7jK9mN1pQ3sT5vW7".repeat(3)}`)).toContain(
      "Anthropic API key",
    );
  });
  it("does not read a path or slug containing -sk- / ask- as a key", () => {
    expect(detectSecretFormats("bash .claude/hooks/ask-before-risky-commands.sh")).toEqual([]);
    expect(detectSecretFormats("D--Task-Management-System-taskboard")).toEqual([]);
  });
});
