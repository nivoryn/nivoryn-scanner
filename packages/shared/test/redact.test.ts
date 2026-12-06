import { describe, expect, it } from "vitest";
import {
  detectSecretFormats,
  isVariableReference,
  looksLikeCredential,
  redactArgs,
  redactText,
  REDACTED,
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
