import { describe, expect, it } from "vitest";
import { classifySecret } from "../src/rules/secrets";

// Five shapes reported on DEV (9 Dec 2026) from 486 key-name-only findings in public MCP configs.
// Synthetic values only: none of these is anyone's credential.
describe("key-name-only placeholders are not reported", () => {
  const notSecrets: [string, string][] = [
    // 1. Placeholders in other languages or scripts
    ["OPENAI_API_KEY", "sua_openai_api_key_aqui"],
    ["API_TOKEN", "seu_token_aqui"],
    ["API_KEY", "ganti_dengan_api_key_anda"],
    ["API_TOKEN", "jeton-exemple-factice"],
    ["API_TOKEN", "\uc2e4\uc81c_\ud1a0\ud070\uc73c\ub85c_\uad50\uccb4\ud558\uc138\uc694"],
    ["API_KEY", "vervang-met-jouw-sleutel"],
    // 2. Fixture and development values
    ["API_TOKEN", "fixture-token-abc123"],
    ["API_KEY", "demo_api_key_12345"],
    ["VAULT_TOKEN", "dev-root-token"],
    ["CLIENT_SECRET", "sample-not-a-secret"],
    ["JWT_SECRET", "change-me-in-production"],
    ["API_TOKEN", "set-me-before-running"],
    ["API_KEY", "paste-from-dashboard"],
    // 3. A credential class name, not a credential
    ["AZURE_TOKEN_CREDENTIALS", "AzureCliCredential"],
    ["AZURE_CREDENTIAL", "DefaultAzureCredential"],
    // 4. File paths (already quiet; kept as a regression guard)
    ["GOOGLE_APPLICATION_CREDENTIALS", "C:\\Users\\me\\gcp-sa-key.json"],
    ["GOOGLE_APPLICATION_CREDENTIALS", "gcp-sa-key.json"],
    // 5. A run of one character (the Algorand sandbox default)
    ["ALGORAND_TOKEN", "a".repeat(64)],
    ["API_TOKEN", "ab".repeat(16)],
  ];
  it.each(notSecrets)("%s = %s", (key, value) => {
    expect(classifySecret(key, value)).toBeUndefined();
  });
});

describe("real-looking values are still reported", () => {
  const secrets: [string, string][] = [
    ["API_KEY", "q8Fz3LmP0vX9wT2kRb7Yc1Nd"],
    ["API_TOKEN", "9f8a7b6c5d4e3f2a1b0c9d8e7f6a5b4c"],
    // A known format wins even with a placeholder-looking word next to it.
    ["API_KEY", "sk-proj-" + "demoA1b2C3d4E5f6G7h8I9j0K1l2"],
    ["GITHUB_TOKEN", "ghp_" + "Ab1".repeat(12)],
    // A session id is treated as a credential on purpose.
    ["MCP_SESSION_ID", "3f2b1c9a-7d4e-4b8a-9c1d-2e3f4a5b6c7d"],
    // Words that merely contain a placeholder word are not placeholders.
    ["API_KEY", "Sutra9Demonstr8Tutor4Mockingbird"],
  ];
  it.each(secrets)("%s", (key, value) => {
    expect(classifySecret(key, value)).toBeDefined();
  });
});
