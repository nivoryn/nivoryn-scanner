import { describe, expect, it } from "vitest";
import { runRules, type ParsedDocument } from "../src";

/**
 * Seeded-fault recall test, 10 Dec 2026 (docs/research/recall-2026-12-10.md): MCP servers pointed
 * at a credential file through a well-known env var (P06, NIV-004), NODE_TLS_REJECT_UNAUTHORIZED=0
 * (R13) and ws:// (R14) for NIV-012, and docker --privileged=true (L10, NIV-007). Values are made up.
 */

function mcp(servers: Record<string, unknown>): ParsedDocument {
  const data = { mcpServers: servers };
  return {
    source: { displayPath: ".mcp.json", kind: "claude-code-mcp", label: "t", scope: "project" },
    data,
    text: JSON.stringify(data, null, 2),
  };
}
const findings = (servers: Record<string, unknown>, rule: string) =>
  runRules({ documents: [mcp(servers)], includeUserConfig: false }).findings.filter(
    (f) => f.ruleId === rule,
  );
const env = (e: Record<string, string>) => ({
  s: { command: "node", args: ["server.js"], env: e },
});

describe("NIV-004: credential-file env vars set to a literal path", () => {
  it.each([
    ["GOOGLE_APPLICATION_CREDENTIALS", "/Users/kchen/keys/proj-sa.json"],
    ["GOOGLE_APPLICATION_CREDENTIALS", "C:\\keys\\orbit-sa.json"],
    ["KUBECONFIG", "/home/dana/clusters/prod.yaml"],
    ["AWS_SHARED_CREDENTIALS_FILE", "/opt/ci/aws.ini"],
    ["FIREBASE_SERVICE_ACCOUNT_PATH", "./secrets-dir/firebase-admin.json"],
  ])("reports %s", (key, value) => {
    expect(findings(env({ [key]: value }), "NIV-004").map((f) => f.title)).toEqual([
      `MCP server "s" is pointed at a credential file (${key})`,
    ]);
  });
  it.each([
    ["KUBECONFIG", "/home/dana/.kube/config"],
    ["AWS_SHARED_CREDENTIALS_FILE", "~/.aws/credentials"],
    [
      "GOOGLE_APPLICATION_CREDENTIALS",
      "/Users/kchen/.config/gcloud/application_default_credentials.json",
    ],
  ])("reports %s pointed at the user's own credential store (HIGH)", (key, value) => {
    expect(
      findings(env({ [key]: value }), "NIV-004").map((f) => `${f.severity} ${f.title}`),
    ).toEqual([`HIGH MCP server "s" is pointed at a credential file (${key})`]);
  });
  it.each([
    ["GOOGLE_APPLICATION_CREDENTIALS", "/path/to/service-account.json"],
    ["GOOGLE_APPLICATION_CREDENTIALS", "<path-to-key.json>"],
    ["GOOGLE_APPLICATION_CREDENTIALS", "${HOME}/sa.json"],
    ["GOOGLE_APPLICATION_CREDENTIALS", "/Users/username/key.json"],
    ["GOOGLE_APPLICATION_CREDENTIALS", "/your/key.json"],
    ["KUBECONFIG", "sa.json"],
    ["LOG_FILE", "/var/log/mcp.log"],
    ["DATA_PATH", "/Users/kchen/data"],
  ])("stays quiet on %s=%s", (key, value) => {
    expect(findings(env({ [key]: value }), "NIV-004")).toEqual([]);
  });
});

describe("NIV-012: TLS checks off and plain WebSocket", () => {
  it("reports NODE_TLS_REJECT_UNAUTHORIZED=0", () => {
    const f = findings(env({ NODE_TLS_REJECT_UNAUTHORIZED: "0" }), "NIV-012");
    expect(f.map((x) => [x.title, x.severity])).toEqual([
      [
        'MCP server "s" turns off TLS certificate checks (NODE_TLS_REJECT_UNAUTHORIZED=0)',
        "MEDIUM",
      ],
    ]);
  });
  it("stays quiet on NODE_TLS_REJECT_UNAUTHORIZED=1", () => {
    expect(findings(env({ NODE_TLS_REJECT_UNAUTHORIZED: "1" }), "NIV-012")).toEqual([]);
  });
  it("reports a remote ws:// URL like http://", () => {
    const f = findings({ r: { url: "ws://mcp.orbitlabs.io/mcp" } }, "NIV-012");
    expect(f.map((x) => [x.title, x.severity])).toEqual([
      ['Remote MCP server "r" uses unencrypted WebSocket (ws://)', "HIGH"],
    ]);
  });
  it("leaves wss:// and a local ws:// alone", () => {
    expect(
      findings({ r: { url: "wss://mcp.orbitlabs.io/mcp" } }, "NIV-012").map((x) => x.severity),
    ).toEqual(["INFO"]);
    expect(findings({ r: { url: "ws://localhost:3000/mcp" } }, "NIV-012")).toEqual([]);
  });
});

describe("NIV-007: docker --privileged=true", () => {
  it("reports --privileged=true like --privileged", () => {
    const f = findings(
      {
        d: {
          command: "docker",
          args: ["run", "-i", "--rm", "--privileged=true", "mcp/x@sha256:" + "a".repeat(64)],
        },
      },
      "NIV-007",
    );
    const weak = f.filter((x) => x.title.includes("weakened isolation"));
    expect(weak).toHaveLength(1);
    expect(weak[0]!.description).toContain("--privileged");
  });
  it("does not report --privileged=false", () => {
    const f = findings(
      {
        d: {
          command: "docker",
          args: ["run", "-i", "--rm", "--privileged=false", "mcp/x@sha256:" + "a".repeat(64)],
        },
      },
      "NIV-007",
    );
    expect(f.filter((x) => x.title.includes("weakened isolation"))).toEqual([]);
  });
});
