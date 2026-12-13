import { describe, expect, it } from "vitest";
import { runRules, type ParsedDocument } from "../src";
import type { SourceKind } from "@nivoryn/shared";
import {
  n8nAgentSideEffects,
  n8nCommandExecution,
  n8nTransport,
  n8nUnauthenticatedTriggers,
} from "../src/rules/n8n";
import { isPublicTestKey } from "../src/rules/secrets";
import { n8nDoc } from "./audit-n8n-helpers";

/**
 * Precision round 5 (blind two-reviewer labels, 10 Dec 2026). Each false-alarm shape the reviewers
 * agreed on, written small with made-up values, next to the risky neighbour that must stay
 * reported at its old severity.
 */

function doc(displayPath: string, kind: SourceKind, data: unknown): ParsedDocument {
  return {
    source: { displayPath, kind, label: "t", scope: "project" },
    data,
    text: JSON.stringify(data, null, 2),
  };
}
const lines = (docs: ParsedDocument[], rule: string) =>
  runRules({ documents: docs, includeUserConfig: false })
    .findings.filter((f) => f.ruleId === rule)
    .map((f) => `${f.severity} ${f.title}`);
const sev = (l: string[]) => l.map((x) => x.split(" ")[0]);
const allow = (rule: string, ...rules: string[]) =>
  sev(
    lines(
      [
        doc(".claude/settings.local.json", "claude-code-settings", {
          permissions: { allow: rules },
        }),
      ],
      rule,
    ),
  );
const mcp = (servers: Record<string, unknown>, rule: string) =>
  sev(lines([doc(".mcp.json", "claude-code-mcp", { mcpServers: servers })], rule));

type Node = {
  name: string;
  type: string;
  parameters?: Record<string, unknown>;
  credentials?: Record<string, unknown>;
};
/** "a>b" main edge, "t~a" ai_tool edge, "m^a" ai_languageModel edge. */
function wf(nodes: Node[], edges: string[]) {
  const connections: Record<string, Record<string, { node: string }[][]>> = {};
  for (const e of edges) {
    const kind = e.includes("~") ? "ai_tool" : e.includes("^") ? "ai_languageModel" : "main";
    const [from, to] = e.split(/[~^>]/) as [string, string];
    const outputs = ((connections[from] ??= {})[kind] ??= []);
    if (!outputs.length) outputs.push([]);
    outputs[0]!.push({ node: to });
  }
  return n8nDoc(
    JSON.stringify({
      name: "w",
      nodes: nodes.map((n) => ({ parameters: {}, ...n })),
      connections,
    }),
  );
}
const manual: Node = { name: "Run", type: "n8n-nodes-base.manualTrigger" };
const hook: Node = { name: "Hook", type: "n8n-nodes-base.webhook", parameters: { path: "in" } };
const cred = (type: string) => ({ [type]: { id: "1", name: "acct" } });
const n8nSev = (f: (d: ParsedDocument[]) => { severity?: string }[], d: ParsedDocument) =>
  f([d]).map((x) => x.severity);

// --------------------------------------------------------------------------------------- NIV-004

describe("NIV-004 (1): an MCP server pointed at its own credential file", () => {
  it("a file named for the server is INFO", () => {
    expect(
      mcp(
        {
          gmail: {
            command: "npx",
            args: ["-y", "gmail-mcp@1.0.0"],
            env: { GMAIL_CREDENTIALS_PATH: "~/.config/gmail-mcp/gmail_credentials.json" },
          },
          dokku: {
            command: "npx",
            args: ["-y", "dokku-mcp@1.0.0"],
            env: { DOKKU_MCP_SSH_KEY_PATH: ".ssh/dokku_mcp_test" },
          },
        },
        "NIV-004",
      ),
    ).toEqual(["INFO", "INFO"]);
  });

  it("an --env-file handed to the server through an env variable is INFO", () => {
    expect(
      mcp(
        {
          alpaca: {
            command: "uvx",
            args: ["alpaca-mcp-server==1.0.0"],
            env: { ALPACA_MCP_ARGS: '["--env-file","${workspaceFolder}/.env"]' },
          },
        },
        "NIV-004",
      ),
    ).toEqual(["INFO"]);
  });

  it("real risk: a broad store, or a file not tied to the server, stays HIGH", () => {
    const one = (env: Record<string, string>, name = "notes") =>
      mcp({ [name]: { command: "npx", args: ["-y", "notes-mcp@1.0.0"], env } }, "NIV-004");
    expect(one({ CREDS_FILE: "~/.aws/credentials" })).toEqual(["HIGH"]);
    expect(one({ DEPLOY_SSH_DIR: "~/.ssh" }, "deploy")).toEqual(["HIGH"]);
    // The default identity is the user's key to everything, even for a server named for SSH.
    expect(one({ SSH_KEY_PATH: "~/.ssh/id_ed25519" }, "ssh")).toEqual(["HIGH"]);
    expect(one({ AWS_SHARED_CREDENTIALS_FILE: "~/.aws/credentials" }, "aws")).toEqual(["HIGH"]);
    // Named for another service than the server's.
    expect(one({ GMAIL_CREDENTIALS_PATH: "~/.config/gmail/gmail_credentials.json" })).toEqual([
      "HIGH",
    ]);
  });
});

describe("NIV-004 (2): a launch that sources a dedicated env file", () => {
  const launch = (file: string) =>
    mcp(
      {
        github: {
          command: "bash",
          args: [
            "-c",
            `set -a && source ${file} && set +a && npx -y @modelcontextprotocol/server-github@1.0.0 "\${GITHUB_TOKEN}"`,
          ],
        },
      },
      "NIV-004",
    );
  it("a .env.<name> file is INFO", () => {
    expect(launch(".env.github")).toEqual(["INFO"]);
  });
  it("real risk: the project's shared .env (or a stage of it) stays LOW", () => {
    expect(launch(".env")).toEqual(["LOW"]);
    expect(launch(".env.production")).toEqual(["LOW"]);
  });
});

describe("NIV-004 (3): exact one-off rules that only check env files", () => {
  it.each([
    'Bash(ls -la .env .env.local .env.production 2>/dev/null || echo "no env files")',
    "Bash(git ls-files | grep .env)",
    "Bash(git check-ignore .env)",
    'Bash(if [ -f .env ]; then echo "exists"; else echo "missing"; fi)',
    "Bash(test -f .env && echo yes || echo no)",
  ])("%s is INFO", (rule) => {
    expect(allow("NIV-004", rule)).toEqual(["INFO"]);
  });

  it("names only: grep -o '^[A-Z_]*=' is not reported", () => {
    expect(allow("NIV-004", "Bash(grep -o '^[A-Z_]*=' .env)")).toEqual([]);
    expect(allow("NIV-004", "Bash(grep -o '^[A-Z_]*=' .env | sort)")).toEqual([]);
  });

  it.each([
    "Bash(cat .env)",
    "Bash(grep OPENAI_API_KEY= .env)",
    "Bash(if [ -f .env ]; then cat .env; fi)",
    "Bash(test -f .env && head -5 .env)",
    "Bash(git ls-files | xargs cat .env)",
    "Bash(ls .env && echo $OPENAI_API_KEY)",
  ])("real risk: %s stays reported (LOW since round 6: one exact command)", (rule) => {
    // Round 6: an exact rule that prints a credential file's values on this machine is LOW; a
    // wildcard rule, or one that sends the file to another host, keeps HIGH
    // (precision-round6.test.ts).
    expect(allow("NIV-004", rule)).toEqual(["LOW"]);
  });
});

// --------------------------------------------------------------------------------------- NIV-012

const http = (parameters: Record<string, unknown>, credentials?: Record<string, unknown>) =>
  wf(
    [
      manual,
      {
        name: "Call",
        type: "n8n-nodes-base.httpRequest",
        parameters,
        ...(credentials ? { credentials } : {}),
      },
    ],
    ["Run>Call"],
  );
const off = { allowUnauthorizedCerts: true };

describe("NIV-012 (4): certificate check off for this machine", () => {
  it("localhost / 127.0.0.1 / ::1 is INFO, also when signing in or written as an expression", () => {
    for (const url of [
      "https://localhost:8123/api",
      "https://127.0.0.1:8443/x",
      "https://[::1]:8443/x",
      "=https://127.0.0.1:8123/api/{{ $json.id }}",
    ])
      expect(
        n8nSev(n8nTransport, http({ url, authentication: "genericCredentialType", options: off })),
      ).toEqual(["INFO"]);
  });
  it("real risk: a remote host while signing in stays MEDIUM", () => {
    expect(
      n8nSev(
        n8nTransport,
        http({
          url: "=https://ha.home-lab.net:8123/api/{{ $json.id }}",
          authentication: "genericCredentialType",
          options: off,
        }),
      ),
    ).toEqual(["MEDIUM"]);
  });
});

describe("NIV-012 (5): plain HTTP to Docker's host gateway", () => {
  it.each(["172.17.0.1:8080", "host.docker.internal:5678", "gateway.docker.internal:3000"])(
    "http://%s is treated like loopback",
    (host) => {
      expect(
        n8nSev(
          n8nTransport,
          http({ url: `http://${host}/api`, authentication: "genericCredentialType" }),
        ),
      ).toEqual([]);
    },
  );
  it("real risk: another private address with a credential stays MEDIUM", () => {
    expect(
      n8nSev(
        n8nTransport,
        http({ url: "http://172.18.0.5:8080/api", authentication: "genericCredentialType" }),
      ),
    ).toEqual(["MEDIUM"]);
  });
});

describe("NIV-012 (6): certificate option on an inbound trigger", () => {
  it("a webhook with allowUnauthorizedCerts has no TLS finding", () => {
    const d = wf([{ ...hook, parameters: { path: "in", options: off } }], []);
    expect(n8nTransport([d])).toEqual([]);
  });
  it("real risk: the same option on an outbound request is still reported", () => {
    expect(
      n8nSev(n8nTransport, http({ url: "https://api.vendor-x.net/v1", options: off })),
    ).toEqual(["LOW"]);
  });
});

describe("NIV-012 (7): placeholder hosts in a template", () => {
  it.each(["http://ha_host:8123/api/states", "http://example.com/api", "http://host:8080/api"])(
    "%s is INFO, and LOW (still reported) when it signs in over http",
    (url) => {
      expect(n8nSev(n8nTransport, http({ url }))).toEqual(["INFO"]);
      expect(n8nSev(n8nTransport, http({ url, authentication: "genericCredentialType" }))).toEqual([
        "LOW",
      ]);
    },
  );
  it("real risk (corpus self-check): a Compose service name with '_' is a real host", () => {
    expect(
      n8nSev(
        n8nTransport,
        http({ url: "http://qdrant_db:6333/collections", authentication: "genericCredentialType" }),
      ),
    ).not.toContain("INFO");
  });
  it("real risk (corpus self-check): certificate check off on an expression http:// URL stays LOW", () => {
    // An expression URL gets no plain-HTTP finding of its own, so this one must not drop to INFO.
    expect(
      n8nSev(n8nTransport, http({ url: "=http://api.scrape-tools.net", options: off })),
    ).toEqual(["LOW"]);
  });
  it("a stand-in host with the certificate check off is INFO", () => {
    expect(
      n8nSev(
        n8nTransport,
        http({
          url: "=https://ha_host:8123/api/{{ $json.entity }}",
          authentication: "genericCredentialType",
          options: off,
        }),
      ),
    ).toEqual(["INFO"]);
  });
  it("a name under example.org is reserved too (round 6); signing in over it stays LOW", () => {
    expect(
      n8nSev(
        n8nTransport,
        http({ url: "http://api.example.org/v1", authentication: "genericCredentialType" }),
      ),
    ).toEqual(["LOW"]);
    expect(
      n8nSev(
        n8nTransport,
        http({ url: "http://api.example-shop.io/v1", authentication: "genericCredentialType" }),
      ),
    ).toEqual(["HIGH"]);
  });
});

// --------------------------------------------------------------------------------------- NIV-011

const env = (vars: Record<string, string>) =>
  mcp({ s: { command: "node", args: ["server.js"], env: vars } }, "NIV-011");
const settingsEnv = (vars: Record<string, string>) =>
  sev(lines([doc(".claude/settings.json", "claude-code-settings", { env: vars })], "NIV-011"));

/** Hardhat/Anvil default account #0 and #9, built from pieces (published development keys). */
const HH0 = ["ac0974bec39a17e36ba4a6b4d238ff94", "4bacb478cbed5efcae784d7bf4f2ff80"].join("");
const HH9 = ["2a871d0798f97d79848a013d4936a73b", "f4cc922c825d33c1cf7073dff6d409c6"].join("");

describe("NIV-011 (8): Hardhat/Anvil default account keys", () => {
  it("are public test keys: INFO", () => {
    expect(isPublicTestKey(`0x${HH0}`)).toBe(true);
    expect(isPublicTestKey(HH9.toUpperCase())).toBe(true);
    expect(
      env({ PRIVATE_KEY: `0x${HH0}`, RPC_URL: "http://127.0.0.1:8545", CHAIN_ID: "31337" }),
    ).toEqual(["INFO"]);
    expect(settingsEnv({ DEPLOYER_PRIVATE_KEY: HH9 })).toEqual(["INFO"]);
  });
  it("real risk: any other key of the same shape stays MEDIUM", () => {
    const other = `0x${"9f3b2c71".repeat(8)}`;
    expect(isPublicTestKey(other)).toBe(false);
    expect(env({ PRIVATE_KEY: other })).toEqual(["MEDIUM"]);
  });
});

describe("NIV-011 (9): an npm package name under a secret-looking name", () => {
  it("is not a credential", () => {
    expect(
      env({ SECRET_PLUGIN: "@scope/secret-store", AUTH_TOKEN_PROVIDER: "@acme/token-kit@1.2.3" }),
    ).toEqual([]);
  });
  it("real risk: a generated value under the same name stays MEDIUM", () => {
    expect(env({ SECRET_PLUGIN: "q8Zt2LmW9xVb4NcR7pKd" })).toEqual(["MEDIUM"]);
  });
});

describe("NIV-011 (10): a local test database's password", () => {
  it("is INFO in settings env", () => {
    expect(
      settingsEnv({
        DATABASE_URL: "postgresql://postgres:postgres@localhost:5432/app_test",
        TEST_DATABASE_URL: "postgres://ci:test-key-ci@127.0.0.1:5432/myapp_test",
      }),
    ).toEqual(["INFO", "INFO"]);
  });
  it("real risk: a strong password or a remote host stays HIGH", () => {
    expect(
      settingsEnv({
        DATABASE_URL: "postgresql://app:Zq8vNw3LpK2xRt7@db.prod-cluster.net:5432/app",
      }),
    ).toEqual(["HIGH"]);
    expect(
      settingsEnv({ DATABASE_URL: "postgresql://app:Zq8vNw3LpK2xRt7hQ@localhost:5432/app" }),
    ).toEqual(["HIGH"]);
  });
});

// --------------------------------------------------------------------------------------- NIV-015

describe("NIV-015 (11): commands fed only by the workflow's own data", () => {
  it("a date-stamped backup or a file the workflow read itself, manual start: not reported", () => {
    const date = wf(
      [
        manual,
        {
          name: "Cmd",
          type: "n8n-nodes-base.executeCommand",
          parameters: {
            command: "=tar czf /backups/n8n-{{ $now.toFormat('yyyy-MM-dd') }}.tgz /data",
          },
        },
      ],
      ["Run>Cmd"],
    );
    const file = wf(
      [
        manual,
        {
          name: "Read",
          type: "n8n-nodes-base.readWriteFile",
          parameters: { fileSelector: "/in/*.mp4" },
        },
        {
          name: "Cmd",
          type: "n8n-nodes-base.executeCommand",
          parameters: { command: "=ffmpeg -i {{ $json.fileName }} out.mp3" },
        },
      ],
      ["Run>Read", "Read>Cmd"],
    );
    expect(n8nCommandExecution([date])).toEqual([]);
    expect(n8nCommandExecution([file])).toEqual([]);
  });

  const llm = (model: string, text: string) =>
    wf(
      [
        manual,
        {
          name: "LLM",
          type: "@n8n/n8n-nodes-langchain.chainLlm",
          parameters: { promptType: "define", text },
        },
        { name: "Model", type: model },
        {
          name: "Cmd",
          type: "n8n-nodes-base.executeCommand",
          parameters: { command: "={{ $json.text }}" },
        },
      ],
      ["Run>LLM", "Model^LLM", "LLM>Cmd"],
    );
  it("a local model answering a fixed prompt, manual start: not reported", () => {
    expect(
      n8nCommandExecution([
        llm("@n8n/n8n-nodes-langchain.lmChatOllama", "List the five largest files"),
      ]),
    ).toEqual([]);
  });
  it("real risk: a hosted model, a prompt with run data, or a webhook start stay reported", () => {
    expect(
      n8nSev(n8nCommandExecution, llm("@n8n/n8n-nodes-langchain.lmChatOpenAi", "List files")),
    ).toEqual(["MEDIUM"]);
    expect(
      n8nSev(
        n8nCommandExecution,
        llm("@n8n/n8n-nodes-langchain.lmChatOllama", "=Summarise {{ $json.subject }}"),
      ),
    ).toEqual(["MEDIUM"]);
    const viaHook = wf(
      [
        hook,
        {
          name: "Cmd",
          type: "n8n-nodes-base.executeCommand",
          parameters: { command: "=ffmpeg -i {{ $json.body.file }} out.mp3" },
        },
      ],
      ["Hook>Cmd"],
    );
    expect(n8nSev(n8nCommandExecution, viaHook)).toEqual(["HIGH"]);
  });

  const sshUpload = (start: Node) =>
    wf(
      [
        start,
        {
          name: "SSH",
          type: "n8n-nodes-base.ssh",
          parameters: {
            resource: "file",
            operation: "upload",
            path: "=/srv/backups/{{ $now.toISODate() }}",
          },
          credentials: cred("sshPassword"),
        },
      ],
      [`${start.name}>SSH`],
    );
  it("an SSH file upload from a manual run with local values is INFO", () => {
    expect(n8nSev(n8nCommandExecution, sshUpload(manual))).toEqual(["INFO"]);
  });
  it("real risk: the same upload started by a webhook stays MEDIUM", () => {
    expect(n8nSev(n8nCommandExecution, sshUpload(hook))).toEqual(["MEDIUM"]);
  });
});

// --------------------------------------------------------------------------------------- NIV-016

describe("NIV-016 (12): an open trigger whose route only computes and answers", () => {
  const respond: Node = { name: "Respond", type: "n8n-nodes-base.respondToWebhook" };
  it("a converter webhook (Set, Code, respond) is INFO", () => {
    const d = wf(
      [
        hook,
        { name: "Set", type: "n8n-nodes-base.set" },
        { name: "Code", type: "n8n-nodes-base.code", parameters: { jsCode: "return items;" } },
        respond,
      ],
      ["Hook>Set", "Set>Code", "Code>Respond"],
    );
    expect(n8nSev(n8nUnauthenticatedTriggers, d)).toEqual(["INFO"]);
  });
  it("a public feed fetched without a login is INFO", () => {
    const d = wf(
      [
        hook,
        {
          name: "Feed",
          type: "n8n-nodes-base.httpRequest",
          parameters: { url: "https://calendar.public-feeds.net/holidays.ics" },
        },
        respond,
      ],
      ["Hook>Feed", "Feed>Respond"],
    );
    expect(n8nSev(n8nUnauthenticatedTriggers, d)).toEqual(["INFO"]);
  });
  it("real risk: a stored login, a send, a file read or a model on the route stays MEDIUM+", () => {
    const route = (n: Node) => wf([hook, n, respond], [`Hook>${n.name}`, `${n.name}>Respond`]);
    expect(
      n8nSev(
        n8nUnauthenticatedTriggers,
        route({
          name: "Sheet",
          type: "n8n-nodes-base.googleSheets",
          parameters: { operation: "read" },
          credentials: cred("googleSheetsOAuth2Api"),
        }),
      ),
    ).toEqual(["MEDIUM"]);
    expect(
      n8nSev(
        n8nUnauthenticatedTriggers,
        route({
          name: "Read",
          type: "n8n-nodes-base.readWriteFile",
          parameters: { fileSelector: "=/data/{{ $json.query.f }}" },
        }),
      ),
    ).toEqual(["MEDIUM"]);
    expect(
      n8nSev(
        n8nUnauthenticatedTriggers,
        route({
          name: "Fetch",
          type: "n8n-nodes-base.httpRequest",
          parameters: { url: "={{ $json.body.url }}" },
        }),
      ),
    ).toEqual(["MEDIUM"]);
    expect(
      n8nSev(
        n8nUnauthenticatedTriggers,
        route({
          name: "LLM",
          type: "@n8n/n8n-nodes-langchain.chainLlm",
          parameters: { text: "={{ $json.body }}" },
        }),
      ),
    ).toEqual(["MEDIUM"]);
  });
  it("real risk (corpus self-check): a service or store node whose login the export dropped", () => {
    const route = (n: Node) => wf([hook, n, respond], [`Hook>${n.name}`, `${n.name}>Respond`]);
    for (const n of [
      { name: "Users", type: "n8n-nodes-base.airtable", parameters: { operation: "update" } },
      { name: "Sheet", type: "n8n-nodes-base.googleSheets", parameters: { operation: "read" } },
      { name: "Rows", type: "n8n-nodes-base.dataTable", parameters: { operation: "get" } },
      { name: "Queue", type: "n8n-nodes-base.redis", parameters: { operation: "get" } },
      {
        name: "Enrich",
        type: "n8n-nodes-base.httpRequest",
        parameters: {
          url: "https://gateway.enrich-data.net/v2/full",
          sendQuery: true,
          queryParameters: { parameters: [{ name: "apiId", value: "YOUR_API_KEY" }] },
        },
      },
    ] as Node[])
      expect(n8nSev(n8nUnauthenticatedTriggers, route(n))).toEqual(["MEDIUM"]);
  });
  it("real risk (corpus self-check): a model API call with its key header stripped, or the n8n API node", () => {
    const route = (n: Node) => wf([hook, n, respond], [`Hook>${n.name}`, `${n.name}>Respond`]);
    expect(
      n8nSev(
        n8nUnauthenticatedTriggers,
        route({
          name: "Ask",
          type: "n8n-nodes-base.httpRequest",
          parameters: { url: "https://api.openai.com/v1/chat/completions", method: "POST" },
        }),
      ),
    ).toEqual(["MEDIUM"]);
    expect(
      n8nSev(
        n8nUnauthenticatedTriggers,
        route({
          name: "List",
          type: "n8n-nodes-base.n8n",
          parameters: { resource: "workflow", operation: "getAll" },
        }),
      ),
    ).toEqual(["MEDIUM"]);
  });
});

// --------------------------------------------------------------------------------------- NIV-017

describe("NIV-017 (13): an agent writing n8n Data Tables with internal input", () => {
  const agent = (parameters: Record<string, unknown>): Node => ({
    name: "Agent",
    type: "@n8n/n8n-nodes-langchain.agent",
    parameters,
  });
  const save: Node = {
    name: "Save",
    type: "n8n-nodes-base.dataTableTool",
    parameters: { operation: "insert" },
  };
  it("a fixed prompt, or no outside trigger, is INFO", () => {
    const fixed = wf(
      [
        { name: "Start", type: "n8n-nodes-base.executeWorkflowTrigger" },
        agent({ promptType: "define", text: "Create the weekly table" }),
        save,
      ],
      ["Start>Agent", "Save~Agent"],
    );
    const noTrigger = wf(
      [agent({ promptType: "define", text: "={{ $json.x }}" }), save],
      ["Save~Agent"],
    );
    expect(n8nSev(n8nAgentSideEffects, fixed)).toEqual(["INFO"]);
    expect(n8nSev(n8nAgentSideEffects, noTrigger)).toEqual(["INFO"]);
  });
  it("real risk: outside input steering the agent, or a delete, stays reported", () => {
    const viaHook = wf(
      [hook, agent({ promptType: "define", text: "={{ $json.body.msg }}" }), save],
      ["Hook>Agent", "Save~Agent"],
    );
    expect(n8nSev(n8nAgentSideEffects, viaHook)).toEqual(["MEDIUM"]);
    const del = wf(
      [
        { name: "Start", type: "n8n-nodes-base.executeWorkflowTrigger" },
        agent({ promptType: "define", text: "Clean up" }),
        {
          name: "Drop",
          type: "n8n-nodes-base.dataTableTool",
          parameters: { resource: "row", operation: "deleteRows" },
        },
      ],
      ["Start>Agent", "Drop~Agent"],
    );
    expect(n8nSev(n8nAgentSideEffects, del)).not.toContain("INFO");
    expect(n8nSev(n8nAgentSideEffects, del)).toHaveLength(1);
  });
});

describe("NIV-016/017 (14): an open MCP Server Trigger with only public lookups", () => {
  const server = (tool: Node) =>
    wf(
      [
        { name: "MCP", type: "@n8n/n8n-nodes-langchain.mcpTrigger", parameters: { path: "m" } },
        tool,
      ],
      [`${tool.name}~MCP`],
    );
  it("HTTP GET tools with no stored login are INFO", () => {
    const d = server({
      name: "Weather",
      type: "n8n-nodes-base.httpRequestTool",
      parameters: {
        url: "=https://api.weather.gov/points/{{ $fromAI('p') }}",
        toolDescription: "Get weather",
      },
    });
    expect(n8nSev(n8nUnauthenticatedTriggers, d)).toEqual(["INFO"]);
    expect(n8nAgentSideEffects([d])).toEqual([]);
  });
  it("real risk: a tool with a stored login, or one that sends, stays MEDIUM/HIGH", () => {
    const login = server({
      name: "Lookup",
      type: "n8n-nodes-base.httpRequestTool",
      parameters: { url: "https://api.crm-x.net/contacts" },
      credentials: cred("httpHeaderAuth"),
    });
    expect(n8nSev(n8nUnauthenticatedTriggers, login)).toEqual(["MEDIUM"]);
    const send = server({
      name: "Mail",
      type: "n8n-nodes-base.gmailTool",
      parameters: { sendTo: "={{ $fromAI('to') }}", subject: "x", message: "y" },
    });
    expect(n8nSev(n8nUnauthenticatedTriggers, send)).toEqual(["HIGH"]);
  });
  it("real risk (corpus self-check): a private-data service tool whose login was dropped, or a sub-workflow tool, is not INFO", () => {
    const health = server({
      name: "Sleep",
      type: "n8n-nodes-base.ouraTool",
      parameters: { resource: "summary", operation: "getSleep" },
      credentials: {},
    });
    expect(n8nSev(n8nUnauthenticatedTriggers, health)).toEqual(["LOW"]);
    for (const parameters of [
      {
        url: "=https://api.bin-lookup.net/v1/{{ $fromAI('bin') }}",
        authentication: "genericCredentialType",
      },
      {
        url: "=https://api.ip-lookup.net/",
        queryParameters: { parameters: [{ name: "api_key", value: "={{ $fromAI('k') }}" }] },
      },
      { url: "=https://api.ip-score.net/json/{{ $fromAI('YOUR_API_KEY') }}/x" },
    ])
      expect(
        n8nSev(
          n8nUnauthenticatedTriggers,
          server({ name: "Lookup", type: "n8n-nodes-base.httpRequestTool", parameters }),
        ),
      ).toEqual(["LOW"]);
    const sub = server({
      name: "Spending",
      type: "@n8n/n8n-nodes-langchain.toolWorkflow",
      parameters: { workflowId: "abc" },
    });
    expect(n8nSev(n8nUnauthenticatedTriggers, sub)).not.toContain("INFO");
  });
});

// --------------------------------------------------------------------------------------- others

describe("NIV-003 (15): Read(**) is the project", () => {
  it("is INFO", () => {
    expect(allow("NIV-003", "Read(**)")).toEqual(["INFO"]);
  });
  it("real risk: Read of the home folder or the disk stays HIGH", () => {
    expect(allow("NIV-003", "Read(~/**)")).toEqual(["HIGH"]);
    expect(allow("NIV-003", "Read(//**)")).toEqual(["HIGH"]);
  });
});

describe("NIV-006 (16): uv run of a local script with ranged libraries", () => {
  const uv = (args: string[]) => mcp({ s: { command: "uv", args } }, "NIV-006");
  it("is INFO", () => {
    expect(
      uv(["run", "--with", "mcp[cli]>=1.2.0", "--with", "httpx", "python", "server.py"]),
    ).toEqual(["INFO"]);
    expect(uv(["run", "--with", "fastmcp", "tools/weather_server.py"])).toEqual(["INFO"]);
  });
  it("real risk: a server package run by uv, or a git source, stays MEDIUM", () => {
    expect(uv(["run", "--with", "some-mcp-server", "some-mcp-server"])).toEqual(["MEDIUM"]);
    expect(
      uv(["run", "--with", "git+https://github.com/acme/tool", "python", "server.py"]),
    ).toEqual(["MEDIUM"]);
  });
});

describe("NIV-009 (17): reverse-engineering tools edit a local database", () => {
  it("IDA Pro / Ghidra rename and comment tools are LOW", () => {
    expect(
      mcp(
        {
          "ida-pro-mcp": {
            command: "uvx",
            args: ["ida-pro-mcp==1.4.0"],
            autoApprove: ["set_comment", "rename_local_variable"],
          },
          ghidra: {
            command: "python",
            args: ["bridge_mcp_ghidra.py"],
            alwaysAllow: ["set_decompiler_comment"],
          },
        },
        "NIV-009",
      ),
    ).toEqual(["LOW", "LOW"]);
  });
  it("real risk: the same tool names on another server stay MEDIUM", () => {
    expect(
      mcp(
        { notes: { command: "python", args: ["notes_mcp.py"], alwaysAllow: ["set_comment"] } },
        "NIV-009",
      ),
    ).toEqual(["MEDIUM"]);
  });
});

describe("NIV-010 (18): chmod", () => {
  it("chmod:* alone is LOW", () => {
    expect(allow("NIV-010", "Bash(chmod:*)")).toEqual(["LOW"]);
    expect(allow("NIV-010", "Bash(chmod -R 755 dist)")).toEqual(["LOW"]);
  });
  it("real risk: setuid or world-writable modes stay HIGH", () => {
    expect(allow("NIV-010", "Bash(chmod 777:*)")).toEqual(["HIGH"]);
    expect(allow("NIV-010", "Bash(chmod u+s:*)")).toEqual(["HIGH"]);
    expect(allow("NIV-010", "Bash(chmod 4755:*)")).toEqual(["HIGH"]);
    expect(allow("NIV-010", "Bash(chmod -R o+w /etc)")).toEqual(["HIGH"]);
  });
});
