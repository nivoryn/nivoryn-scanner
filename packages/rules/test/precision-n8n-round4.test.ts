import { describe, expect, it } from "vitest";
import {
  n8nAgentSideEffects,
  n8nCommandExecution,
  n8nTransport,
  n8nUntrustedFlows,
} from "../src/rules/n8n";
import { n8nDoc } from "./audit-n8n-helpers";

/**
 * Precision round 4 (blind labels of 250 more real findings, 10 Dec 2026): each n8n false-alarm
 * shape, written small with made-up values, next to the real-risk version that must still be
 * reported.
 */

type Node = {
  name: string;
  type: string;
  parameters?: Record<string, unknown>;
  credentials?: Record<string, unknown>;
};
/** A workflow from nodes and "a>b" main edges, "t~a" for an ai_tool edge. */
function wf(nodes: Node[], edges: string[]) {
  const connections: Record<string, Record<string, { node: string }[][]>> = {};
  for (const e of edges) {
    const tool = e.includes("~");
    const [from, to] = e.split(tool ? "~" : ">") as [string, string];
    const outputs = ((connections[from] ??= {})[tool ? "ai_tool" : "main"] ??= []);
    if (!outputs.length) outputs.push([]);
    outputs[0]!.push({ node: to });
  }
  return n8nDoc(JSON.stringify({ name: "w", nodes, connections }));
}

const manual: Node = { name: "Run", type: "n8n-nodes-base.manualTrigger" };
const schedule: Node = { name: "Every Day", type: "n8n-nodes-base.scheduleTrigger" };
const hook = (parameters: Record<string, unknown> = {}): Node => ({
  name: "Hook",
  type: "n8n-nodes-base.webhook",
  parameters: { path: "in", httpMethod: "POST", ...parameters },
});
const http = (name: string, parameters: Record<string, unknown>, creds?: string): Node => ({
  name,
  type: "n8n-nodes-base.httpRequest",
  parameters,
  ...(creds ? { credentials: { [creds]: { id: "1", name: "x" } } } : {}),
});
const code = (name: string, jsCode: string): Node => ({
  name,
  type: "n8n-nodes-base.code",
  parameters: { jsCode },
});

describe("NIV-012: private, template and credential-less connections", () => {
  it("plain http to a single-label container name with no credential is INFO", () => {
    const doc = wf(
      [
        manual,
        http("Vectors", { url: "http://vectordb:6333/collections/x/points", method: "POST" }),
      ],
      ["Run>Vectors"],
    );
    expect(n8nTransport([doc]).map((f) => f.severity)).toEqual(["INFO"]);
  });

  it("real risk: the same container name with a stored login stays MEDIUM", () => {
    const doc = wf(
      [
        manual,
        http(
          "Vectors",
          {
            url: "http://vectordb:6333/collections/x/points",
            authentication: "predefinedCredentialType",
            nodeCredentialType: "vectorApi",
          },
          "vectorApi",
        ),
      ],
      ["Run>Vectors"],
    );
    // Round 6: a one-label service name with a credential is LOW.
    expect(n8nTransport([doc]).map((f) => f.severity)).toEqual(["LOW"]);
  });

  it("a stand-in host (MY_HOST_OR_IP, my_server_ip) is not a real host", () => {
    for (const url of ["http://MY_HOST_OR_IP:32400/identity", "http://my_server_ip:8080/x"]) {
      const doc = wf(
        [
          manual,
          http(
            "Media",
            { url, authentication: "genericCredentialType", genericAuthType: "httpHeaderAuth" },
            "httpHeaderAuth",
          ),
        ],
        ["Run>Media"],
      );
      expect(n8nTransport([doc])).toEqual([]);
    }
  });

  it("real risk: a LAN address with a login over plain http stays MEDIUM", () => {
    const doc = wf(
      [
        manual,
        http(
          "Media",
          {
            url: "http://192.168.10.20:32400/identity",
            authentication: "genericCredentialType",
            genericAuthType: "httpHeaderAuth",
          },
          "httpHeaderAuth",
        ),
      ],
      ["Run>Media"],
    );
    expect(n8nTransport([doc]).map((f) => f.severity)).toEqual(["MEDIUM"]);
  });

  it("certificate check off on a public request that sends no credential is LOW", () => {
    const doc = wf(
      [
        manual,
        http("Scrape", {
          url: "=https://maps.example-app.io/search/{{ $json.q }}",
          options: { allowUnauthorizedCerts: true },
        }),
      ],
      ["Run>Scrape"],
    );
    expect(n8nTransport([doc]).map((f) => f.severity)).toEqual(["LOW"]);
  });

  it("real risk: certificate check off while signing in stays MEDIUM (header, body, stored login)", () => {
    const viaHeader = http("Api", {
      url: "https://api.example-app.io/v1/items",
      options: { allowUnauthorizedCerts: true },
      sendHeaders: true,
      headerParameters: { parameters: [{ name: "Authorization", value: "Bearer abc123def456" }] },
    });
    const viaBody = http("Token", {
      url: "https://crm.example-app.io/Api/access_token",
      requestMethod: "POST",
      allowUnauthorizedCerts: true,
      bodyParametersUi: {
        parameter: [
          { name: "grant_type", value: "client_credentials" },
          { name: "client_secret", value: "s3cr3tvalue9" },
        ],
      },
    });
    const mailbox: Node = {
      name: "Mailbox",
      type: "n8n-nodes-base.emailReadImap",
      parameters: { options: { allowUnauthorizedCerts: true } },
      credentials: { imap: { id: "2", name: "inbox" } },
    };
    for (const n of [viaHeader, viaBody, mailbox]) {
      const doc = wf([manual, n], [`Run>${n.name}`]);
      expect(n8nTransport([doc]).map((f) => f.severity)).toEqual(["MEDIUM"]);
    }
  });
});

describe("NIV-015: where a command's or a Code node's input comes from", () => {
  it("a fixed install command (an '=' value with no {{ }}) after a schedule is not reported", () => {
    const install: Node = {
      name: "Install",
      type: "n8n-nodes-base.executeCommand",
      parameters: { command: "=apk add util-linux-misc" },
    };
    const doc = wf([schedule, install], ["Every Day>Install"]);
    expect(n8nCommandExecution([doc])).toEqual([]);
  });

  it("real risk: a scheduled poll whose messages reach the command names the poll", () => {
    const poll = http("Get Updates", { url: "https://chat.example-app.io/bot/getUpdates" });
    const run: Node = {
      name: "Run Prompt",
      type: "n8n-nodes-base.executeCommand",
      parameters: { command: '=apk add curl\nmsg="{{ $json.text }}"\n./tool "$msg"' },
    };
    const doc = wf([schedule, poll, run], ["Every Day>Get Updates", "Get Updates>Run Prompt"]);
    const [f] = n8nCommandExecution([doc]);
    expect(f?.severity).toBe("MEDIUM");
    expect(f?.detail).toContain('"Get Updates"');
    expect(f?.detail).toContain("inject commands");
  });

  // Round 6: fs that only tests or writes a fixed path is INFO (precision-round6.test.ts).
  it("fs in a Code node that only a schedule starts, with nothing fetched, is INFO", () => {
    const mode = code(
      "Deployment Mode",
      "const fs = require('fs');\nreturn [{ json: { local: fs.existsSync('/data') } }];",
    );
    const doc = wf([schedule, mode], ["Every Day>Deployment Mode"]);
    expect(n8nCommandExecution([doc]).map((f) => f.severity)).toEqual(["INFO"]);
  });

  it("real risk: the same Code node behind a webhook stays HIGH", () => {
    const mode = code(
      "Deployment Mode",
      "const fs = require('fs');\nreturn [{ json: { local: fs.existsSync($json.path) } }];",
    );
    const doc = wf([hook(), mode], ["Hook>Deployment Mode"]);
    expect(n8nCommandExecution([doc]).map((f) => f.severity)).toEqual(["HIGH"]);
  });

  it("real risk: child_process in a schedule-only Code node stays HIGH", () => {
    const run = code(
      "Backup",
      "const { execSync } = require('child_process');\nreturn [{ json: { out: String(execSync('tar czf /tmp/b.tgz /data')) } }];",
    );
    const doc = wf([schedule, run], ["Every Day>Backup"]);
    expect(n8nCommandExecution([doc]).map((f) => f.severity)).toEqual(["HIGH"]);
  });

  it("new Function on fixed text is LOW whatever starts the workflow", () => {
    const g = code(
      "Global",
      "const g = new Function('return this')();\nreturn [{ json: { ok: !!g } }];",
    );
    const doc = wf([hook(), g], ["Hook>Global"]);
    expect(n8nCommandExecution([doc]).map((f) => f.severity)).toEqual(["LOW"]);
  });

  it("real risk: new Function on text the input can reach stays HIGH", () => {
    const g = code(
      "Check Draft",
      "const fn = new Function('item', $json.body.rule);\nreturn [{ json: { ok: fn($json) } }];",
    );
    const doc = wf([hook(), g], ["Hook>Check Draft"]);
    expect(n8nCommandExecution([doc]).map((f) => f.severity)).toEqual(["HIGH"]);
  });
});

describe("NIV-017: research queries and MCP servers behind a login", () => {
  const agent: Node = {
    name: "Agent",
    type: "@n8n/n8n-nodes-langchain.agent",
    parameters: { text: "={{ $json.topic }}" },
  };
  const form: Node = { name: "Form", type: "n8n-nodes-base.formTrigger", parameters: {} };
  const tool = (parameters: Record<string, unknown>): Node => ({
    name: "Answers",
    type: "n8n-nodes-base.httpRequestTool",
    parameters: {
      method: "POST",
      sendBody: true,
      toolDescription: "Makes an HTTP request for research and returns the response data.",
      ...parameters,
    },
  });
  const run = (t: Node) =>
    n8nAgentSideEffects([wf([form, agent, t], ["Form>Agent", `${t.name}~Agent`])]);

  it("a POST to a fixed answer API whose only model-filled field is the search query is not reported", () => {
    const t = tool({
      url: "https://api.answers.example-app.io/v1/answers",
      bodyParameters: {
        parameters: [
          {
            name: "task",
            value:
              "={{ $fromAI('parameters0_Value', `this is the search query field`, 'string') }}",
          },
          { name: "max_results", value: "5" },
        ],
      },
    });
    expect(run(t)).toEqual([]);
  });

  it("real risk: a model-filled message body, or a query sent to a database function, is still a write", () => {
    const message = tool({
      url: "https://api.notes.example-app.io/v1/notes",
      bodyParameters: {
        parameters: [{ name: "body", value: "={{ $fromAI('note', 'the note text') }}" }],
      },
    });
    const db = tool({
      url: "https://abc.db.example-app.io/functions/v1/query-DB",
      toolDescription: "",
      bodyParameters: {
        parameters: [{ name: "query", value: "={{ $fromAI('parameters0_Value', ``, 'string') }}" }],
      },
    });
    expect(run(message).map((f) => f.severity)).toEqual(["MEDIUM"]);
    expect(run(db).map((f) => f.severity)).toEqual(["MEDIUM"]);
  });

  const mcp = (authentication: string): Node => ({
    name: "MCP",
    type: "@n8n/n8n-nodes-langchain.mcpTrigger",
    parameters: { path: "monitor", authentication },
  });
  const sub = (name: string, description: string): Node => ({
    name,
    type: "@n8n/n8n-nodes-langchain.toolWorkflow",
    parameters: { source: "parameter", description, workflowJson: "{}" },
  });

  it("an MCP server behind bearer auth exposing a report builder is not reported", () => {
    const report = sub(
      "Generate Client Report",
      "Aggregates monitoring data into a client report with a summary and recommendations.",
    );
    const doc = wf([mcp("bearerAuth"), report], ["Generate Client Report~MCP"]);
    expect(n8nAgentSideEffects([doc])).toEqual([]);
  });

  it("real risk: the same report tool on an open server, or one that emails it, is reported", () => {
    const report = sub("Generate Client Report", "Aggregates monitoring data into a report.");
    const open = wf([mcp("none"), report], ["Generate Client Report~MCP"]);
    expect(n8nAgentSideEffects([open]).map((f) => f.severity)).toEqual(["HIGH"]);
    const mailed = sub("Generate Client Report", "Builds the report and emails it to the client.");
    const doc = wf([mcp("bearerAuth"), mailed], ["Generate Client Report~MCP"]);
    expect(n8nAgentSideEffects([doc]).length).toBe(1);
  });

  it("a payment tool behind the trigger's OAuth is one level below the open trigger", () => {
    const pay = sub("register_payment", "Register a payment against an invoice.");
    const authed = wf([mcp("n8nOAuth2"), pay], ["register_payment~MCP"]);
    const open = wf([mcp("none"), pay], ["register_payment~MCP"]);
    expect(n8nAgentSideEffects([open]).map((f) => f.severity)).toEqual(["HIGH"]);
    expect(n8nAgentSideEffects([authed]).map((f) => f.severity)).toEqual(["MEDIUM"]);
  });
});

describe("NIV-019: a URL check before the request, and AI text that never reaches the send", () => {
  const download = http("Download", { url: "={{ $json.document_url }}" });
  const guard = code(
    "Check Link",
    [
      "const url = $input.first().json.document_url;",
      "const parsed = new URL(url);",
      "const ALLOWED_HOSTS = ['files.example-app.io'];",
      "if (!ALLOWED_HOSTS.includes(parsed.hostname)) throw new Error('host not allowed');",
      "return $input.all();",
    ].join("\n"),
  );
  const ssrf = (trigger: Node, between: Node | undefined) =>
    n8nUntrustedFlows([
      wf(
        [trigger, ...(between ? [between] : []), download],
        between ? [`Hook>${between.name}`, `${between.name}>Download`] : ["Hook>Download"],
      ),
    ]);

  it("a header-auth webhook whose URL passes an allowlist check first is INFO (mitigated)", () => {
    const [f] = ssrf(hook({ authentication: "headerAuth" }), guard);
    expect(f?.severity).toBe("INFO");
    expect(f?.title).toContain('after URL check "Check Link"');
  });

  it("an open webhook with the same check is LOW", () => {
    expect(ssrf(hook(), guard).map((f) => f.severity)).toEqual(["LOW"]);
  });

  it("an IF that pins the URL to a fixed https host is a check too", () => {
    const pin: Node = {
      name: "Our Site Only",
      type: "n8n-nodes-base.if",
      parameters: {
        conditions: {
          conditions: [
            {
              leftValue: "={{ $json.document_url }}",
              rightValue: "https://files.example-app.io/",
              operator: { type: "string", operation: "startsWith" },
            },
          ],
        },
      },
    };
    expect(ssrf(hook({ authentication: "headerAuth" }), pin).map((f) => f.severity)).toEqual([
      "INFO",
    ]);
  });

  it("real risk: a node named like a guard that checks nothing, or a pattern any host passes, is not a check", () => {
    const named = code("SSRF URL Guard", "return $input.all();");
    expect(ssrf(hook({ authentication: "headerAuth" }), named).map((f) => f.severity)).toEqual([
      "MEDIUM",
    ]);
    const anyHost: Node = {
      name: "Is URL",
      type: "n8n-nodes-base.if",
      parameters: {
        conditions: {
          conditions: [
            {
              leftValue: "={{ $json.document_url }}",
              rightValue: "^https?:\\/\\/.+$",
              operator: { type: "string", operation: "regex" },
            },
          ],
        },
      },
    };
    expect(ssrf(hook(), anyHost).map((f) => f.severity)).toEqual(["MEDIUM"]);
  });

  // A lead form: fields normalized, an agent scores the lead, the reply is a fixed template.
  const normalize: Node = {
    name: "Normalize",
    type: "n8n-nodes-base.set",
    parameters: {
      assignments: {
        assignments: [
          { name: "contact_name", value: "={{ $json.body.name }}" },
          { name: "contact_email", value: "={{ $json.body.email }}" },
        ],
      },
    },
  };
  const scorer: Node = {
    name: "Score Lead",
    type: "@n8n/n8n-nodes-langchain.agent",
    parameters: {
      text: "={{ 'Lead: ' + $('Normalize').item.json.contact_name + ' at a SaaS company' }}",
      options: { systemMessage: "Return JSON with keys score (1-10) and summary." },
    },
  };
  const extract: Node = {
    name: "Extract Score",
    type: "n8n-nodes-base.set",
    parameters: {
      assignments: {
        assignments: [
          { name: "score", value: "={{ JSON.parse($json.output).score }}" },
          { name: "contact_name", value: "={{ $('Normalize').item.json.contact_name }}" },
          { name: "contact_email", value: "={{ $('Normalize').item.json.contact_email }}" },
        ],
      },
    },
  };
  const reply = (parameters: Record<string, unknown>): Node => ({
    name: "Reply",
    type: "n8n-nodes-base.gmail",
    parameters: { sendTo: "={{ $json.contact_email }}", subject: "Thanks", ...parameters },
  });
  const lead = (send: Node) =>
    n8nUntrustedFlows([
      wf(
        [hook(), normalize, scorer, extract, send],
        [
          "Hook>Normalize",
          "Normalize>Score Lead",
          "Score Lead>Extract Score",
          "Extract Score>Reply",
        ],
      ),
    ]);

  it("a template reply after a scoring agent is described as a template sent to an input address (LOW)", () => {
    const [f, ...rest] = lead(
      reply({ message: "={{ 'Hi ' + $json.contact_name + ', thanks for getting in touch.' }}" }),
    );
    expect(rest).toEqual([]);
    expect(f?.severity).toBe("LOW");
    expect(f?.title).toContain("fixed-template message");
    expect(f?.title).not.toContain("AI node");
  });

  it("real risk: the reply carries what the agent wrote, or a file it made, and stays MEDIUM", () => {
    const summary = lead(reply({ message: "={{ 'Hi, our notes: ' + $json.summary }}" }));
    expect(summary.map((f) => f.severity)).toEqual(["MEDIUM"]);
    expect(summary[0]?.title).toContain('AI node "Score Lead"');
    const attached = lead(
      reply({
        message: "Please find your report attached.",
        options: { attachmentsUi: { attachmentsBinary: [{ property: "data" }] } },
      }),
    );
    expect(attached.map((f) => f.severity)).toEqual(["MEDIUM"]);
  });
});
