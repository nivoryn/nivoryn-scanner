import { describe, expect, it } from "vitest";
import {
  n8nAgentSideEffects,
  n8nApprovalGaps,
  n8nCommandExecution,
  n8nTransport,
  n8nUnauthenticatedTriggers,
  n8nUntrustedFlows,
} from "../src/rules/n8n";
import { n8nDoc } from "./audit-n8n-helpers";

/**
 * Precision round 3 (blind labels of 250 real findings, 10 Dec 2026): each n8n false-alarm shape
 * both reviewers rejected, written small, next to the real-risk version that must still be reported.
 */

type Node = {
  name: string;
  type: string;
  parameters?: Record<string, unknown>;
  credentials?: Record<string, unknown>;
  disabled?: boolean;
};
/** A workflow from nodes and "a>b" / "a>b@1" main edges, "t~a" for an ai_tool edge. */
function wf(nodes: Node[], edges: string[]) {
  const connections: Record<string, Record<string, { node: string }[][]>> = {};
  for (const e of edges) {
    const tool = e.includes("~");
    const [from, rest] = e.split(tool ? "~" : ">") as [string, string];
    const [to, out] = rest.split("@") as [string, string | undefined];
    const outputs = ((connections[from] ??= {})[tool ? "ai_tool" : "main"] ??= []);
    const i = out === undefined ? 0 : Number(out);
    while (outputs.length <= i) outputs.push([]);
    outputs[i]!.push({ node: to });
  }
  return n8nDoc(JSON.stringify({ name: "w", nodes, connections }));
}

const manual: Node = { name: "Run", type: "n8n-nodes-base.manualTrigger" };
const hook: Node = { name: "Hook", type: "n8n-nodes-base.webhook", parameters: { path: "x" } };
const agent: Node = {
  name: "Agent",
  type: "@n8n/n8n-nodes-langchain.agent",
  parameters: { text: "={{ $json.chatInput }}" },
};
const chat: Node = {
  name: "Chat",
  type: "@n8n/n8n-nodes-langchain.chatTrigger",
  parameters: {},
};
const code = (name: string, jsCode: string): Node => ({
  name,
  type: "n8n-nodes-base.code",
  parameters: { jsCode },
});
const exec = (command: string): Node => ({
  name: "Cleanup",
  type: "n8n-nodes-base.executeCommand",
  parameters: { command },
});
const titles = (findings: { title: string }[]) => findings.map((f) => f.title);

describe("NIV-015: a command fed only by the workflow's own settings", () => {
  const init = code(
    "Init",
    "return [{ json: { root: $env.PROJECTS_DIR, temp: '/tmp/restore' } }];",
  );
  const cleanup = exec("=rm -rf {{ $('Init').first().json.root }}/{{ $json.temp }}");

  it("a cleanup started by hand from settings in a Code node is not reported", () => {
    const doc = wf([manual, init, cleanup], ["Run>Init", "Init>Cleanup"]);
    expect(n8nCommandExecution([doc])).toEqual([]);
  });

  it("real risk: the same command after a download is still reported", () => {
    const fetch: Node = {
      name: "Fetch",
      type: "n8n-nodes-base.httpRequest",
      parameters: { url: "https://files.example.test/list" },
    };
    const doc = wf([manual, fetch, init, cleanup], ["Run>Fetch", "Fetch>Init", "Init>Cleanup"]);
    expect(n8nCommandExecution([doc]).map((f) => f.severity)).toEqual(["MEDIUM"]);
  });

  it("real risk: a Code node on the way that fetches counts as outside data", () => {
    const get = code(
      "Init",
      "const r = await this.helpers.httpRequest({ url: 'https://x.test' }); return [{ json: r }];",
    );
    const doc = wf([manual, get, cleanup], ["Run>Init", "Init>Cleanup"]);
    expect(n8nCommandExecution([doc])).toHaveLength(1);
  });

  it("real risk: a scheduled export of n8n's credentials is still reported", () => {
    const backup = exec("=n8n export:credentials --all --output={{ $('Init').first().json.temp }}");
    const doc = wf([manual, init, backup], ["Run>Init", "Init>Cleanup"]);
    expect(n8nCommandExecution([doc])).toHaveLength(1);
  });

  it("real risk: a command a webhook's body reaches through a Set node stays HIGH", () => {
    const build: Node = {
      name: "Build",
      type: "n8n-nodes-base.set",
      parameters: {
        assignments: {
          assignments: [
            { name: "sh", value: "=docker restart {{ $('Hook').item.json.body.domain }}" },
          ],
        },
      },
    };
    const ssh: Node = {
      name: "SSH",
      type: "n8n-nodes-base.ssh",
      parameters: { command: "={{ $json.sh }}" },
    };
    const doc = wf([hook, build, ssh], ["Hook>Build", "Build>SSH"]);
    expect(n8nCommandExecution([doc]).map((f) => f.severity)).toEqual(["HIGH"]);
  });
});

describe("NIV-016: public forms whose effects are the form's own job", () => {
  const forms = (doc: ReturnType<typeof wf>) =>
    n8nUnauthenticatedTriggers([doc]).filter((f) => f.title.includes("form trigger"));
  const form = (fields: { fieldLabel: string; fieldType?: string }[]): Node => ({
    name: "Form",
    type: "n8n-nodes-base.formTrigger",
    parameters: { formFields: { values: fields } },
  });
  const sms = (to: string): Node => ({
    name: "SMS",
    type: "n8n-nodes-base.twilio",
    parameters: {
      to,
      from: "+15550000",
      message: "=Hi {{ $json['Full Name'] }}, you are registered.",
    },
  });
  const model: Node = {
    name: "Rank deals",
    type: "@n8n/n8n-nodes-langchain.openAi",
    parameters: {},
    credentials: { openAiApi: { id: "1" } },
  };
  const show: Node = {
    name: "Show",
    type: "n8n-nodes-base.form",
    parameters: { operation: "completion" },
  };

  it("a confirmation SMS to the phone number the filler gave is not reported", () => {
    const f = form([{ fieldLabel: "Full Name" }, { fieldLabel: "Phone Number" }]);
    const doc = wf([f, sms("={{ $json['Phone Number'] }}")], ["Form>SMS"]);
    expect(forms(doc)).toEqual([]);
  });

  it("real risk: texting numbers the flow found, not the filler's, still counts", () => {
    const f = form([{ fieldLabel: "Full Name" }, { fieldLabel: "Phone Number" }]);
    const leads: Node = {
      name: "Leads",
      type: "n8n-nodes-base.httpRequest",
      parameters: { url: "https://leads.example.test/search" },
    };
    const doc = wf([f, leads, sms("={{ $json.leadPhone }}")], ["Form>Leads", "Leads>SMS"]);
    expect(forms(doc)).toHaveLength(1);
  });

  it("real risk: a dropdown named for email is not the filler's address", () => {
    const f = form([
      { fieldLabel: "Business Type" },
      { fieldLabel: "Email Style", fieldType: "dropdown" },
    ]);
    const doc = wf([f, sms("={{ $json['Phone'] }}")], ["Form>SMS"]);
    expect(forms(doc)).toHaveLength(1);
  });

  it("a confirmation to the number a Code node copied from the form is not reported", () => {
    const f = form([{ fieldLabel: "Full Name" }, { fieldLabel: "Phone Number" }]);
    const copy = code(
      "Prepare",
      "const d = $('Form').first().json; return [{ json: { phone: d['Phone Number'] } }];",
    );
    const check: Node = { name: "Check", type: "n8n-nodes-base.if", parameters: {} };
    const doc = wf(
      [f, check, copy, sms("={{ $('Prepare').item.json.phone }}")],
      ["Form>Check", "Check>Prepare", "Prepare>SMS"],
    );
    expect(forms(doc)).toEqual([]);
  });

  it("real risk: a form that asks for someone else's number still relays to strangers", () => {
    const f = form([{ fieldLabel: "Your name" }, { fieldLabel: "Friend's phone" }]);
    const doc = wf([f, sms('={{ $json["Friend\'s phone"] }}')], ["Form>SMS"]);
    expect(forms(doc)).toHaveLength(1);
  });

  it("real risk: a copy of the filler's message to the address they typed is a relay", () => {
    const f = form([
      { fieldLabel: "Name" },
      { fieldLabel: "Email", fieldType: "email" },
      { fieldLabel: "Your message", fieldType: "textarea" },
    ]);
    const copy: Node = {
      name: "Copy",
      type: "n8n-nodes-base.gmail",
      parameters: {
        sendTo: "={{ $json.Email }}",
        message: "=You wrote: {{ $json['Your message'] }}",
      },
    };
    expect(forms(wf([f, copy], ["Form>Copy"]))).toHaveLength(1);
  });

  it("real risk: a model's email written from the filler's free text to their address is reported", () => {
    const f = form([
      { fieldLabel: "Name" },
      { fieldLabel: "Email", fieldType: "email" },
      { fieldLabel: "Anything else", fieldType: "textarea" },
    ]);
    const writer: Node = {
      name: "Writer",
      type: "@n8n/n8n-nodes-langchain.agent",
      parameters: { text: "={{ $json['Anything else'] }}" },
    };
    const mail: Node = {
      name: "Mail",
      type: "n8n-nodes-base.gmail",
      parameters: { sendTo: "={{ $('Form').item.json.Email }}", message: "={{ $json.output }}" },
    };
    expect(forms(wf([f, writer, mail], ["Form>Writer", "Writer>Mail"]))).toHaveLength(1);
  });

  it("a dropdown-only form that runs a model and shows the result is not reported", () => {
    const f = form([
      { fieldLabel: "Category", fieldType: "dropdown" },
      { fieldLabel: "Email", fieldType: "email" },
    ]);
    const doc = wf([f, model, show], ["Form>Rank deals", "Rank deals>Show"]);
    expect(forms(doc)).toEqual([]);
  });

  it("real risk: a free-text form that runs a model and shows the result is still reported", () => {
    const f = form([{ fieldLabel: "Paste your resume", fieldType: "textarea" }]);
    const doc = wf([f, model, show], ["Form>Rank deals", "Rank deals>Show"]);
    expect(forms(doc)).toHaveLength(1);
  });
});

describe("NIV-017: tools that only read, drafts, fixed recipients", () => {
  const side = (tool: Node, host: Node = agent, trigger: Node = chat) =>
    n8nAgentSideEffects([
      wf([trigger, host, tool], [`${trigger.name}>${host.name}`, `${tool.name}~${host.name}`]),
    ]);

  it("a sub-workflow tool named for an analyst role is not reported", () => {
    const tool: Node = {
      name: "Market Data Analyst Tool",
      type: "@n8n/n8n-nodes-langchain.toolWorkflow",
      parameters: {
        name: "Market_Data_Analyst",
        workflowId: { __rl: true, value: "abc", mode: "list" },
      },
    };
    expect(side(tool)).toEqual([]);
  });

  it("real risk: a sub-workflow tool named for what it does is still reported", () => {
    const tool: Node = {
      name: "Order Placer Tool",
      type: "@n8n/n8n-nodes-langchain.toolWorkflow",
      parameters: { name: "Place_Order", workflowId: { __rl: true, value: "abc", mode: "list" } },
    };
    expect(side(tool)).toHaveLength(1);
  });

  const mcp: Node = {
    name: "MCP",
    type: "@n8n/n8n-nodes-langchain.mcpTrigger",
    parameters: { path: "m" },
  };
  const mcpTools = (tool: Node) => n8nAgentSideEffects([wf([mcp, tool], [`${tool.name}~MCP`])]);

  it("a Clearbit autocomplete or enrichment lookup is not a write", () => {
    const auto: Node = {
      name: "Autocomplete",
      type: "n8n-nodes-base.clearbitTool",
      parameters: { operation: "autocomplete", name: "={{ $fromAI('Name') }}" },
      credentials: { clearbitApi: { id: "1" } },
    };
    const enrich: Node = {
      name: "Enrich",
      type: "n8n-nodes-base.clearbitTool",
      parameters: { domain: "={{ $fromAI('Domain') }}" },
      credentials: { clearbitApi: { id: "1" } },
    };
    expect(mcpTools(auto)).toEqual([]);
    expect(mcpTools(enrich)).toEqual([]);
  });

  it("real risk: a write tool on the same MCP trigger is still reported", () => {
    const sheet: Node = {
      name: "Add row",
      type: "n8n-nodes-base.googleSheetsTool",
      parameters: { operation: "append" },
    };
    expect(mcpTools(sheet).map((f) => f.severity)).toEqual(["HIGH"]);
  });

  const gmail = (name: string, parameters: Record<string, unknown>): Node => ({
    name,
    type: "n8n-nodes-base.gmailTool",
    parameters,
  });

  it("a Gmail tool that only creates a draft is not reported", () => {
    const draft = gmail("Draft", {
      resource: "draft",
      message: "={{ $fromAI('Message') }}",
      options: { sendTo: "={{ $fromAI('To') }}" },
    });
    expect(side(draft)).toEqual([]);
  });

  it("real risk: a Gmail tool that deletes drafts or sends is still reported", () => {
    const del = gmail("Delete draft", { resource: "draft", operation: "delete" });
    expect(side(del).map((f) => f.severity)).toEqual(["HIGH"]);
    const send = gmail("Send", {
      sendTo: "={{ $fromAI('To') }}",
      message: "={{ $fromAI('Message') }}",
    });
    expect(side(send).map((f) => f.severity)).toEqual(["HIGH"]);
  });

  it("a Gmail send tool fixed to one internal address is LOW", () => {
    const send = gmail("Notify support", {
      sendTo: "support@acme.example",
      subject: "NEW SUPPORT REQUEST",
      message: "={{ $fromAI('Message') }}",
    });
    expect(side(send).map((f) => f.severity)).toEqual(["LOW"]);
  });

  it("a date formatting tool does not write", () => {
    const date: Node = {
      name: "Day name",
      type: "n8n-nodes-base.dateTimeTool",
      parameters: { operation: "formatDate", date: "={{ $fromAI('Date') }}" },
    };
    expect(side(date)).toEqual([]);
  });
});

describe("NIV-018: the outcome notice after Approve and Decline", () => {
  const telegramTrigger: Node = { name: "Receipt in", type: "n8n-nodes-base.telegramTrigger" };
  const ask: Node = {
    name: "Ask manager",
    type: "n8n-nodes-base.telegram",
    parameters: {
      operation: "sendAndWait",
      chatId: "123456",
      message: "Approve?",
      responseType: "approval",
      approvalOptions: { values: { approvalType: "double" } },
    },
  };
  const ifApproved: Node = {
    name: "Approved?",
    type: "n8n-nodes-base.if",
    parameters: {
      conditions: {
        conditions: [
          {
            leftValue: "={{ $json.data.approved }}",
            rightValue: "",
            operator: { type: "boolean", operation: "true", singleValue: true },
          },
        ],
      },
    },
  };
  const mark = (name: string, status: string): Node => ({
    name,
    type: "n8n-nodes-base.set",
    parameters: { assignments: { assignments: [{ name: "Status", value: status }] } },
  });
  const merge: Node = { name: "Outcome", type: "n8n-nodes-base.noOp" };
  const route = [
    "Receipt in>Ask manager",
    "Ask manager>Approved?",
    "Approved?>Approved",
    "Approved?>Rejected@1",
    "Approved>Outcome",
    "Rejected>Outcome",
  ];
  const nodes = [
    telegramTrigger,
    ask,
    ifApproved,
    mark("Approved", "Approved"),
    mark("Rejected", "Rejected"),
    merge,
  ];

  it("telling the requester the decision in their chat is not a gap", () => {
    const inform: Node = {
      name: "Inform employee",
      type: "n8n-nodes-base.telegram",
      parameters: {
        chatId: "={{ $json.chatId }}",
        text: "={{ $json.Status }}: your expense claim",
      },
    };
    const doc = wf([...nodes, inform], [...route, "Outcome>Inform employee"]);
    expect(n8nApprovalGaps([doc])).toEqual([]);
  });

  it("a status post to a fixed team channel is not a gap", () => {
    const post: Node = {
      name: "Post status",
      type: "n8n-nodes-base.slack",
      parameters: {
        select: "channel",
        channelId: { __rl: true, value: "#case-tracking", mode: "name" },
        text: "=Case {{ $json.case }}: status={{ $json.Status }}",
      },
    };
    const doc = wf([...nodes, post], [...route, "Outcome>Post status"]);
    expect(n8nApprovalGaps([doc])).toEqual([]);
  });

  it("real risk: paying out after both branches is still reported", () => {
    const pay: Node = {
      name: "Pay out",
      type: "n8n-nodes-base.stripe",
      parameters: { resource: "charge", operation: "create", amount: "={{ $json.amount }}" },
    };
    const doc = wf([...nodes, pay], [...route, "Outcome>Pay out"]);
    expect(titles(n8nApprovalGaps([doc]))).toEqual([
      '"Pay out" runs after both Approve and Decline of "Ask manager"',
    ]);
  });

  it("real risk: an email of the status to a third party is still an action", () => {
    const mail: Node = {
      name: "Mail vendor",
      type: "n8n-nodes-base.gmail",
      parameters: { sendTo: "={{ $json.vendorEmail }}", message: "=Order {{ $json.Status }}" },
    };
    const doc = wf([...nodes, mail], [...route, "Outcome>Mail vendor"]);
    expect(n8nApprovalGaps([doc])).toHaveLength(1);
  });

  it("an action after a later check of the decision is gated by that check", () => {
    const verify: Node = {
      name: "Verify status",
      type: "n8n-nodes-base.if",
      parameters: {
        conditions: {
          conditions: [
            {
              leftValue: "={{ $json.Status }}",
              rightValue: "Approved",
              operator: { type: "string", operation: "equals" },
            },
          ],
        },
      },
    };
    const toFinance: Node = {
      name: "Send to finance",
      type: "n8n-nodes-base.telegram",
      parameters: { operation: "sendPhoto", chatId: "987654", file: "={{ $json.fileId }}" },
    };
    const doc = wf(
      [...nodes, verify, toFinance],
      [...route, "Outcome>Verify status", "Verify status>Send to finance"],
    );
    expect(n8nApprovalGaps([doc])).toEqual([]);
    // Without the check the same send runs after Decline.
    const open = wf([...nodes, toFinance], [...route, "Outcome>Send to finance"]);
    expect(n8nApprovalGaps([open])).toHaveLength(1);
  });
});

describe("NIV-019: hosts from the deployer's own settings", () => {
  const http = (url: string): Node => ({
    name: "Call",
    type: "n8n-nodes-base.httpRequest",
    parameters: { url },
  });
  const flows = (doc: ReturnType<typeof wf>) =>
    n8nUntrustedFlows([doc]).filter((f) => f.title.startsWith("HTTP Request"));

  it("a host from an instance variable with only an id from the input is not reported", () => {
    const doc = wf(
      [hook, http("={{ $vars.API_BASE }}/api/v4/matters/{{ $json.body.id }}.json")],
      ["Hook>Call"],
    );
    expect(flows(doc)).toEqual([]);
  });

  it("real risk: a host from the request body is still reported", () => {
    const doc = wf([hook, http("={{ $json.body.callback }}/notify")], ["Hook>Call"]);
    expect(flows(doc)).toHaveLength(1);
    const glued = wf(
      [hook, http("=https://{{ $json.body.host }}/x/{{ $vars.TOKEN }}")],
      ["Hook>Call"],
    );
    expect(flows(glued)).toHaveLength(1);
  });

  it("$json.urls.fraud from a Code node's CONFIG of endpoints is not reported", () => {
    const cfg = code(
      "Validate",
      "const CONFIG = { fraudUrl: 'https://fraud.acme.example/check' };\nconst body = $json.body;\nreturn [{ json: { request: body, urls: { fraud: CONFIG.fraudUrl } } }];",
    );
    const wait: Node = { name: "Wait", type: "n8n-nodes-base.wait", parameters: {} };
    const doc = wf(
      [hook, cfg, wait, http("={{ $json.urls.fraud }}")],
      ["Hook>Validate", "Validate>Wait", "Wait>Call"],
    );
    expect(flows(doc)).toEqual([]);
  });

  it("$json.url from a list built only from a config node is not reported", () => {
    const cfg = code(
      "Config",
      "return [{ json: { registry: { a: { mcpUrl: 'https://peer.acme.example/mcp' } } } }];",
    );
    const probes = code(
      "Probes",
      "const c = $('Config').first().json;\nreturn Object.values(c.registry).map((o) => ({ json: { url: o.mcpUrl } }));",
    );
    const doc = wf(
      [hook, cfg, probes, http("={{ $json.url }}")],
      ["Hook>Config", "Config>Probes", "Probes>Call"],
    );
    expect(flows(doc)).toEqual([]);
  });

  it("real risk: a Code node that passes the caller's url on is still reported", () => {
    const pass = code(
      "Prepare",
      "const b = $json.body;\nreturn [{ json: { url: b.url || 'https://default.acme.example' } }];",
    );
    const doc = wf([hook, pass, http("={{ $json.url }}")], ["Hook>Prepare", "Prepare>Call"]);
    expect(flows(doc)).toHaveLength(1);
    const noLiteral = code("Prepare", "return [{ json: { url: $json.body.target } }];");
    expect(
      flows(wf([hook, noLiteral, http("={{ $json.url }}")], ["Hook>Prepare", "Prepare>Call"])),
    ).toHaveLength(1);
  });

  it("$json.url from a Set node with a fixed value is not reported; one from the body is", () => {
    const set = (value: string): Node => ({
      name: "Settings",
      type: "n8n-nodes-base.set",
      parameters: { assignments: { assignments: [{ name: "url", value }] } },
    });
    const fixed = wf(
      [hook, set("https://api.acme.example/v1"), http("={{ $json.url }}")],
      ["Hook>Settings", "Settings>Call"],
    );
    expect(flows(fixed)).toEqual([]);
    const fromBody = wf(
      [hook, set("={{ $json.body.url }}"), http("={{ $json.url }}")],
      ["Hook>Settings", "Settings>Call"],
    );
    expect(flows(fromBody)).toHaveLength(1);
  });
});

describe("NIV-012: template stand-ins and a moot certificate flag", () => {
  const node = (url: string, key: string): Node => ({
    name: "Call",
    type: "n8n-nodes-base.httpRequest",
    parameters: {
      url,
      sendHeaders: true,
      headerParameters: { parameters: [{ name: "X-API-Key", value: key }] },
      options: { allowUnauthorizedCerts: true },
    },
  });
  const severities = (n: Node) =>
    n8nTransport([wf([manual, n], ["Run>Call"])]).map((f) => `${f.severity} ${f.title}`);

  it("a placeholder key over plain http is not a credential, and the cert flag is moot", () => {
    // Round 7: no TLS connection is made to a plain http:// URL, so the flag gets no finding.
    expect(severities(node("http://api.scan-tools.org/v1/scan", "your-api-key"))).toEqual([
      'MEDIUM n8n node "Call" calls a remote endpoint over unencrypted HTTP',
    ]);
  });

  it("real risk: a real key over plain http is HIGH; over https with the flag and a stand-in key it is LOW (round 4: no credential sent)", () => {
    expect(severities(node("http://api.scan-tools.org/v1/scan", "sk_live_51Habc"))[0]).toMatch(
      /^HIGH /,
    );
    expect(severities(node("https://api.scan-tools.org/v1/scan", "your-api-key"))).toEqual([
      'LOW n8n node "Call" disables TLS certificate verification',
    ]);
  });
});
