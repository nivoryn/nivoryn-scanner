import { describe, expect, it } from "vitest";
import {
  n8nAgentSideEffects,
  n8nApprovalGaps,
  n8nCommandExecution,
  n8nSecrets,
  n8nUntrustedFlows,
} from "../src/rules/n8n";
import { n8nDoc } from "./audit-n8n-helpers";

/**
 * Precision round 1 (blind labels of 250 real findings, 10 Dec 2026): each false-alarm shape the
 * reviewers agreed on, written small, next to the real-risk version that must still be reported.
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

const schedule: Node = { name: "Every day", type: "n8n-nodes-base.scheduleTrigger" };
const manual: Node = { name: "Run", type: "n8n-nodes-base.manualTrigger" };
const hook: Node = { name: "Hook", type: "n8n-nodes-base.webhook", parameters: { path: "x" } };
const form: Node = { name: "Form", type: "n8n-nodes-base.formTrigger", parameters: {} };
const tgTrigger: Node = {
  name: "Telegram Trigger",
  type: "n8n-nodes-base.telegramTrigger",
  credentials: { telegramApi: { id: "1" } },
};
const ssh = (command: string, extra: Record<string, unknown> = {}): Node => ({
  name: "Shell",
  type: "n8n-nodes-base.ssh",
  parameters: { command, ...extra },
  credentials: { sshPassword: { id: "1" } },
});
const exec = (command: string): Node => ({
  name: "Shell",
  type: "n8n-nodes-base.executeCommand",
  parameters: { command },
});
const config = (fields: Record<string, string>): Node => ({
  name: "Config",
  type: "n8n-nodes-base.set",
  parameters: {
    assignments: {
      assignments: Object.entries(fields).map(([name, value]) => ({ name, value, type: "string" })),
    },
  },
});
const agent: Node = {
  name: "Agent",
  type: "@n8n/n8n-nodes-langchain.agent",
  parameters: { text: "={{ $json.chatInput }}" },
};
const titles = (findings: { title: string }[]) => findings.map((f) => f.title);

describe("NIV-015: n8n export:credentials --decrypted is reported for what it does", () => {
  it("a scheduled credential backup with --decrypted is HIGH, named as a plaintext export", () => {
    const doc = wf(
      [schedule, exec("n8n export:credentials --all --decrypted --output=/backup/creds.json")],
      ["Every day>Shell"],
    );
    const f = n8nCommandExecution([doc]);
    expect(f).toHaveLength(1);
    expect(f[0]!.severity).toBe("HIGH");
    expect(f[0]!.title).toBe(
      'n8n Execute Command node "Shell" exports every n8n credential decrypted, in plain text',
    );
  });

  it("flags in another order, over SSH, are found too", () => {
    const doc = wf(
      [manual, ssh("cd /data && n8n export:credentials --decrypted --all --output=c.json")],
      ["Run>Shell"],
    );
    expect(titles(n8nCommandExecution([doc]))[0]).toContain("exports every n8n credential");
  });

  it("negative: an encrypted export (no --decrypted in that command) is not a plaintext export", () => {
    const doc = wf(
      [
        schedule,
        exec("n8n export:credentials --all --output=/backup/creds.json; echo --decrypted"),
      ],
      ["Every day>Shell"],
    );
    expect(titles(n8nCommandExecution([doc])).some((t) => t.includes("exports every"))).toBe(false);
  });
});

describe("NIV-017: tools that only read are not send/write/execute tools", () => {
  const run = (tool: Node, start: Node = hook) =>
    titles(
      n8nAgentSideEffects([
        wf([start, agent, tool], [`${start.name}>Agent`, `${tool.name}~Agent`]),
      ]),
    );

  it("search-service community tools (Tavily, Brave, SerpApi) only search", () => {
    for (const type of [
      "@tavily/n8n-nodes-tavily.tavilyTool",
      "n8n-nodes-brave-search.braveSearchTool",
      "n8n-nodes-serpapi.serpApiTool",
    ])
      expect(run({ name: "Search", type, parameters: { query: "={{ $fromAI('q') }}" } })).toEqual(
        [],
      );
  });

  it("real risk: another community tool is still reported as unclassified", () => {
    expect(
      run({ name: "Post", type: "n8n-nodes-blotato.blotatoTool", parameters: {} }),
    ).toHaveLength(1);
  });

  it("a POST tool the author describes as a lookup is a query", () => {
    const tool: Node = {
      name: "Weather",
      type: "n8n-nodes-base.httpRequestTool",
      parameters: {
        url: "https://weather.example.test",
        method: "POST",
        toolDescription: "Get weather information for any location and forecasts",
      },
    };
    expect(run(tool)).toEqual([]);
  });

  it("real risk: a POST tool described as creating something, or not described, still writes", () => {
    const base = { url: "https://tickets.example.test/api", method: "POST" };
    for (const parameters of [
      { ...base, toolDescription: "Create a support ticket for the customer" },
      { ...base, toolDescription: "Get the user, then update their plan" },
      base,
    ])
      expect(run({ name: "Api", type: "n8n-nodes-base.httpRequestTool", parameters })).toHaveLength(
        1,
      );
  });

  it("a POST to a model's chat/completions endpoint only reads", () => {
    const tool: Node = {
      name: "Research",
      type: "n8n-nodes-base.httpRequestTool",
      parameters: { url: "https://api.perplexity.ai/chat/completions", method: "POST" },
    };
    expect(run(tool)).toEqual([]);
  });

  it("an MCP client pinned to read tools named with plural nouns reads", () => {
    const mcp = (includeTools: string[]): Node => ({
      name: "Slack",
      type: "@n8n/n8n-nodes-langchain.mcpClientTool",
      parameters: { include: "selected", includeTools },
    });
    expect(
      run(mcp(["conversations_history", "conversations_replies", "users_search", "channels_list"])),
    ).toEqual([]);
    // Real risk: a pinned tool that posts, or one with an unknown name, is still reported.
    expect(run(mcp(["conversations_history", "chat_post_message"]))).toHaveLength(1);
    expect(run(mcp(["conversations_history", "slack_magic"]))).toHaveLength(1);
    expect(run(mcp(["deletes"]))).toHaveLength(1);
  });
});

describe("NIV-017: a chatbot's reply tool that answers in the chat the message came from", () => {
  const telegram = (chatId: string): Node => ({
    name: "Reply",
    type: "n8n-nodes-base.telegramTool",
    parameters: { chatId, text: "={{ $fromAI('text') }}" },
    credentials: { telegramApi: { id: "1" } },
  });
  const gmail = (parameters: Record<string, unknown>): Node => ({
    name: "Mail",
    type: "n8n-nodes-base.gmailTool",
    parameters: { operation: "send", message: "={{ $fromAI('m') }}", ...parameters },
    credentials: { gmailOAuth2: { id: "1" } },
  });
  const run = (start: Node, tool: Node, extra: Node[] = []) =>
    n8nAgentSideEffects([
      wf([start, ...extra, agent, tool], [`${start.name}>Agent`, `${tool.name}~Agent`]),
    ]);

  it("a Telegram reply to the chat the message came from is not reported", () => {
    expect(
      run(tgTrigger, telegram("={{ $('Telegram Trigger').item.json.message.chat.id }}")),
    ).toEqual([]);
    // Through a settings node that copies the sender's id (the shape of the labelled item).
    const cfg = config({ user: "={{ $('Telegram Trigger').item.json.message.from.id }}" });
    expect(run(tgTrigger, telegram("={{ $('Config').item.json.user }}"), [cfg])).toEqual([]);
  });

  it("real risk: the model picks the chat", () => {
    expect(run(tgTrigger, telegram("={{ $fromAI('chat') }}"))).toHaveLength(1);
  });

  it("real risk: a fixed group, channel or address is a message to others", () => {
    expect(run(tgTrigger, telegram("-100123456"))).toHaveLength(1);
    expect(run(hook, gmail({ sendTo: "ops@acme.example" }))).toHaveLength(1);
  });

  it("real risk: an anonymous webhook writes the chat id, a form writes the address", () => {
    expect(run(hook, telegram("={{ $json.body.chatId }}"))).toHaveLength(1);
    const both = wf(
      [tgTrigger, hook, agent, telegram("={{ $json.message.chat.id }}")],
      ["Telegram Trigger>Agent", "Hook>Agent", "Reply~Agent"],
    );
    expect(n8nAgentSideEffects([both])).toHaveLength(1);
    expect(run(form, gmail({ sendTo: "={{ $json.Email }}" }))).toHaveLength(1);
  });

  it("real risk: a reply to an incoming email goes to whoever sent it", () => {
    const mailTrigger: Node = { name: "Inbox", type: "n8n-nodes-base.gmailTrigger" };
    expect(
      run(mailTrigger, gmail({ operation: "reply", messageId: "={{ $json.id }}" })),
    ).toHaveLength(1);
  });
});

describe("NIV-018: an approval wired to nothing beside approvals that run", () => {
  const ask = (name: string): Node => ({
    name,
    type: "n8n-nodes-base.slack",
    parameters: {
      operation: "sendAndWait",
      message: "ok?",
      approvalOptions: { values: { approvalType: "double" } },
    },
  });
  const ok: Node = {
    name: "Approved?",
    type: "n8n-nodes-base.if",
    parameters: {
      conditions: {
        conditions: [
          {
            leftValue: "={{ $json.data.approved }}",
            operator: { type: "boolean", operation: "true", singleValue: true },
          },
        ],
      },
    },
  };
  const send: Node = { name: "Publish", type: "n8n-nodes-base.slack", parameters: { text: "x" } };

  it("a leftover copy of a working approval is not reported as never reached", () => {
    const doc = wf(
      [hook, ask("Ask"), ok, send, ask("Ask copy")],
      ["Hook>Ask", "Ask>Approved?", "Approved?>Publish"],
    );
    expect(titles(n8nApprovalGaps([doc])).filter((t) => t.includes("never reached"))).toEqual([]);
  });

  it("real risk: the only approval sits unwired while the workflow publishes", () => {
    const doc = wf([hook, send, ask("Ask copy")], ["Hook>Publish"]);
    expect(titles(n8nApprovalGaps([doc]))).toContain(
      'Approval "Ask copy" is never reached from a trigger',
    );
  });

  it("a disabled approval whose check is disabled too says so", () => {
    const doc = wf(
      [hook, { ...ask("Ask"), disabled: true }, { ...ok, disabled: true }, send],
      ["Hook>Ask", "Ask>Approved?", "Approved?>Publish"],
    );
    const f = n8nApprovalGaps([doc]).find((x) => x.title.includes("is disabled"));
    expect(f?.detail).toContain('"Approved?") is disabled too');
  });
});

describe("NIV-019: recipients fixed in a settings node are not set at run time", () => {
  const ai: Node = { name: "Write", type: "@n8n/n8n-nodes-langchain.agent", parameters: {} };
  const sendGrid = (toEmail: string): Node => ({
    name: "Send",
    type: "n8n-nodes-base.sendGrid",
    parameters: { resource: "mail", toEmail, contentValue: "={{ $json.output }}" },
  });
  const run = (cfg: Node, to: string) =>
    n8nUntrustedFlows([
      wf([form, cfg, ai, sendGrid(to)], ["Form>Config", "Config>Write", "Write>Send"]),
    ]);

  it("a subscriber list typed into a Set node is the deployer's own setting", () => {
    expect(
      run(
        config({ list: "a@acme.example,b@acme.example" }),
        "={{ $('Config').first().json.list }}",
      ),
    ).toEqual([]);
  });

  it("real risk: a Set field filled from the form, or the form field itself, is still run data", () => {
    expect(
      run(config({ list: "={{ $json.email }}" }), "={{ $('Config').first().json.list }}"),
    ).toHaveLength(1);
    expect(run(config({ list: "x" }), "={{ $('Form').item.json.email }}")).toHaveLength(1);
    // A field the Set node does not set comes from its input.
    expect(run(config({ list: "x" }), "={{ $('Config').first().json.email }}")).toHaveLength(1);
  });
});

describe("NIV-011 (n8n): identifiers and JWT look-alikes are not credentials", () => {
  const b64 = (o: unknown) => Buffer.from(JSON.stringify(o)).toString("base64url");
  const token = (header: unknown) =>
    `${b64(header)}.${b64({ sub: "abcdefgh12" })}.c2lnbmF0dXJlLXBhcnQ`;
  const node = (parameters: Record<string, unknown>): Node => ({
    name: "N",
    type: "n8n-nodes-base.set",
    parameters,
  });
  const run = (parameters: Record<string, unknown>) => n8nSecrets([wf([node(parameters)], [])]);

  it("a UUID session id is not reported", () => {
    expect(run({ sessionId: "3f2b8c1e-9a4d-4e6f-8b2a-1c3d5e7f9a0b" })).toEqual([]);
  });

  it("real risk: a UUID under a key name, and a generated session token, are still reported", () => {
    expect(run({ apiKey: "3f2b8c1e-9a4d-4e6f-8b2a-1c3d5e7f9a0b" })).toHaveLength(1);
    expect(run({ sessionId: "s3cr3tA9x7Qm2Lp4Zk8Rt6Vw" })).toHaveLength(1);
  });

  it("a JWT-shaped URL parameter whose header names no algorithm is not reported", () => {
    expect(run({ url: `https://shop.example.test/dp/B0?dib=${token({ v: "1" })}&qid=1` })).toEqual(
      [],
    );
  });

  it("real risk: a signed JWT in a URL, or the look-alike under a secret name, is still reported", () => {
    expect(
      run({ url: `https://api.example.test/x?t=${token({ alg: "HS256", typ: "JWT" })}` }).length,
    ).toBeGreaterThan(0);
    expect(run({ token: token({ v: "1" }) })).toHaveLength(1);
  });
});

describe("NIV-015: a fixed command started only by a person or a clock is the workflow's own job", () => {
  it("a scheduled SSH step with a fixed command is not reported", () => {
    const doc = wf([schedule, ssh("sudo docker compose pull")], ["Every day>Shell"]);
    expect(n8nCommandExecution([doc])).toEqual([]);
  });

  it("a fixed command whose directory comes from a settings node is not reported", () => {
    const doc = wf(
      [
        manual,
        config({ dir: "/srv/app" }),
        ssh("git pull", { cwd: "={{ $('Config').first().json.dir }}" }),
      ],
      ["Run>Config", "Config>Shell"],
    );
    expect(n8nCommandExecution([doc])).toEqual([]);
  });

  it("the same fixed command behind a webhook is not reported either (round 2)", () => {
    const doc = wf([hook, ssh("sudo docker compose pull")], ["Hook>Shell"]);
    expect(n8nCommandExecution([doc])).toEqual([]);
  });

  it("real risk: a command behind a webhook that takes the request body is reported HIGH", () => {
    const doc = wf([hook, ssh("=git checkout {{ $json.body.branch }}")], ["Hook>Shell"]);
    expect(n8nCommandExecution([doc]).map((f) => f.severity)).toEqual(["HIGH"]);
  });

  it("real risk: a scheduled command built from fetched data is still reported", () => {
    const fetch: Node = {
      name: "Fetch",
      type: "n8n-nodes-base.httpRequest",
      parameters: { url: "https://feeds.example.test/list" },
    };
    const doc = wf(
      [schedule, fetch, exec("=ffmpeg -i {{ $json.file }} out.mp4")],
      ["Every day>Fetch", "Fetch>Shell"],
    );
    expect(titles(n8nCommandExecution([doc]))).toEqual([
      'n8n Execute Command node "Shell" runs shell commands on the n8n host',
    ]);
  });

  it("real risk: a settings field that is itself an expression over run data counts as run data", () => {
    // Round 3: started by hand, the run data must come from somewhere outside the host (here a
    // fetched list); a Set field over the manual trigger's own empty item is the deployer's.
    const fetch: Node = {
      name: "Fetch",
      type: "n8n-nodes-base.httpRequest",
      parameters: { url: "https://feeds.example.test/list" },
    };
    const doc = wf(
      [
        manual,
        fetch,
        config({ dir: "={{ $json.dir }}" }),
        ssh("=ls {{ $('Config').item.json.dir }}"),
      ],
      ["Run>Fetch", "Fetch>Config", "Config>Shell"],
    );
    expect(n8nCommandExecution([doc])).toHaveLength(1);
  });
});

describe("NIV-015: reading settings from $env in the workflow's own Code node", () => {
  const code = (jsCode: string, asTool = false): Node => ({
    name: "Code",
    type: asTool ? "@n8n/n8n-nodes-langchain.toolCode" : "n8n-nodes-base.code",
    parameters: { jsCode },
  });

  it("a Code node that only reads settings from $env or process.env is not reported", () => {
    const js =
      "const id = $env.IG_USER_ID;\nconst h = process.env['API_BASE'];\nreturn [{ json: { id, h } }];";
    expect(n8nCommandExecution([wf([hook, code(js)], ["Hook>Code"])])).toEqual([]);
  });

  // Round 2: a key read by its fixed name is how n8n hands a workflow its keys (an alert
  // builder's RESEND_API_KEY, both reviewers false). Anyone who can edit the workflow can read
  // $env anyway; what a run sends out is NIV-017/019's.
  for (const js of [
    "const token = $env.NOTION_TOKEN;\nreturn [{ json: { token } }];",
    "const key = $env.RESEND_API_KEY || '';\nreturn [{ json: { email: key.length > 8 } }];",
  ])
    it(`a secret read by its fixed name is not reported: ${js.split("\n")[0]}`, () => {
      expect(n8nCommandExecution([wf([hook, code(js)], ["Hook>Code"])])).toEqual([]);
    });

  for (const js of [
    "return [{ json: { env: JSON.stringify(process.env) } }];",
    "const n = 'HOST';\nreturn [{ json: { v: $env[n] } }];",
    "const { HOST } = process.env;\nreturn [{ json: { HOST } }];",
    "const cp = require('child_process');\nreturn [{ json: { k: $env.HOST } }];",
  ])
    it(`real risk, still reported: ${js.split("\n")[0]}`, () => {
      expect(n8nCommandExecution([wf([hook, code(js)], ["Hook>Code"])])).toHaveLength(1);
    });

  it("real risk: an AI tool Code node that reads $env is still reported", () => {
    const doc = wf([agent, code("return $env.HOST;", true)], ["Code~Agent"]);
    expect(n8nCommandExecution([doc]).map((f) => f.severity)).toEqual(["CRITICAL"]);
  });
});
