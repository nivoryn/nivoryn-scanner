import { describe, expect, it } from "vitest";
import {
  n8nAgentSideEffects,
  n8nApprovalGaps,
  n8nCommandExecution,
  n8nUnauthenticatedTriggers,
  n8nUntrustedFlows,
} from "../src/rules/n8n";
import { n8nDoc } from "./audit-n8n-helpers";

/**
 * Precision round 2 (blind labels of 250 real findings, 10 Dec 2026): each false-alarm shape both
 * reviewers rejected, written small, next to the real-risk version that must still be reported.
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
const hook: Node = { name: "Hook", type: "n8n-nodes-base.webhook", parameters: { path: "x" } };
const form: Node = { name: "Form", type: "n8n-nodes-base.formTrigger", parameters: {} };
const agent: Node = {
  name: "Agent",
  type: "@n8n/n8n-nodes-langchain.agent",
  parameters: { text: "={{ $json.chatInput }}" },
};
const titles = (findings: { title: string }[]) => findings.map((f) => f.title);
const double = { approvalOptions: { values: { approvalType: "double" } } };
const slackAsk = (channel: string): Node => ({
  name: "Ask",
  type: "n8n-nodes-base.slack",
  parameters: {
    operation: "sendAndWait",
    select: "channel",
    channelId: { __rl: true, value: channel, mode: "id" },
    message: "Approve?",
    ...double,
  },
});
const slackPost = (name: string, channel: string): Node => ({
  name,
  type: "n8n-nodes-base.slack",
  parameters: {
    select: "channel",
    channelId: { __rl: true, value: channel, mode: "id" },
    text: "Done",
  },
});
const gmailAsk: Node = {
  name: "Ask",
  type: "n8n-nodes-base.gmail",
  parameters: { operation: "sendAndWait", sendTo: "boss@acme.example", message: "ok?", ...double },
};
const sheetAppend: Node = {
  name: "Log row",
  type: "n8n-nodes-base.googleSheets",
  parameters: { operation: "append", columns: { value: { Status: "Drafted" } } },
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
const mailCustomer: Node = {
  name: "Mail customer",
  type: "n8n-nodes-base.gmail",
  parameters: { sendTo: "customers@acme.example", message: "={{ $json.text }}" },
};

describe("NIV-018: only actions that matter need the approval", () => {
  it("a row the run appends after an unchecked approval is not reported", () => {
    const doc = wf([hook, gmailAsk, sheetAppend], ["Hook>Ask", "Ask>Log row"]);
    expect(n8nApprovalGaps([doc])).toEqual([]);
  });

  it("real risk: a send after the row is still reported", () => {
    const doc = wf(
      [hook, gmailAsk, sheetAppend, mailCustomer],
      ["Hook>Ask", "Ask>Log row", "Log row>Mail customer"],
    );
    expect(titles(n8nApprovalGaps([doc]))).toEqual([
      'Approval "Ask" is not checked before "Mail customer" runs',
    ]);
  });

  it("real risk: a disabled approval before publishing a product to a shop is reported", () => {
    const shop: Node = {
      name: "Publish Product",
      type: "n8n-nodes-base.shopify",
      parameters: { resource: "product", operation: "create", title: "={{ $json.title }}" },
    };
    const doc = wf(
      [hook, { ...slackAsk("C1"), disabled: true }, shop],
      ["Hook>Ask", "Ask>Publish Product"],
    );
    expect(titles(n8nApprovalGaps([doc]))).toEqual([
      'Approval "Ask" is disabled: "Publish Product" runs without it',
    ]);
  });

  it("a reply in n8n's own chat on the Decline branch is not reported", () => {
    const reply: Node = {
      name: "Send Chat Response",
      type: "@n8n/n8n-nodes-langchain.chat",
      parameters: { message: "={{ $json.chatResponse }}" },
    };
    const doc = wf(
      [hook, gmailAsk, ifApproved, reply],
      [
        "Hook>Ask",
        "Ask>Approved?",
        "Approved?>Send Chat Response@0",
        "Approved?>Send Chat Response@1",
      ],
    );
    expect(n8nApprovalGaps([doc])).toEqual([]);
  });

  it("real risk: an email both branches send is still reported", () => {
    const doc = wf(
      [hook, gmailAsk, ifApproved, mailCustomer],
      ["Hook>Ask", "Ask>Approved?", "Approved?>Mail customer@0", "Approved?>Mail customer@1"],
    );
    expect(titles(n8nApprovalGaps([doc]))).toEqual([
      '"Mail customer" runs after both Approve and Decline of "Ask"',
    ]);
  });

  it("a notice to the channel the approval asked in is not reported", () => {
    const doc = wf(
      [hook, slackAsk("C08AAA"), slackPost("Done notice", "C08AAA")],
      ["Hook>Ask", "Ask>Done notice"],
    );
    expect(n8nApprovalGaps([doc])).toEqual([]);
  });

  it("a post to another fixed channel is still reported, as INFO since round 6", () => {
    // Round 6: a message to a fixed team-chat channel is a notice inside the team, not an action
    // on the outside world; it stays visible as INFO (precision-round6.test.ts).
    const doc = wf(
      [hook, slackAsk("C08AAA"), slackPost("Announce", "C09PUBLIC")],
      ["Hook>Ask", "Ask>Announce"],
    );
    expect(n8nApprovalGaps([doc]).map((f) => f.severity)).toEqual(["INFO"]);
  });

  const purge: Node = {
    name: "Purge",
    type: "n8n-nodes-base.postgres",
    parameters: { operation: "deleteTable", table: { value: "orders" } },
  };
  const chatAsk = (extra: Record<string, unknown>): Node => ({
    name: "Ask in chat",
    type: "@n8n/n8n-nodes-langchain.chat",
    parameters: {
      operation: "sendAndWait",
      message: "Enter the phrase",
      options: { limitWaitTime: { values: { resumeUnit: "minutes" } } },
      ...extra,
    },
  });
  it("an n8n Chat question without a response type collects text, not an approval", () => {
    const doc = wf([hook, chatAsk({}), purge], ["Hook>Ask in chat", "Ask in chat>Purge"]);
    expect(n8nApprovalGaps([doc])).toEqual([]);
  });

  it("real risk: the same Chat node set to Approval still guards nothing on a timeout", () => {
    const doc = wf(
      [hook, chatAsk({ responseType: "approval" }), purge],
      ["Hook>Ask in chat", "Ask in chat>Purge"],
    );
    expect(titles(n8nApprovalGaps([doc]))).toEqual([
      'Approval "Ask in chat" lets "Purge" run when the approval times out',
    ]);
  });
});

describe("NIV-019: drafts, feeds and logged-in forms", () => {
  const llm: Node = {
    name: "Writer",
    type: "@n8n/n8n-nodes-langchain.openAi",
    parameters: { messages: { values: [{ content: "={{ $json.topic }}" }] } },
  };
  const wp = (status: string): Node => ({
    name: "Post",
    type: "n8n-nodes-base.wordpress",
    parameters: { title: "={{ $json.title }}", additionalFields: { status } },
  });
  it("a WordPress post saved as a draft is not published", () => {
    const doc = wf([form, llm, wp("draft")], ["Form>Writer", "Writer>Post"]);
    expect(n8nUntrustedFlows([doc])).toEqual([]);
  });
  it("real risk: the same post with status publish is reported", () => {
    const doc = wf([form, llm, wp("publish")], ["Form>Writer", "Writer>Post"]);
    expect(titles(n8nUntrustedFlows([doc]))).toEqual([
      '"Post" publishes text that AI node "Writer" writes from outside input ("Form"), with no human review',
    ]);
  });

  const fetchLink: Node = {
    name: "Fetch",
    type: "n8n-nodes-base.httpRequest",
    parameters: { url: "={{ $json.link }}" },
  };
  it("fetching the links of a feed polled at a fixed URL is not SSRF", () => {
    const rss: Node = {
      name: "Feed",
      type: "n8n-nodes-base.rssFeedReadTrigger",
      parameters: { feedUrl: "https://rss.example.test/feed.xml" },
    };
    expect(n8nUntrustedFlows([wf([rss, fetchLink], ["Feed>Fetch"])])).toEqual([]);
  });
  it("real risk: the same request after a webhook is reported", () => {
    expect(titles(n8nUntrustedFlows([wf([hook, fetchLink], ["Hook>Fetch"])]))).toEqual([
      'HTTP Request "Fetch" calls a host taken from outside input ("Hook")',
    ]);
  });
  it("a form that asks for an n8n login is filled in by the instance's users", () => {
    const own = { ...form, parameters: { authentication: "n8nUserAuth" } };
    expect(n8nUntrustedFlows([wf([own, fetchLink], ["Form>Fetch"])])).toEqual([]);
    expect(titles(n8nUntrustedFlows([wf([form, fetchLink], ["Form>Fetch"])]))).toEqual([
      'HTTP Request "Fetch" calls a host taken from outside input ("Form")',
    ]);
  });
});

describe("NIV-016: public forms and links that check their own token", () => {
  const save: Node = {
    name: "Save",
    type: "n8n-nodes-base.googleSheets",
    parameters: { operation: "append" },
  };
  const notify = slackPost("Notify", "C0OWNER");
  const forms = (doc: ReturnType<typeof wf>) =>
    n8nUnauthenticatedTriggers([doc]).filter((f) => f.title.includes("form trigger"));

  it("a sign-up form that stores the answers and notifies the owner is not reported", () => {
    expect(forms(wf([form, save, notify], ["Form>Save", "Save>Notify"]))).toEqual([]);
  });
  it("an application form read by a model without tools into a sheet is not reported", () => {
    const toolless = { ...agent, parameters: { text: "={{ $json.cv }}" } };
    expect(forms(wf([form, toolless, save], ["Form>Agent", "Agent>Save"]))).toEqual([]);
  });
  it("real risk: a form whose answer becomes the recipient of an email is reported", () => {
    const mail: Node = {
      name: "Mail",
      type: "n8n-nodes-base.gmail",
      parameters: { sendTo: "={{ $json.email }}", message: "Thanks" },
    };
    expect(forms(wf([form, save, mail], ["Form>Save", "Save>Mail"]))).toHaveLength(1);
  });
  it("real risk: a form in front of an agent with tools is reported HIGH", () => {
    const doc = wf([form, agent, mailCustomer], ["Form>Agent", "Mail customer~Agent"]);
    expect(forms(doc).map((f) => f.severity)).toEqual(["HIGH"]);
  });
  it("real risk: a form that runs a logged-in API and shows the result to anyone is reported", () => {
    const embed: Node = {
      name: "Embed",
      type: "n8n-nodes-base.httpRequest",
      parameters: { method: "POST", url: "https://ai.example.test/v1/embed" },
      credentials: { googlePalmApi: { id: "1" } },
    };
    const show: Node = { name: "Show", type: "n8n-nodes-base.form", parameters: {} };
    expect(forms(wf([form, embed, show], ["Form>Embed", "Embed>Show"]))).toHaveLength(1);
  });
  it("a form that adds a file to a community vector store is not reported", () => {
    const insert: Node = {
      name: "Store",
      type: "n8n-nodes-qdrant.qdrant",
      parameters: { resource: "payload", operation: "createPayloadIndex" },
    };
    expect(forms(wf([form, insert], ["Form>Store"]))).toEqual([]);
  });
  it("real risk: a public form wired to a community node that deletes is reported", () => {
    const wipe: Node = {
      name: "Store",
      type: "n8n-nodes-qdrant.qdrant",
      parameters: { resource: "point", operation: "deletePoints" },
    };
    expect(forms(wf([form, wipe], ["Form>Store"]))).toHaveLength(1);
  });

  const link: Node = {
    name: "Link",
    type: "n8n-nodes-base.webhook",
    parameters: { path: "vendor-status", httpMethod: "GET" },
  };
  const lookup: Node = {
    name: "Read vendors",
    type: "n8n-nodes-base.googleSheets",
    parameters: { operation: "getAll" },
  };
  const check: Node = {
    name: "Validate token",
    type: "n8n-nodes-base.code",
    parameters: {
      jsCode:
        "const q = $('Link').first().json.query;\nconst ok = $input.all().some(v => v.json.token === q.token);\nreturn [{ json: { ok } }];",
    },
  };
  const update: Node = {
    name: "Mark confirmed",
    type: "n8n-nodes-base.googleSheets",
    parameters: { operation: "update" },
  };
  const hooks = (doc: ReturnType<typeof wf>) =>
    n8nUnauthenticatedTriggers([doc]).filter((f) => f.title.includes("webhook"));
  it("an emailed link whose first steps compare the token in its query is not reported", () => {
    const doc = wf(
      [link, lookup, check, update],
      ["Link>Read vendors", "Read vendors>Validate token", "Validate token>Mark confirmed"],
    );
    expect(hooks(doc)).toEqual([]);
  });
  it("real risk: a link that updates the record with no check is reported", () => {
    expect(hooks(wf([link, update], ["Link>Mark confirmed"]))).toHaveLength(1);
  });
  it("real risk: a check that comes after the update does not protect it", () => {
    const doc = wf([link, update, check], ["Link>Mark confirmed", "Mark confirmed>Validate token"]);
    expect(hooks(doc)).toHaveLength(1);
  });
});

describe("NIV-017: read-only tools named as such, and a schedule's own writes", () => {
  const sub = (description: string): Node => ({
    name: "Event tool",
    type: "@n8n/n8n-nodes-langchain.toolWorkflow",
    parameters: { description, workflowId: { value: "abc" } },
  });
  const chat: Node = {
    name: "Chat",
    type: "@n8n/n8n-nodes-langchain.chatTrigger",
    parameters: { public: true },
  };
  const effects = (tool: Node, trigger: Node = chat) =>
    n8nAgentSideEffects([
      wf([trigger, agent, tool], [`${trigger.name}>Agent`, `${tool.name}~Agent`]),
    ]);

  it("a sub-workflow tool described as a lookup is not reported", () => {
    expect(effects(sub("Call this tool to get event details by Instagram URL"))).toEqual([]);
  });
  it("real risk: one described as creating a page is reported", () => {
    expect(effects(sub("Call this tool to create a new page in the database"))).toHaveLength(1);
  });

  const community = (name: string): Node => ({
    name,
    type: "n8n-nodes-streak-crm.streakTool",
    parameters: { resource: "field" },
    credentials: { streakApi: { id: "1" } },
  });
  it("a community tool with no saved operation whose name reads is not reported", () => {
    expect(effects(community("Get_pipeline_fields"))).toEqual([]);
  });
  it("real risk: one named for an update stays reported as unclassified", () => {
    expect(effects(community("Update a contact")).map((f) => f.severity)).toEqual(["LOW"]);
  });

  it("a scheduled agent's sub-workflow tool or row append is not reported", () => {
    const append: Node = {
      name: "Append",
      type: "n8n-nodes-base.googleSheetsTool",
      parameters: { operation: "append" },
    };
    expect(effects(sub("Generate one image for the article"), schedule)).toEqual([]);
    expect(effects(append, schedule)).toEqual([]);
  });
  it("real risk: the same row append from a public chat stays MEDIUM; a scheduled POST stays LOW", () => {
    const append: Node = {
      name: "Append",
      type: "n8n-nodes-base.googleSheetsTool",
      parameters: { operation: "append" },
    };
    expect(effects(append).map((f) => f.severity)).toEqual(["MEDIUM"]);
    const post: Node = {
      name: "Post",
      type: "n8n-nodes-base.httpRequestTool",
      parameters: { method: "POST", url: "https://api.example.test/items" },
    };
    expect(effects(post, schedule).map((f) => f.severity)).toEqual(["LOW"]);
  });
});

describe("NIV-015: fixed commands and keys read by name", () => {
  const exec = (command: string): Node => ({
    name: "Shell",
    type: "n8n-nodes-base.executeCommand",
    parameters: { command },
  });
  it("a fixed check after a webhook is not reported", () => {
    expect(
      n8nCommandExecution([wf([hook, exec("which dig || apk add bind-tools")], ["Hook>Shell"])]),
    ).toEqual([]);
  });
  it("real risk: a command built from the request is reported HIGH", () => {
    const doc = wf([hook, exec("=dig {{ $json.body.domain }}")], ["Hook>Shell"]);
    expect(n8nCommandExecution([doc]).map((f) => f.severity)).toEqual(["HIGH"]);
  });
  const code = (jsCode: string): Node => ({
    name: "Code",
    type: "n8n-nodes-base.code",
    parameters: { jsCode },
  });
  it("an alert builder that reads its API key by name is not reported", () => {
    const js =
      "const key = $env.RESEND_API_KEY || '';\nreturn [{ json: { email: key.length > 8 } }];";
    expect(n8nCommandExecution([wf([hook, code(js)], ["Hook>Code"])])).toEqual([]);
  });
  it("real risk: reading a name chosen by the request is reported", () => {
    const js = "return [{ json: { v: $env[$json.body.name] } }];";
    expect(n8nCommandExecution([wf([hook, code(js)], ["Hook>Code"])])).toHaveLength(1);
  });
});
