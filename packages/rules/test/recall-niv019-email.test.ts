import { describe, expect, it } from "vitest";
import { n8nUntrustedFlows } from "../src/rules/n8n";
import { n8nDoc } from "./audit-n8n-helpers";

/**
 * Seeded-fault recall test, 10 Dec 2026 (docs/research/recall-2026-12-10.md, hole 2, variant Y03):
 * an email trigger is outside input. An AI node that writes a reply to the incoming message, or a
 * mail to an address from the data, answers whoever sent the email.
 */

type Node = { name: string; type: string; parameters?: Record<string, unknown> };
function wf(nodes: Node[], edges: string[], ai: string[] = []) {
  const connections: Record<
    string,
    Record<string, { node: string; type: string; index: number }[][]>
  > = {};
  for (const e of edges) {
    const [from, to] = e.split(">") as [string, string];
    ((connections[from] ??= {}).main ??= [[]])[0]!.push({ node: to, type: "main", index: 0 });
  }
  for (const e of ai) {
    const [from, to, kind] = e.split(">") as [string, string, string];
    ((connections[from] ??= {})[kind] ??= [[]])[0]!.push({ node: to, type: kind, index: 0 });
  }
  return n8nDoc(JSON.stringify({ name: "t", nodes, connections }));
}

const gmailTrigger: Node = {
  name: "Gmail Trigger",
  type: "n8n-nodes-base.gmailTrigger",
  parameters: { simple: false },
};
const imap: Node = {
  name: "Email Trigger (IMAP)",
  type: "n8n-nodes-base.emailReadImap",
  parameters: {},
};
const outlookTrigger: Node = {
  name: "Outlook Trigger",
  type: "n8n-nodes-base.microsoftOutlookTrigger",
  parameters: {},
};
const schedule: Node = { name: "Schedule", type: "n8n-nodes-base.scheduleTrigger", parameters: {} };
const agent: Node = {
  name: "AI Agent",
  type: "@n8n/n8n-nodes-langchain.agent",
  parameters: { text: "={{ $json.text }}" },
};
const model: Node = {
  name: "Model",
  type: "@n8n/n8n-nodes-langchain.lmChatOpenAi",
  parameters: {},
};
const gmailReply: Node = {
  name: "Reply",
  type: "n8n-nodes-base.gmail",
  parameters: {
    operation: "reply",
    messageId: "={{ $('Gmail Trigger').item.json.id }}",
    message: "={{ $json.output }}",
  },
};
const outlookReply: Node = {
  name: "Reply",
  type: "n8n-nodes-base.microsoftOutlook",
  parameters: {
    resource: "message",
    operation: "reply",
    messageId: "={{ $json.id }}",
    replyMessage: "={{ $json.output }}",
  },
};
const sendToSender: Node = {
  name: "Send",
  type: "n8n-nodes-base.emailSend",
  parameters: {
    toEmail: "={{ $('Email Trigger (IMAP)').item.json.from }}",
    text: "={{ $json.output }}",
  },
};
const sheetsTool: Node = {
  name: "Read orders",
  type: "n8n-nodes-base.googleSheetsTool",
  parameters: { operation: "read" },
};

const niv019 = (doc: ReturnType<typeof wf>) => n8nUntrustedFlows([doc]);

describe("NIV-019: AI replies to an incoming email", () => {
  it("reports a Gmail reply written by an agent from a Gmail trigger (MEDIUM, no tools)", () => {
    const f = niv019(
      wf(
        [gmailTrigger, agent, model, gmailReply],
        ["Gmail Trigger>AI Agent", "AI Agent>Reply"],
        ["Model>AI Agent>ai_languageModel"],
      ),
    );
    expect(f).toHaveLength(1);
    expect(f[0]!.severity).toBe("MEDIUM");
    expect(f[0]!.title).toContain("replies with text");
  });

  it("is HIGH when the agent has tools that read private data", () => {
    const f = niv019(
      wf(
        [gmailTrigger, agent, model, sheetsTool, gmailReply],
        ["Gmail Trigger>AI Agent", "AI Agent>Reply"],
        ["Model>AI Agent>ai_languageModel", "Read orders>AI Agent>ai_tool"],
      ),
    );
    expect(f.map((x) => x.severity)).toEqual(["HIGH"]);
  });

  it("reports an Outlook reply from an Outlook trigger", () => {
    const f = niv019(
      wf(
        [outlookTrigger, agent, model, outlookReply],
        ["Outlook Trigger>AI Agent", "AI Agent>Reply"],
        ["Model>AI Agent>ai_languageModel"],
      ),
    );
    expect(f).toHaveLength(1);
  });

  it("reports a send to the address the email came from (IMAP)", () => {
    const f = niv019(
      wf(
        [imap, agent, model, sendToSender],
        ["Email Trigger (IMAP)>AI Agent", "AI Agent>Send"],
        ["Model>AI Agent>ai_languageModel"],
      ),
    );
    expect(f).toHaveLength(1);
    expect(f[0]!.title).toContain("to a recipient set at run time");
  });

  it("stays quiet on a reply from a scheduled workflow (the deployer's own mail)", () => {
    expect(
      niv019(
        wf(
          [schedule, agent, model, gmailReply],
          ["Schedule>AI Agent", "AI Agent>Reply"],
          ["Model>AI Agent>ai_languageModel"],
        ),
      ),
    ).toEqual([]);
  });

  it("stays quiet when a human approves between the agent and the reply", () => {
    const approve: Node = {
      name: "Approve",
      type: "n8n-nodes-base.gmail",
      parameters: { operation: "sendAndWait", sendTo: "me@example.com" },
    };
    const ifNode: Node = {
      name: "If",
      type: "n8n-nodes-base.if",
      parameters: {
        conditions: {
          conditions: [
            {
              leftValue: "={{ $json.data.approved }}",
              operator: { type: "boolean", operation: "true" },
            },
          ],
        },
      },
    };
    const f = niv019(
      wf(
        [gmailTrigger, agent, model, approve, ifNode, gmailReply],
        ["Gmail Trigger>AI Agent", "AI Agent>Approve", "Approve>If", "If>Reply"],
        ["Model>AI Agent>ai_languageModel"],
      ),
    );
    expect(f).toEqual([]);
  });

  it("stays quiet on a draft (a person sends it)", () => {
    const draft: Node = {
      name: "Reply",
      type: "n8n-nodes-base.gmail",
      parameters: { resource: "draft", operation: "create", message: "={{ $json.output }}" },
    };
    expect(
      niv019(
        wf(
          [gmailTrigger, agent, model, draft],
          ["Gmail Trigger>AI Agent", "AI Agent>Reply"],
          ["Model>AI Agent>ai_languageModel"],
        ),
      ),
    ).toEqual([]);
  });

  it("stays quiet on a send to a fixed address after an email trigger", () => {
    const fixed: Node = {
      name: "Send",
      type: "n8n-nodes-base.gmail",
      parameters: { operation: "send", sendTo: "team@example.com", message: "={{ $json.output }}" },
    };
    expect(
      niv019(
        wf(
          [gmailTrigger, agent, model, fixed],
          ["Gmail Trigger>AI Agent", "AI Agent>Send"],
          ["Model>AI Agent>ai_languageModel"],
        ),
      ),
    ).toEqual([]);
  });
});
