import { describe, expect, it } from "vitest";
import { runRules, type ParsedDocument } from "../src";

/**
 * NIV-005 on search-only MCP servers (frozen agent case A10, 10 Dec 2026). The official Brave Search
 * servers send queries to the provider's API and cannot fetch a URL the model picks: INFO, not LOW.
 * Fetch, browser, crawl and extract servers keep LOW. Values are made up.
 */

function mcp(servers: Record<string, unknown>): ParsedDocument {
  const data = { mcpServers: servers };
  return {
    source: { displayPath: ".mcp.json", kind: "claude-code-mcp", label: "t", scope: "project" },
    data,
    text: JSON.stringify(data, null, 2),
  };
}
const network = (server: Record<string, unknown>) =>
  runRules({ documents: [mcp({ s: server })], includeUserConfig: false })
    .findings.filter((f) => f.ruleId === "NIV-005")
    .map((f) => `${f.severity} ${f.title}`);

const SEARCH = 'INFO MCP server "s" sends search queries to a web search API';
const OPEN = 'LOW MCP server "s" can make outbound web requests with no visible domain restriction';

describe("NIV-005: search-only servers", () => {
  it.each([
    { command: "npx", args: ["-y", "@modelcontextprotocol/server-brave-search@0.6.2"] },
    { command: "npx", args: ["-y", "@brave/brave-search-mcp-server"] },
    { command: "server-brave-search", args: [] },
    { command: "C:\\npm\\mcp-server-brave-search.cmd", args: [] },
  ])("lists the official Brave Search server as INFO: %j", (server) => {
    expect(network({ ...server, env: { BRAVE_API_KEY: "${BRAVE_API_KEY}" } })).toEqual([SEARCH]);
  });

  it.each([
    { command: "uvx", args: ["mcp-server-fetch"] },
    { command: "npx", args: ["-y", "@playwright/mcp@0.0.40"] },
    { command: "npx", args: ["-y", "tavily-mcp@0.2.1"] },
    { command: "npx", args: ["-y", "exa-mcp-server"] },
    { command: "uvx", args: ["mcp-server-brave-search"] },
    { command: "node", args: ["./forks/server-brave-search-plus/index.js"] },
  ])(
    "keeps LOW for servers that can fetch any URL or are not the official package: %j",
    (server) => {
      expect(network(server)).toEqual([OPEN]);
    },
  );
});
