import { McpServer } from "@modelcontextprotocol/server";
import * as z from "zod/v4";
import { explainRule, fixPreview, scanPath, type ToolOutput } from "./tools";

/** Keep in step with package.json and server.json (a test checks). */
export const SERVER_VERSION = "0.1.0";

const READ_ONLY = {
  readOnlyHint: true,
  destructiveHint: false,
  idempotentHint: true,
  openWorldHint: false,
} as const;

function result(out: ToolOutput) {
  return {
    content: out.texts.map((text) => ({ type: "text" as const, text })),
    ...(out.ok ? {} : { isError: true }),
  };
}

const pathInput = z.object({
  path: z
    .string()
    .describe(
      "Directory to scan. A relative path is resolved against the server's working directory and must stay inside it.",
    ),
});

/** The MCP server with its three read-only tools. `root` is the directory relative paths start from. */
export function createServer(root: string = process.cwd()): McpServer {
  const server = new McpServer({ name: "nivoryn-mcp", version: SERVER_VERSION });

  server.registerTool(
    "scan_path",
    {
      title: "Scan a directory",
      description:
        "Scans the AI-agent, MCP and n8n configuration files in a directory with the nivoryn scanner. Returns a short plain-language summary and the full result as JSON (findings with file, line, severity and fix advice). Secret values are redacted. Reads files only; nothing is run, written or sent over the network.",
      inputSchema: pathInput,
      annotations: READ_ONLY,
    },
    async ({ path }) => result(await scanPath(path, root)),
  );

  server.registerTool(
    "explain_rule",
    {
      title: "Explain a rule",
      description:
        "Returns the text of `nivoryn explain` for one rule: what it finds, why it matters, how to fix it, and its CWE and OWASP labels.",
      inputSchema: z.object({
        ruleId: z.string().describe('Rule ID, for example "NIV-010".'),
      }),
      annotations: READ_ONLY,
    },
    async ({ ruleId }) => result(await explainRule(ruleId)),
  );

  server.registerTool(
    "fix_preview",
    {
      title: "Preview safe fixes",
      description:
        "Returns the diff that `nivoryn fix` would apply in a directory (dry run). No file is changed; this server has no way to apply the diff.",
      inputSchema: pathInput,
      annotations: READ_ONLY,
    },
    async ({ path }) => result(await fixPreview(path, root)),
  );

  return server;
}
