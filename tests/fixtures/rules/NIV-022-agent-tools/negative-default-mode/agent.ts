import { query } from "@anthropic-ai/claude-agent-sdk";

/* Never use permissionMode: "bypassPermissions" here. */
const docs = "Set permissionMode to 'bypassPermissions' only in a throwaway container.";
const options = { permissionMode: "default", allowedTools: ["Read"] };
for await (const m of query({ prompt: docs, options })) {
  console.log(m);
}
