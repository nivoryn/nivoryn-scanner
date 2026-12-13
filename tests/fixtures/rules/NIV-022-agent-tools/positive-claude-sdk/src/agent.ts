import { query } from "@anthropic-ai/claude-agent-sdk";

// Runs the fixer unattended.
for await (const message of query({
  prompt: "Fix the failing tests",
  options: { permissionMode: "bypassPermissions", allowDangerouslySkipPermissions: true },
})) {
  console.log(message);
}
