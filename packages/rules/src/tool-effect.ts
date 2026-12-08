import type { Impact } from "./n8n-impact";

/** What a tool or node can do outside its own run. */
export type Effect = Impact | "runs code" | "calls tools" | "unknown";

// Verbs in MCP tool names ("get_file_contents", "smtp_emails_send", "create-project").
export const MCP_VERB_EFFECT: [RegExp, Effect][] = [
  [/^(delete|remove|drop|destroy|purge|truncate|wipe|revoke|ban|kick)$/, "destructive"],
  [/^(pay|charge|refund|transfer|payout|invoice|purchase|buy)$/, "money"],
  [/^(send|email|mail|post|publish|reply|tweet|message|notify|sms|dm|broadcast|invite)$/, "sends"],
  [/^(run|exec|execute|eval|shell|command|bash|script|deploy|restart|reboot|kill)$/, "runs code"],
  [
    /^(create|update|edit|write|set|add|insert|upload|put|patch|modify|move|rename|merge|close|assign|approve|generate|save|apply|commit|push|upsert|enable|disable|schedule|book|cancel)$/,
    "writes",
  ],
];
const MCP_READ_VERB =
  /^(get|list|search|read|fetch|scrape|find|query|lookup|retrieve|describe|view|show|resolve|check|status|info|history|log|logs|crawl|extract|analyze|analyse|count|browse|explore|inspect|discover|summarize|docs|schema|ping|validate|whoami|stats)$/;

/**
 * Effect of one tool, from the verbs in its name (snake_case, kebab-case or camelCase).
 * null = the name only reads; undefined = the name says nothing either way.
 * Shared by the n8n rules and the MCP / permission rules, so one tool name is judged one way.
 */
export function mcpToolEffect(name: string): Effect | null | undefined {
  const words = name
    .replace(/([a-z0-9])([A-Z])/g, "$1 $2")
    .toLowerCase()
    .split(/[^a-z0-9]+/)
    .filter(Boolean);
  for (const [re, effect] of MCP_VERB_EFFECT) if (words.some((w) => re.test(w))) return effect;
  return words.some((w) => MCP_READ_VERB.test(w)) ? null : undefined;
}
