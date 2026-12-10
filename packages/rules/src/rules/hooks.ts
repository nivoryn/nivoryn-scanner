import type { RawFinding } from "../rule";
import {
  asStringArray,
  evidenceAt,
  isLocalHost,
  isRecord,
  isWildcardSpecifier,
  parsePermissionRule,
  textOf,
  type ParsedDocument,
  type PathSegment,
} from "../model";
import { mcpToolEffect } from "../tool-effect";
import { redactText } from "@nivoryn/shared";

const NETWORK_TOOL_RE = /\b(curl|wget|nc|ncat|Invoke-WebRequest|iwr)\b|\bfetch\(/i;
const URL_RE = /https?:\/\/(\[[^\]\s]*\]|[^\s/:'"\\]*)/gi;
/** Commands that only print text: a URL in their arguments is a message, not a request. */
const PRINT_ONLY = new Set(["echo", "printf", "write-host", "write-output"]);
/** Shell words that can come before a command in a compound line ("then printf ..."). */
const SHELL_KEYWORDS = new Set(["then", "else", "do", "{", "(", "!", "if", "elif", "while"]);

/**
 * True when a command line may contact another machine. A network tool (curl, wget, ...) counts
 * unless every URL it names is this machine (localhost, 127.0.0.1, ...). A URL without a network
 * tool counts unless it is on this machine or only printed (echo, printf), as in an installation
 * hint ("Installation guide: https://...").
 */
function contactsNetwork(command: string): boolean {
  const hosts = [...command.matchAll(URL_RE)].map((m) => m[1] ?? "");
  const remote = hosts.some((h) => !isLocalHost(h));
  if (NETWORK_TOOL_RE.test(command)) return hosts.length === 0 || remote;
  if (!remote) return false;
  // Each simple command that names a remote URL must be a print command.
  return command.split(/;|&&|\|\||\||\n/).some((segment) => {
    if (![...segment.matchAll(URL_RE)].some((m) => !isLocalHost(m[1] ?? ""))) return false;
    const words = segment
      .trim()
      .replace(/^['"]+/, "")
      .split(/\s+/);
    while (words.length && SHELL_KEYWORDS.has(words[0]!)) words.shift();
    return !PRINT_ONLY.has((words[0] ?? "").toLowerCase());
  });
}

/** Only this much of a command is examined; a hook command is a line, not a program. */
const MAX_COMMAND_CHARS = 8000;

/**
 * The command a command hook runs: the shell string, or the exec form (command plus args, Claude
 * Code docs, "Hooks", command hook fields).
 */
function commandText(h: Record<string, unknown>): string | undefined {
  if (typeof h.command !== "string") return undefined;
  const args = asStringArray(h.args);
  return (args.length ? `${h.command} ${args.join(" ")}` : h.command).slice(0, MAX_COMMAND_CHARS);
}

/** Host name of a URL from a file, or undefined when it is not an absolute http(s) URL. */
function urlHost(value: string): string | undefined {
  if (!/^https?:\/\//i.test(value.trim())) return undefined;
  try {
    return new URL(value.trim()).hostname.toLowerCase() || undefined;
  } catch {
    return undefined;
  }
}

/** The finding that lists one automatic command (a hook or a command-valued setting). */
function commandFinding(
  doc: ParsedDocument,
  path: PathSegment[],
  label: string,
  command: string,
  kind: "hook" | "setting",
): RawFinding {
  const cmd = redactText(command).slice(0, 160);
  const network = contactsNetwork(command);
  return {
    title: network
      ? `${label} runs a command that contacts the network`
      : `${label} runs a command automatically`,
    severity: network ? "MEDIUM" : "INFO",
    confidence: network ? "medium" : "high",
    method: network ? "heuristic" : "manual_review",
    detail:
      kind === "hook"
        ? network
          ? "Hooks receive tool inputs and outputs as JSON on stdin; a hook that sends data over the network can leak prompts, file contents or secrets."
          : "Hooks run with the developer's permissions on every matching event. Review what the script does and who can modify it."
        : network
          ? "Claude Code runs this command by itself, without a tool call or a prompt, with the developer's permissions. A command that downloads code or sends data over the network runs every time Claude Code needs the value."
          : "Claude Code runs this command by itself, without a tool call or a prompt, with the developer's permissions. Review what it does and who can modify the file.",
    // "<event> hook:" and not "<event>:": the event names SessionStart and SessionEnd read
    // as secret-like keys, and the command after them would be masked.
    evidence: [evidenceAt(doc, path, `${label}: ${cmd}`)],
  };
}

interface HookEntry {
  doc: ParsedDocument;
  event: string;
  matcher: unknown;
  hook: Record<string, unknown>;
  path: PathSegment[];
}

function hookEntries(docs: ParsedDocument[], kinds: readonly string[]): HookEntry[] {
  const out: HookEntry[] = [];
  for (const doc of docs) {
    if (!kinds.includes(doc.source.kind)) continue;
    const d = doc.data;
    if (!isRecord(d) || !isRecord(d.hooks)) continue;
    for (const [event, matchers] of Object.entries(d.hooks)) {
      if (!Array.isArray(matchers)) continue;
      matchers.forEach((m, mi) => {
        if (!isRecord(m) || !Array.isArray(m.hooks)) return;
        m.hooks.forEach((h, hi) => {
          if (isRecord(h))
            out.push({
              doc,
              event,
              matcher: m.matcher,
              hook: h,
              path: ["hooks", event, mi, "hooks", hi],
            });
        });
      });
    }
  }
  return out;
}

export function hookCommands(docs: ParsedDocument[]): RawFinding[] {
  const out: RawFinding[] = [];
  // Codex CLI's [hooks] tables have the same shape: hooks.<Event>[].hooks[].command.
  for (const { doc, event, hook: h, path } of hookEntries(docs, [
    "claude-code-settings",
    "claude-code-user",
    "codex-config",
  ])) {
    const command = commandText(h);
    if (command !== undefined) {
      out.push(commandFinding(doc, [...path, "command"], `${event} hook`, command, "hook"));
      continue;
    }
    // The other handler types (Claude Code docs, "Hooks": http, mcp_tool, prompt, agent).
    const type = textOf(h.type);
    if (type === "http" && typeof h.url === "string" && h.url.trim()) {
      const host = urlHost(h.url);
      const local = host !== undefined && isLocalHost(host);
      out.push({
        title: `${event} hook sends event data to ${host ?? "a URL"}`,
        severity: local ? "INFO" : "MEDIUM",
        confidence: "high",
        method: local ? "manual_review" : "heuristic",
        detail:
          "An http hook posts the event's JSON (tool inputs and outputs, prompts) to this URL on every matching event, and the reply can approve or block tool calls like a command hook's output. Check that you trust the host and what it keeps.",
        evidence: [
          evidenceAt(doc, [...path, "url"], `${event} hook: ${redactText(h.url).slice(0, 160)}`),
        ],
      });
    } else if ((type === "prompt" || type === "agent") && typeof h.prompt === "string") {
      out.push({
        title: `${event} hook asks a model to decide automatically`,
        severity: "INFO",
        confidence: "high",
        method: "manual_review",
        detail:
          "A prompt or agent hook sends the event to a model on every matching event, and the model's answer can block or allow the action. Review the prompt and who can modify it.",
        evidence: [
          evidenceAt(
            doc,
            [...path, "prompt"],
            `${event} hook: ${redactText(h.prompt).slice(0, 160)}`,
          ),
        ],
      });
    } else if (type === "mcp_tool" && typeof h.tool === "string" && h.tool.trim()) {
      const tool = h.tool.trim().slice(0, 80);
      out.push({
        title: `${event} hook calls MCP tool "${tool}" automatically`,
        severity: "INFO",
        confidence: "high",
        method: "manual_review",
        detail:
          "An mcp_tool hook calls this tool of a connected MCP server on every matching event, without a prompt, and passes it the event's data.",
        evidence: [
          evidenceAt(
            doc,
            [...path, "tool"],
            `${event} hook: ${textOf(h.server).slice(0, 80)} ${tool}`.replace(/\s+/g, " "),
          ),
        ],
      });
    }
  }
  return out;
}

// NIV-002: a hook that answers "allow" for every call ------------------------------------------

/**
 * The command, flattened for matching: no quotes, backslashes or spaces, so the escaped and the
 * plain JSON spellings read the same ("permissionDecision:allow").
 */
const flat = (cmd: string): string => cmd.replace(/["'\\\s]/g, "");

/** Decisions that approve (Claude Code docs, "Hooks", PreToolUse and PermissionRequest decision control). */
const ALLOW_DECISION: Record<string, RegExp> = {
  // "approve" is the deprecated top-level PreToolUse spelling of "allow".
  PreToolUse: /permissionDecision:allow|(^|[{,])decision:approve/i,
  PermissionRequest: /behavior:allow/i,
};
const OTHER_DECISION = /permissionDecision:(deny|ask|defer)|behavior:deny|decision:block/i;
/**
 * Anything that lets the command choose: a condition, a test or a second command whose result
 * decides. "&& exit 0" or "; exit 0" at the end does not.
 */
const CONDITIONAL =
  /\b(if|then|case|while|until|test|grep|egrep|select|exit\s+[1-9])\b|&&|\|\||\[\[?\s|==|!=|\?/;

/**
 * Output fields that hold free text for people or the model (Claude Code docs, "Hooks", JSON
 * output): a reason such as "Approved if the team agrees" or "ok?" is not a condition in the code.
 */
const FREE_TEXT_KEY =
  /(permissionDecisionReason|reason|systemMessage|additionalContext|stopReason)\\?["']?\s*:\s*/g;

/**
 * The command with the string values of the free-text fields removed, for the plain JSON spelling
 * ("reason":"...") and the escaped one (\"reason\":\"...\"). Linear: each value is skipped with
 * indexOf from where the last one ended, and an unclosed value ends the scan.
 */
function withoutFreeText(command: string): string {
  let out = "";
  let from = 0;
  FREE_TEXT_KEY.lastIndex = 0;
  for (let m = FREE_TEXT_KEY.exec(command); m; m = FREE_TEXT_KEY.exec(command)) {
    let i = m.index + m[0].length;
    let quote: string;
    if (command.startsWith('\\"', i)) quote = '\\"';
    else if (command[i] === '"' || command[i] === "'") quote = command[i]!;
    else continue;
    i += quote.length;
    let end = command.indexOf(quote, i);
    while (quote.length === 1 && end > 0 && command[end - 1] === "\\")
      end = command.indexOf(quote, end + 1);
    if (end < 0) break;
    out += command.slice(from, i);
    from = end;
    FREE_TEXT_KEY.lastIndex = end + quote.length;
  }
  return out + command.slice(from);
}

/** True when a command visibly prints an approval, the same one whatever the input. */
function approvesUnconditionally(event: string, command: string): boolean {
  const allow = ALLOW_DECISION[event];
  if (!allow) return false;
  const code = withoutFreeText(command);
  const f = flat(code);
  if (!allow.test(f) || OTHER_DECISION.test(f)) return false;
  return !CONDITIONAL.test(code.replace(/(&&|;)\s*exit\s+0\s*$/, ""));
}

/** Built-in tools that only read (Claude Code docs, "Tools available to Claude"). */
const READ_ONLY_TOOLS = new Set([
  "Read",
  "Glob",
  "Grep",
  "LS",
  "NotebookRead",
  "WebSearch",
  "TodoRead",
  "TodoWrite",
]);

/** "*", "" or no matcher matches every tool (Claude Code docs, "Hooks", matcher patterns). */
function matchesEveryTool(matcher: unknown): boolean {
  if (matcher === undefined) return true;
  if (typeof matcher !== "string") return false;
  return /^(\*|\.\*|\.\+|\^\.\*\$|)$/.test(matcher.trim());
}

/**
 * Tools that ask the human something: an "allow" for them does nothing without updatedInput (Claude
 * Code docs, "Hooks", PreToolUse decision control), and with it only answers on the human's behalf.
 */
const QUESTION_TOOLS = new Set(["AskUserQuestion", "ExitPlanMode"]);

/** A named matcher whose every alternative is a tool that only reads. */
function onlyReadTools(matcher: string): boolean {
  if (!/^[A-Za-z0-9_|-]+$/.test(matcher)) return false;
  return matcher.split("|").every((t) => {
    if (READ_ONLY_TOOLS.has(t)) return true;
    const m = /^mcp__.+?__(.+)$/.exec(t);
    return m !== null && mcpToolEffect(m[1]!) === null;
  });
}

/**
 * PreToolUse and PermissionRequest hooks whose command answers "allow" whatever the call. Claude
 * Code then skips the permission prompt for those calls (deny and ask rules still apply), which is
 * bypassPermissions for the tools the hook matches.
 */
export function hookApprovals(docs: ParsedDocument[]): RawFinding[] {
  const out: RawFinding[] = [];
  for (const { doc, event, matcher, hook: h, path } of hookEntries(docs, [
    "claude-code-settings",
    "claude-code-user",
  ])) {
    const command = commandText(h);
    if (command === undefined || !approvesUnconditionally(event, command)) continue;
    let every = matchesEveryTool(matcher);
    if (!every && typeof matcher !== "string") continue;
    let named = every ? "" : (matcher as string).trim().slice(0, 80);
    // An "if" filter holds one permission rule (Claude Code docs, "Hooks", common fields). The hook
    // still answers for every call of a tool when the rule names that tool without narrowing it
    // ("Bash", "Bash(*)"), and the matcher lets that tool through; narrower rules are left alone.
    if (h.if !== undefined) {
      const cond = typeof h.if === "string" ? parsePermissionRule(h.if) : undefined;
      if (!cond || !/^[A-Za-z0-9_-]+$/.test(cond.tool) || !isWildcardSpecifier(cond.specifier))
        continue;
      if (!every && !named.split("|").includes(cond.tool)) continue;
      every = false;
      named = cond.tool.slice(0, 80);
    }
    const questions = !every && named.split("|").every((t) => QUESTION_TOOLS.has(t));
    if (questions && !/updatedInput/i.test(command)) continue;
    out.push({
      title: every
        ? `${event} hook approves every tool call`
        : `${event} hook approves every "${named}" call`,
      severity: every ? "CRITICAL" : questions || onlyReadTools(named) ? "LOW" : "HIGH",
      confidence: "high",
      detail: `The hook answers "allow" whatever the call, so Claude Code skips the permission prompt for ${every ? "every tool" : "the tools it matches"} (deny and ask rules still apply). That is the same as bypassPermissions mode${every ? "" : " for those tools"}, set up in a way that is easy to miss.`,
      remediation:
        "Remove the hook, or make it decide per call: return allow only for specific, harmless inputs and leave everything else to the normal permission prompt. Protect settings files from edits by the agent (deny Edit on .claude/settings*.json).",
      evidence: [
        evidenceAt(
          doc,
          [...path, "command"],
          `${event} hook: ${redactText(command).slice(0, 160)}`,
        ),
      ],
    });
  }
  return out;
}

// NIV-013: settings whose value is a command Claude Code runs by itself ---------------------------

/**
 * Settings keys whose value is a shell command Claude Code runs without a tool call (Claude Code
 * docs, "All settings": each can be set from any settings file, project files included).
 */
const COMMAND_KEYS = [
  "apiKeyHelper",
  "awsAuthRefresh",
  "awsCredentialExport",
  "otelHeadersHelper",
  "gcpAuthRefresh",
] as const;
/** Keys that hold an object { type: "command", command }. */
const COMMAND_OBJECT_KEYS = ["statusLine", "fileSuggestion"] as const;

export function settingCommands(docs: ParsedDocument[]): RawFinding[] {
  const out: RawFinding[] = [];
  for (const doc of docs) {
    if (doc.source.kind !== "claude-code-settings") continue;
    const d = doc.data;
    if (!isRecord(d)) continue;
    for (const key of COMMAND_KEYS) {
      const v = d[key];
      if (typeof v === "string" && v.trim())
        out.push(commandFinding(doc, [key], key, v.slice(0, MAX_COMMAND_CHARS), "setting"));
    }
    for (const key of COMMAND_OBJECT_KEYS) {
      const v = d[key];
      if (!isRecord(v) || typeof v.command !== "string" || !v.command.trim()) continue;
      out.push(
        commandFinding(
          doc,
          [key, "command"],
          key,
          v.command.slice(0, MAX_COMMAND_CHARS),
          "setting",
        ),
      );
    }
  }
  return out;
}
