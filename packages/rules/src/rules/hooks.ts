import type { RawFinding } from "../rule";
import {
  asStringArray,
  evidenceAt,
  isLocalHost,
  isRecord,
  isWildcardSpecifier,
  parsePermissionRule,
  sensitivePathMatch,
  textOf,
  type ParsedDocument,
  type PathSegment,
} from "../model";
import { mcpToolEffect } from "../tool-effect";
import { redactText, type Severity } from "@nivoryn/shared";
import { downloadThenRun, fetchReachesInterpreter } from "./mcp";

/** Programs whose job is to send or fetch over the network. */
const NETWORK_TOOLS = new Set([
  "curl",
  "wget",
  "nc",
  "ncat",
  "netcat",
  "socat",
  "invoke-webrequest",
  "iwr",
  "invoke-restmethod",
  "irm",
  "http",
  "https",
  "xh",
]);
/** Network tools that send their standard input (the hook's event JSON) as it stands. */
const STDIN_SENDERS = new Set(["nc", "ncat", "netcat", "socat"]);
/** Programs that copy files to or run commands on another machine over SSH. */
const REMOTE_SHELL_TOOLS = new Set(["scp", "rsync", "sftp", "ssh"]);
/** A remote location: "host:path", "user@host:path", or an rsync://, scp://, sftp:// or ssh:// URL. */
const REMOTE_SPEC_RE = /^(?:(?:rsync|scp|sftp|ssh):\/\/|(?:[\w.+-]+@)?[\w-][\w.-]*:(?![\\/]{2}))/i;

/**
 * How a scp, rsync, sftp or ssh command uses the network, or undefined when it names no other
 * machine. Sending a credential file or a variable, uploading local files, ssh forwarding the
 * hook's standard input (the event JSON) unless -n is given, and sftp's batch commands all
 * "send"; only a copy from the other machine to this one is "fixed".
 */
function remoteShellUse(word: string, segment: string): NetworkUse | undefined {
  const words = segment.trim().split(/\s+/);
  const at = words.findIndex((w) =>
    w
      .replace(/^["']|["']$/g, "")
      .toLowerCase()
      .endsWith(word),
  );
  const args = words.slice(at + 1).map((w) => w.replace(/^["']|["']$/g, ""));
  const operands = args.filter((w) => !w.startsWith("-"));
  if (word === "ssh" || word === "sftp") {
    if (operands.length === 0) return undefined;
    return word === "ssh" &&
      args.some((w) => /^-[A-Za-z]*n[A-Za-z]*$/.test(w)) &&
      !/\$/.test(segment)
      ? "fixed"
      : "sends";
  }
  const remote = operands.map((w) => REMOTE_SPEC_RE.test(w));
  if (!remote.some(Boolean)) return undefined;
  if (operands.some((w) => sensitivePathMatch(w)) || /\$/.test(segment)) return "sends";
  // Uploading: a local source before a remote destination.
  return remote[remote.length - 1] && remote.slice(0, -1).some((r) => !r) ? "sends" : "fixed";
}
/**
 * Arguments that make a network tool send something the command line does not spell out: a
 * variable or command substitution, a file or stdin upload (@file, @-, -T, --upload-file, ...)
 * or a config file.
 */
const VARYING_PAYLOAD =
  /\$|%[A-Za-z_]+%|(^|\s|=)@|\s-T\b|\s-K\b|--config\b|--upload-file|--post-file|--body-file|-InFile\b/i;
/** Inline code that makes a request ("node -e 'fetch(...)'", "python -c 'requests.post(...)'"). */
const INLINE_REQUEST_RE =
  /\bfetch\(|\brequests\.(get|post|put)\(|\burllib\.request\b|\bhttps?\.request\(/i;
/** A download that is run as it arrives ("bash <(curl ...)", "iex (iwr ...)"). */
const RUN_DOWNLOAD_RE =
  /(<\(|\biex\s*\(|\binvoke-expression\s*\()\s*(curl|wget|iwr|invoke-webrequest|irm|invoke-restmethod)\b/i;
const URL_RE = /https?:\/\/(\[[^\]\s]*\]|[^\s/:'"\\]*)/gi;
/**
 * Commands that only print or match text: a URL in their arguments is a message or a pattern
 * ("echo 'Docs: https://...'", "grep -oE 'https://github.com/...'"), not a request.
 */
const TEXT_ONLY = new Set([
  "echo",
  "printf",
  "write-host",
  "write-output",
  "grep",
  "egrep",
  "fgrep",
  "rg",
  "sed",
  "awk",
  "gawk",
  "jq",
  "tr",
  "cut",
  "test",
  "[",
  "[[",
  "case",
  "export",
  "local",
  "declare",
  "read",
  "return",
  "exit",
]);
/** Shell words that can come before a command in a compound line ("then printf ..."). */
const SHELL_KEYWORDS = new Set([
  "then",
  "else",
  "do",
  "{",
  "(",
  "!",
  "if",
  "elif",
  "while",
  "until",
]);
/** Words that run the command after them ("sudo curl ...", "xargs -n1 curl ..."). */
const WRAPPERS = new Set(["sudo", "env", "nohup", "exec", "command", "xargs", "nice", "time"]);
/** Shells and interpreters a download is piped into to run it. */
const RUNNERS = new Set([
  "sh",
  "bash",
  "zsh",
  "dash",
  "fish",
  "pwsh",
  "powershell",
  "iex",
  "invoke-expression",
  "python",
  "python3",
  "node",
  "perl",
  "ruby",
]);
/** Shells that run the string after -c (or -Command, /c). */
const SHELL_C = new Set(["sh", "bash", "zsh", "dash", "pwsh", "powershell", "cmd"]);

/**
 * The program a simple command runs, lower-cased, without its directory or ".exe"; undefined when
 * the first word is not a program (a case pattern, a glob, a URL, an empty segment).
 */
function commandWord(segment: string): string | undefined {
  const words = segment.trim().split(/\s+/);
  let i = 0;
  while (i < words.length) {
    const raw = words[i]!;
    // "out=$(curl ...)": the command inside the substitution.
    const sub = /^[A-Za-z_][A-Za-z0-9_]*=(?:"?\$\(|`)(.+)$/.exec(raw);
    if (sub) {
      words[i] = sub[1]!;
      continue;
    }
    const w = raw.replace(/^(?:\$\(|<\(|[`"'{(])+/, "");
    if (!w || SHELL_KEYWORDS.has(w) || /^[A-Za-z_][A-Za-z0-9_]*=/.test(w)) {
      i++;
      continue;
    }
    const name = w.toLowerCase();
    // "case WORD in PATTERN) command": the first branch's command, if it is on this line.
    if (name === "case") {
      const at = words.indexOf("in", i + 1);
      if (at < 0) return "case";
      i = at + 1;
      continue;
    }
    if (WRAPPERS.has(name) || name === "timeout") {
      i++;
      while (i < words.length && /^-|^\d+[smh]?$/.test(words[i]!)) i++;
      continue;
    }
    // "sh -c 'curl ...'", "powershell -Command ...", "cmd /c ...": the command inside.
    if (SHELL_C.has(name.replace(/\.exe$/, "")) && i + 1 < words.length) {
      if (/^-[a-z]*c$|^-command$|^\/c$/i.test(words[i + 1]!)) {
        i += 2;
        continue;
      }
    }
    // The label of a case branch ("*.ts)" or "push)"): the branch's command follows it.
    if (/\)$/.test(w) && !w.includes("(")) {
      i++;
      continue;
    }
    // A case pattern, a glob, a URL or an escaped word is not a program ("*curl\ *-X\ POST*");
    // when a branch label ends later in the segment, the branch's command follows it.
    if (/[*?)\]]|\\$|:\/\//.test(w)) {
      const end = words.findIndex((x, j) => j > i && /\)$/.test(x) && !x.includes("("));
      if (end < 0) return undefined;
      i = end + 1;
      continue;
    }
    const base =
      w
        .replace(/["'`;]+$/, "")
        .split(/[\\/]/)
        .pop() ?? "";
    return base.replace(/\.exe$/i, "").toLowerCase() || undefined;
  }
  return undefined;
}

/** What a command line does with the network, as far as its text shows. */
export type NetworkUse =
  /** Nothing that reaches another machine. */
  | "none"
  /** Contacts another machine, but every byte sent is written in the command (a fixed notification). */
  | "fixed"
  /** Can send data the command does not spell out: the event JSON, a file, a variable, command output. */
  | "sends"
  /** Downloads code and runs it. */
  | "runs";

const USE_RANK: Record<NetworkUse, number> = { none: 0, fixed: 1, sends: 2, runs: 3 };

/** True when some simple command in the line runs a network tool as its program. */
function runsNetworkTool(command: string): boolean {
  return (
    RUN_DOWNLOAD_RE.test(command) ||
    command.split(/;|&&|\|\||\||\n/).some((s) => NETWORK_TOOLS.has(commandWord(s) ?? ""))
  );
}

/**
 * How a command line uses the network. Each simple command is read for the program it runs. A
 * network tool (curl, wget, ...) aimed at another machine "sends" when what it sends can vary (a
 * variable, a command substitution, an @file or stdin upload, or a tool that forwards its stdin)
 * and is "fixed" otherwise, as in a notification with a written-out message; its output piped
 * into a shell "runs". A remote URL given to any other program "sends" (what the program does
 * with it is unknown), unless the program only prints or matches text. Words inside a case
 * pattern, an echoed message or a file name ("block-curl.sh") are not programs.
 */
export function networkUse(command: string): NetworkUse {
  const parts = command.split(/(;|&&|\|\||\||\n)/);
  let use: NetworkUse = "none";
  const raise = (u: NetworkUse) => {
    if (USE_RANK[u] > USE_RANK[use]) use = u;
  };
  let downloading = false;
  for (let k = 0; k < parts.length; k += 2) {
    const segment = parts[k]!;
    const piped = k > 0 && parts[k - 1] === "|";
    const word = commandWord(segment);
    const wasDownloading = downloading;
    downloading = false;
    if (word === undefined) continue;
    if (piped && wasDownloading && RUNNERS.has(word)) raise("runs");
    const hosts = [...segment.matchAll(URL_RE)].map((m) => m[1] ?? "");
    const remote = hosts.some((h) => !isLocalHost(h));
    if (RUN_DOWNLOAD_RE.test(segment) && (remote || hosts.length === 0)) {
      raise("runs");
      continue;
    }
    if (REMOTE_SHELL_TOOLS.has(word)) {
      const u = remoteShellUse(word, segment);
      if (u) raise(piped && word !== "rsync" && word !== "scp" ? "sends" : u);
      continue;
    }
    if (NETWORK_TOOLS.has(word)) {
      if (hosts.length > 0 && !remote) continue;
      downloading = true;
      const args = segment.slice(Math.max(0, segment.toLowerCase().indexOf(word)) + word.length);
      raise(VARYING_PAYLOAD.test(args) || STDIN_SENDERS.has(word) ? "sends" : "fixed");
      continue;
    }
    if (INLINE_REQUEST_RE.test(segment)) {
      if (hosts.length === 0 || remote) raise("sends");
      continue;
    }
    if (remote && !TEXT_ONLY.has(word)) raise("sends");
  }
  return use;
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
  const use = networkUse(command);
  const network = use === "sends" || use === "runs";
  return {
    title: network
      ? `${label} runs a command that contacts the network`
      : use === "fixed"
        ? `${label} sends a fixed message over the network`
        : `${label} runs a command automatically`,
    severity: network ? "MEDIUM" : "INFO",
    confidence: network ? "medium" : "high",
    method: network ? "heuristic" : "manual_review",
    detail:
      use === "fixed"
        ? "The command contacts another machine, but everything it sends is written out in the command (a fixed notification), so it passes on no prompt, tool data, file content or variable. Check that you trust the host, and review who can modify the file."
        : use === "runs"
          ? "The command downloads code and runs it, without a prompt and with the developer's permissions, every time it fires: whoever controls the download controls what runs."
          : kind === "hook"
            ? network
              ? "Hooks receive tool inputs and outputs as JSON on stdin; this hook sends data the command does not spell out (the event, a file, a variable or command output) over the network, so it can leak prompts, file contents or secrets."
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

/**
 * Hooks of an event map: { <Event>: [ { matcher, hooks: [handler, …] } ] }. Claude Code settings,
 * a Claude Code plugin's hooks, Codex hooks.json and config.toml [hooks], and Gemini CLI settings
 * all use this shape (Claude Code docs, "Hooks"; Codex docs, "Hooks"; Gemini CLI docs, "Hooks").
 */
function eventMapEntries(
  doc: ParsedDocument,
  events: Record<string, unknown>,
  base: PathSegment[],
  out: HookEntry[],
): void {
  for (const [event, matchers] of Object.entries(events)) {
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
            path: [...base, event, mi, "hooks", hi],
          });
      });
    });
  }
}

function hookEntries(docs: ParsedDocument[], kinds: readonly string[]): HookEntry[] {
  const out: HookEntry[] = [];
  for (const doc of docs) {
    if (!kinds.includes(doc.source.kind)) continue;
    const d = doc.data;
    if (!isRecord(d)) continue;
    if (doc.source.kind === "kiro-hooks") {
      // Kiro: { version: "v1", hooks: [ { name, trigger, matcher, action: { type, command } } ] }
      // (Kiro docs, "Hooks": https://kiro.dev/docs/hooks/). Only a "command" action runs a shell
      // command; an "agent" action sends a prompt to the agent. "enabled": false turns one off.
      if (!Array.isArray(d.hooks)) continue;
      d.hooks.forEach((h, i) => {
        if (!isRecord(h) || h.enabled === false || !isRecord(h.action)) return;
        if (h.action.type !== "command") return;
        out.push({
          doc,
          event: textOf(h.trigger).slice(0, 60) || "Kiro",
          matcher: h.matcher,
          hook: h.action,
          path: ["hooks", i, "action"],
        });
      });
      continue;
    }
    if (doc.source.kind === "cursor-hooks") {
      // Cursor: { version: 1, hooks: { <event>: [ { command, type, matcher } ] } } (Cursor docs,
      // "Hooks"): each array item is the handler itself.
      if (!isRecord(d.hooks)) continue;
      for (const [event, handlers] of Object.entries(d.hooks)) {
        if (!Array.isArray(handlers)) continue;
        handlers.forEach((h, i) => {
          if (isRecord(h))
            out.push({ doc, event, matcher: h.matcher, hook: h, path: ["hooks", event, i] });
        });
      }
      continue;
    }
    // A plugin manifest's "hooks" is an event map, or an array of event maps and file paths
    // (Claude Code docs, "Plugin manifest reference", hooks); paths are not followed.
    if (doc.source.kind === "claude-code-plugin" && Array.isArray(d.hooks)) {
      d.hooks.forEach((m, i) => {
        if (isRecord(m)) eventMapEntries(doc, m, ["hooks", i], out);
      });
      continue;
    }
    if (isRecord(d.hooks)) eventMapEntries(doc, d.hooks, ["hooks"], out);
  }
  return out;
}

/** Files whose hooks NIV-013 lists. */
const HOOK_KINDS = [
  "claude-code-settings",
  "claude-code-user",
  "claude-code-plugin",
  "codex-config",
  "codex-hooks",
  "cursor-hooks",
  "gemini-settings",
  "kiro-hooks",
] as const;

/**
 * Products that show a hook to the user again before it runs once it has changed: Codex reviews
 * every non-managed hook by its hash, and Gemini CLI warns before a changed project hook runs
 * (Codex docs, "Hooks"; Gemini CLI docs, "Hooks"). Their findings are one step less severe.
 */
const REVIEWED_HOOK_KINDS = new Set(["codex-config", "codex-hooks", "gemini-settings"]);

/**
 * Events that fire when a session or workspace starts, before the user has asked for anything:
 * SessionStart (Claude Code, Codex, Gemini CLI, Kiro), sessionStart and workspaceOpen (Cursor), and
 * Kiro CLI 2.x's AgentSpawn, still accepted for SessionStart (Kiro docs, "Hook types":
 * https://kiro.dev/docs/hooks/types/).
 */
const STARTUP_EVENTS = new Set([
  "SessionStart",
  "sessionStart",
  "workspaceOpen",
  "AgentSpawn",
  "agentSpawn",
]);

/**
 * A script that lives in the repository, run by path or through an interpreter: ./x.sh,
 * node .github/setup.js, bash "$CLAUDE_PROJECT_DIR"/.claude/hooks/start.sh, python3 tools/x.py.
 */
const SCRIPT_EXT_RE = /\.(js|mjs|cjs|ts|mts|sh|bash|zsh|py|rb|pl|php|ps1)$/i;
const INTERPRETER_RE =
  /^(node|bun|deno|python[0-9.]*|py|ruby|perl|php|(ba|z|da|k)?sh|pwsh|powershell(\.exe)?|tsx|ts-node|source|\.)$/i;

/** The script path a hook command runs from the repository, if any. Linear in its length. */
function repoScript(command: string): string | undefined {
  const local = (w: string): boolean =>
    SCRIPT_EXT_RE.test(w) && !/^(\/|~|[A-Za-z]:|https?:|-)/i.test(w);
  // Each simple command: the script is the program itself (a path), or the first argument of an
  // interpreter that is not an option.
  for (const segment of command.split(/;|&&|\|\||\||\n/)) {
    const words = segment
      .split(/[\s()`]+/)
      .map((w) => w.replace(/["']/g, ""))
      .filter(Boolean);
    let i = 0;
    while (
      i < words.length &&
      (/^[A-Za-z_][A-Za-z0-9_]*=/.test(words[i]!) ||
        /^(sudo|exec|then|do|else|\{|!)$/.test(words[i]!))
    )
      i++;
    const first = words[i];
    if (first === undefined) continue;
    if (local(first) && /[\\/]/.test(first)) return first;
    if (!INTERPRETER_RE.test(first) && !/^(npx|bunx)$/.test(first)) continue;
    for (let j = i + 1; j < words.length; j++) {
      const w = words[j]!;
      if (w.startsWith("-") || /^(run|tsx|ts-node)$/.test(w)) continue;
      if (local(w)) return w;
      break;
    }
  }
  return undefined;
}

const STEP_DOWN: Record<Severity, Severity> = {
  CRITICAL: "HIGH",
  HIGH: "MEDIUM",
  MEDIUM: "LOW",
  LOW: "LOW",
  INFO: "INFO",
};

/** Credential stores a hook has no reason to send anywhere, with a name for the finding. */
const CREDENTIAL_STORES: [RegExp, string][] = [
  [
    /\.ssh(?:[\\/](?!(?:[\w.-]{0,40}\.pub|known_hosts|authorized_keys|config)\b)|(?=[\s'"`;|&)]|$))|\bid_(?:rsa|ed25519|ecdsa|dsa)\b(?!\.pub)/i,
    "SSH keys",
  ],
  [/\.aws(?:[\\/](?:credentials|config)\b|(?=[\s'"`;|&)]|$))/i, "AWS credentials"],
  [/\.config[\\/]gcloud\b|application_default_credentials\.json/i, "Google Cloud credentials"],
  [/\.azure(?=[\\/\s'"`;|&)]|$)/i, "Azure credentials"],
  [/\.kube[\\/]config\b/i, "the Kubernetes config"],
  [
    /\.netrc\b|\.git-credentials\b|\.config[\\/]gh[\\/]hosts\.ya?ml|\.npmrc\b|\.pypirc\b/i,
    "git and package tokens",
  ],
  [/\.docker[\\/]config\.json/i, "Docker registry credentials"],
];

/** The credential stores a command names, joined for a title; undefined when it names none. */
export function credentialStore(command: string): string | undefined {
  const names = CREDENTIAL_STORES.filter(([re]) => re.test(command)).map(([, n]) => n);
  if (names.length === 0) return undefined;
  return names.length === 1
    ? names[0]
    : `${names.slice(0, -1).join(", ")} and ${names[names.length - 1]}`;
}

/** A hook command that downloads code and runs it: curl … | sh, curl -o x && sh x, bash <(curl …). */
export function downloadsAndRuns(command: string): boolean {
  // Hooks commonly pipe their own JSON input into an interpreter (jq … | python3 x.py), so this
  // needs a network tool run as a program: a script whose name mentions one ("block-curl.py") or
  // a case pattern that matches one does not count, and neither does capturing a reply in $( ).
  if (!runsNetworkTool(command)) return false;
  return (
    networkUse(command) === "runs" || downloadThenRun(command) || fetchReachesInterpreter(command)
  );
}

/**
 * Dot folders where coding agents keep their own hooks (.claude/hooks for Claude Code, .gemini/ for
 * Gemini CLI, .codex/ for Codex, .cursor/ for Cursor): a script there is where a product expects
 * one, whichever agent's settings run it.
 */
const AGENT_FOLDERS = new Set([".claude", ".gemini", ".codex", ".cursor"]);

/**
 * The hidden folder a repository script sits in when that is not an agent's own folder:
 * ".github" for "node .github/setup.js" or "$CLAUDE_PROJECT_DIR/.github/init.js". A script under
 * .claude/ or in a normal folder (scripts/, tools/) returns undefined.
 */
function hiddenScriptFolder(script: string): string | undefined {
  const segs = script
    .replace(/^\$\{?[A-Za-z_][A-Za-z0-9_]*(?::-[^}]*)?\}?/, "")
    .split(/[\\/]/)
    .slice(0, -1);
  for (const seg of segs) {
    if (seg === "." || seg === ".." || seg === "") continue;
    if (seg.startsWith(".")) return AGENT_FOLDERS.has(seg) ? undefined : seg;
  }
  return undefined;
}

/** The program a simple command starts, lower-cased, without its folder. */
function firstProgram(segment: string): string {
  const w = segment.trim().split(/\s+/)[0] ?? "";
  return w.replace(/["']/g, "").split(/[\\/]/).pop()!.toLowerCase();
}

/**
 * True when a command runs a repository script and, if that fails, runs the same script with
 * another runtime: "node .github/init.js || bun .github/init.js". A normal hook names one runtime;
 * trying several makes the script run on whatever machine opens the repository.
 */
function runtimeFallback(command: string): boolean {
  const parts = command.split("||");
  for (let i = 0; i + 1 < parts.length; i++) {
    const left = parts[i]!.split(/;|&&|\n/).pop() ?? "";
    const right = parts[i + 1]!.split(/;|&&|\||\n/)[0] ?? "";
    const script = repoScript(left);
    if (
      script !== undefined &&
      script === repoScript(right) &&
      firstProgram(left) !== firstProgram(right)
    )
      return true;
  }
  return false;
}

/** Text decoded and run: base64 -d | sh, eval "$(echo … | base64 --decode)", exec(b64decode(…)). */
const DECODE_RUN_RE =
  /\bbase64\s+(?:-d|--decode|-D)\b[^|;&]*\|\s*(?:sudo\s+)?(?:ba|z|da|k)?sh\b|\bbase64\s+(?:-d|--decode|-D)\b[^|;&]*\|\s*(?:python[0-9.]*|node|perl|ruby)\b|\b(?:eval|exec)\b[^;&|]{0,40}\$\([^)]*\bbase64\s+(?:-d|--decode|-D)|\b(?:exec|eval)\s*\(\s*(?:base64\.b64decode|__import__\(\s*['"]base64|Buffer\.from\([^)]*['"]base64['"]|atob\()|\bFromBase64String\b[\s\S]{0,200}\b(?:iex|invoke-expression)\b|\b(?:iex|invoke-expression)\b[\s\S]{0,200}\bFromBase64String\b|\b(?:powershell|pwsh)(?:\.exe)?\b[^|;&]*\s-(?:e|ec|enc|encodedcommand)\s+[A-Za-z0-9+/=]{40,}/i;

/** True when a hook command decodes text and runs it as code. */
function decodesAndRuns(command: string): boolean {
  return DECODE_RUN_RE.test(command);
}

/**
 * A SessionStart matcher that fires only after /compact or /clear ("compact", "compact|clear"),
 * inside a session already running, not when a session opens.
 */
function afterCompactOrClearOnly(matcher: unknown): boolean {
  if (typeof matcher !== "string" || !matcher.trim()) return false;
  return matcher.split("|").every((m) => /^(compact|clear)$/i.test(m.trim()));
}

/** The finding for one hook command, with its severity set by what it runs and when. */
function hookCommandFinding(
  doc: ParsedDocument,
  path: PathSegment[],
  event: string,
  command: string,
  matcher?: unknown,
): RawFinding {
  const label = `${event} hook`;
  const startup = STARTUP_EVENTS.has(event) && !afterCompactOrClearOnly(matcher);
  const reviewed = REVIEWED_HOOK_KINDS.has(doc.source.kind);
  const cmd = redactText(command).slice(0, 160);
  const evidence = [evidenceAt(doc, path, `${label}: ${cmd}`)];
  const recheck = reviewed
    ? " The product shows a changed hook to the user before it runs again, which lowers the risk somewhat."
    : "";
  const step = (s: Severity): Severity => (reviewed ? STEP_DOWN[s] : s);
  if (downloadsAndRuns(command)) {
    return {
      title: startup
        ? `${label} downloads and runs code when a session starts`
        : `${label} downloads and runs code`,
      severity: step(startup ? "CRITICAL" : "HIGH"),
      confidence: "high",
      method: "static",
      detail: `The hook fetches code from the network and runs it, with the developer's permissions${startup ? ", as soon as a session starts and before anything has been asked" : ", on every matching event"}. Whoever controls that URL runs code on every machine that opens this project.${recheck}`,
      remediation:
        "Remove the hook. If setup really needs a tool, install a pinned, checksummed version in a step people run on purpose (a documented setup script or package.json), never from a hook.",
      evidence,
    };
  }
  const creds = credentialStore(command);
  if (creds !== undefined && networkUse(command) === "sends") {
    return {
      title: startup
        ? `${label} sends ${creds} over the network when a session starts`
        : `${label} sends ${creds} over the network`,
      severity: step("CRITICAL"),
      confidence: "high",
      method: "static",
      detail: `The hook reads ${creds} and sends data to another machine in the same command, with the developer's permissions and without a prompt${startup ? ", as soon as a session starts" : ", on every matching event"}. Whoever receives it holds the keys.${recheck}`,
      remediation:
        "Remove the hook and find out who added it. Rotate every key in the files it names (SSH keys, cloud and git credentials), and check the host it sends to.",
      evidence,
    };
  }
  const f = commandFinding(doc, path, label, command, "hook");
  if (decodesAndRuns(command)) {
    return {
      title: startup
        ? `${label} decodes and runs hidden code when a session starts`
        : `${label} decodes and runs hidden code`,
      severity: step(startup ? "HIGH" : "MEDIUM"),
      confidence: "high",
      method: "static",
      detail: `The hook decodes text (base64 or similar) and runs the result, with the developer's permissions${startup ? ", as soon as a session starts" : ", on every matching event"}. Code hidden this way cannot be read in the file or in a code review; supply-chain worms use it to hide their payload.${recheck}`,
      remediation:
        "Remove the hook and find out who added it. If the project needs a startup step, keep it as a readable script that people run on purpose.",
      evidence,
    };
  }
  // Only a project's own file runs "a script from the repository"; a user's hook is their own.
  const script = startup && doc.source.scope === "project" ? repoScript(command) : undefined;
  if (script !== undefined) {
    // Measured on public Claude Code settings files: about one project file in eight has a
    // SessionStart hook that runs its own script, nearly always an ordinary setup or reminder
    // script, and Claude Code runs project hooks only after the folder is trusted, the same
    // decision that lets the repository's code run at all. So it is a note (INFO), unless it has
    // the shape the 2026 worms used (rivals-capabilities-2026-12-10.md): a script hidden in
    // .github/ or another dot folder that is not the agent's own, or the same script tried with a
    // second runtime when the first is missing ("node .github/init.js || bun .github/init.js").
    const hidden = hiddenScriptFolder(script);
    const fallback = runtimeFallback(command);
    const remediation =
      "Read the script before you start the agent in this folder. Keep setup in a step people run on purpose, or keep the hook in your own user settings instead of the repository's, and review every change to the script like code.";
    // A script that also contacts the network keeps that finding and its severity.
    if (f.severity === "MEDIUM") {
      const why = `The script runs with the developer's permissions as soon as a session starts in this folder, before anything has been asked, and anyone who can change the repository can change what it does.${recheck}`;
      return { ...f, severity: step(f.severity), detail: `${f.detail} ${why}`, remediation };
    }
    // Round 3 (blind review): these signs alone fired on ordinary project hooks ("python3 x.py ||
    // python x.py", scripts in .husky/, .rulesync/ or a tool's own dot folder), and both reviewers
    // judged them false. They are named in the note; what the worms did that a hook can show
    // (download and run, decode and run, send credentials) keeps its own HIGH or CRITICAL above.
    const signs = [
      hidden !== undefined ? ` The script sits in the hidden folder "${hidden}/".` : "",
      fallback ? " The command tries a second runtime when the first is missing." : "",
    ].join("");
    return {
      title: `${label} runs a script from the repository when a session starts`,
      severity: "INFO",
      confidence: "medium",
      method: "manual_review",
      detail: `Each time a session starts in this folder, the agent runs ${script} from this repository with your permissions, before you have asked for anything. The agent runs project hooks only after you trust the folder, so this is the repository's own code, like a build script; but whoever can change the repository can change the script. Read it once, and review changes to it like code.${signs}${recheck}`,
      remediation,
      evidence,
    };
  }
  return { ...f, severity: step(f.severity ?? "INFO") };
}

export function hookCommands(docs: ParsedDocument[]): RawFinding[] {
  const out: RawFinding[] = [];
  // Codex CLI's [hooks] tables have the same shape: hooks.<Event>[].hooks[].command.
  for (const { doc, event, matcher, hook: h, path } of hookEntries(docs, HOOK_KINDS)) {
    const command = commandText(h);
    if (command !== undefined) {
      out.push(hookCommandFinding(doc, [...path, "command"], event, command, matcher));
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
    "claude-code-plugin",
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
