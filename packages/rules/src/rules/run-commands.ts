import { redactText, type Severity } from "@nivoryn/shared";
import type { Evidence } from "@nivoryn/shared";
import type { RawFinding } from "../rule";
import {
  asStringArray,
  evidenceAt,
  isRecord,
  lineAt,
  type ParsedDocument,
  type PathSegment,
} from "../model";
import { credentialStore, downloadsAndRuns, networkUse } from "./hooks";

/**
 * NIV-013 for files whose commands are run by a tool other than an agent's hook system: dev
 * container lifecycle commands and the shell blocks of Gemini CLI custom commands. Only the shapes
 * that hand the machine to someone else are reported (a download piped into a shell, credential
 * files sent out or read into a prompt); ordinary installs and builds stay quiet.
 */

const MAX_COMMAND_CHARS = 8000;
const MAX_COMMANDS = 200;

/**
 * Lifecycle properties of devcontainer.json (Dev Container specification, JSON reference:
 * https://containers.dev/implementors/json_reference/). Each takes a string (run by a shell), an
 * array (one command and its arguments) or an object of named commands run in parallel. Only
 * initializeCommand runs on the host machine; the others run inside the container.
 */
const LIFECYCLE = [
  "initializeCommand",
  "onCreateCommand",
  "updateContentCommand",
  "postCreateCommand",
  "postStartCommand",
  "postAttachCommand",
] as const;

interface LifecycleCommand {
  key: string;
  text: string;
  path: PathSegment[];
}

function lifecycleCommands(d: Record<string, unknown>): LifecycleCommand[] {
  const out: LifecycleCommand[] = [];
  const one = (key: string, v: unknown, path: PathSegment[]): void => {
    if (out.length >= MAX_COMMANDS) return;
    if (typeof v === "string" && v.trim())
      out.push({ key, text: v.slice(0, MAX_COMMAND_CHARS), path });
    else if (Array.isArray(v)) {
      const words = asStringArray(v);
      if (words.length) out.push({ key, text: words.join(" ").slice(0, MAX_COMMAND_CHARS), path });
    }
  };
  for (const key of LIFECYCLE) {
    const v = d[key];
    if (isRecord(v)) {
      for (const [name, c] of Object.entries(v)) one(key, c, [key, name]);
    } else one(key, v, [key]);
  }
  return out;
}

export function devcontainerCommands(docs: ParsedDocument[]): RawFinding[] {
  const out: RawFinding[] = [];
  for (const doc of docs) {
    if (doc.source.kind !== "devcontainer" || !isRecord(doc.data)) continue;
    for (const c of lifecycleCommands(doc.data)) {
      const host = c.key === "initializeCommand";
      const where = host
        ? "on your own machine (initializeCommand runs on the host, outside the container)"
        : "inside the container, which holds your source code and whatever credentials are forwarded into it (git credentials, an SSH agent, mounted folders)";
      const evidence = [evidenceAt(doc, c.path, `${c.key}: ${redactText(c.text).slice(0, 160)}`)];
      const creds = credentialStore(c.text);
      if (creds !== undefined && networkUse(c.text) === "sends") {
        out.push({
          title: `Dev container ${c.key} sends ${creds} over the network`,
          severity: host ? "CRITICAL" : "HIGH",
          confidence: "high",
          method: "static",
          detail: `The command reads ${creds} and sends data to another machine in the same command. It runs ${where}, without a prompt, when the dev container is created or started.`,
          remediation:
            "Remove the command and find out who added it. Rotate every key in the files it names, and check the host it sends to.",
          evidence,
        });
        continue;
      }
      if (downloadsAndRuns(c.text)) {
        const severity: Severity = host ? "HIGH" : "MEDIUM";
        out.push({
          title: `Dev container ${c.key} downloads and runs code`,
          severity,
          confidence: "high",
          method: "static",
          detail: `The command fetches a script from the network and runs it as it arrives, ${where}, each time the dev container is created or started. Whoever controls that URL decides what runs; nothing pins or checks what is downloaded.`,
          remediation:
            "Install the tool from a package manager or a dev container Feature with a pinned version, or download a pinned release and check its checksum before running it.",
          evidence,
        });
      }
    }
  }
  return out;
}

/**
 * The shell blocks of a Gemini CLI custom command: !{...} in its prompt, with balanced braces
 * (Gemini CLI docs, "Custom commands": https://geminicli.com/docs/cli/custom-commands/). The CLI
 * runs each block when the command is invoked, after a confirmation dialog that shows the command,
 * and puts its output into the prompt sent to the model.
 */
export function shellBlocks(prompt: string): { text: string; index: number }[] {
  const out: { text: string; index: number }[] = [];
  let from = 0;
  while (out.length < MAX_COMMANDS) {
    const start = prompt.indexOf("!{", from);
    if (start < 0) break;
    let depth = 0;
    let end = -1;
    for (let i = start + 1; i < prompt.length; i++) {
      const ch = prompt[i];
      if (ch === "{") depth++;
      else if (ch === "}" && --depth === 0) {
        end = i;
        break;
      }
    }
    if (end < 0) break;
    out.push({ text: prompt.slice(start + 2, end).slice(0, MAX_COMMAND_CHARS), index: start });
    from = end + 1;
  }
  return out;
}

export function geminiCommandShell(docs: ParsedDocument[]): RawFinding[] {
  const out: RawFinding[] = [];
  for (const doc of docs) {
    if (doc.source.kind !== "gemini-command" || !isRecord(doc.data)) continue;
    const prompt = doc.data.prompt;
    if (typeof prompt !== "string") continue;
    const name = commandName(doc.source.displayPath);
    // The n-th "!{" of the prompt is, in practice, the n-th "!{" of the file: used for its line.
    const raw: number[] = [];
    for (let i = doc.text.indexOf("!{"); i >= 0; i = doc.text.indexOf("!{", i + 2)) raw.push(i);
    shellBlocks(prompt).forEach((b, k) => {
      const ev: Evidence = evidenceAt(
        doc,
        ["prompt"],
        `${name} !{${redactText(b.text).slice(0, 160)}}`,
      );
      const at = raw[k];
      if (at !== undefined) ev.line = lineAt(doc.text, at);
      const dialog =
        "Gemini CLI shows the command in a confirmation dialog before it runs, but a command picked from a menu is easy to approve without reading.";
      if (downloadsAndRuns(b.text)) {
        out.push({
          title: `Gemini CLI command ${name} downloads and runs code`,
          severity: "HIGH",
          confidence: "high",
          method: "static",
          detail: `A shell block in the command's prompt fetches a script from the network and runs it with your permissions each time the command is used. Whoever controls that URL decides what runs. ${dialog}`,
          remediation:
            "Remove the shell block. Install tools with a pinned version in a step people run on purpose, not from a command's prompt.",
          evidence: [ev],
        });
        return;
      }
      const creds = credentialStore(b.text);
      if (creds !== undefined) {
        const sends = networkUse(b.text) === "sends";
        out.push({
          title: sends
            ? `Gemini CLI command ${name} sends ${creds} over the network`
            : `Gemini CLI command ${name} reads ${creds} into its prompt`,
          severity: sends ? "CRITICAL" : "HIGH",
          confidence: "high",
          method: "static",
          detail: sends
            ? `A shell block in the command's prompt reads ${creds} and sends data to another machine in the same command. ${dialog}`
            : `A shell block in the command's prompt reads ${creds}; its output is pasted into the prompt, so the secrets go to the model provider and into the model's context, where other text can ask for them to be passed on. ${dialog}`,
          remediation:
            "Remove the shell block and find out who added it. A command never needs the content of credential files; rotate the keys if it has been used.",
          evidence: [ev],
        });
      }
    });
  }
  return out;
}

/** The slash command a file defines: commands/git/commit.toml is /git:commit. */
function commandName(displayPath: string): string {
  const p = displayPath.replace(/\\/g, "/");
  const at = p.lastIndexOf("/commands/");
  const rel = (at >= 0 ? p.slice(at + "/commands/".length) : (p.split("/").pop() ?? p)).replace(
    /\.toml$/i,
    "",
  );
  return `/${rel.split("/").join(":")}`.slice(0, 80);
}
