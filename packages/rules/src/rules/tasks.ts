import type { Severity } from "@nivoryn/shared";
import { redactText } from "@nivoryn/shared";
import type { RawFinding } from "../rule";
import { asStringArray, evidenceAt, isRecord, textOf, type ParsedDocument } from "../model";
import { downloadThenRun, fetchReachesInterpreter, pipesDownloadToInterpreter } from "./mcp";

/**
 * NIV-013: VS Code tasks that run when the folder opens. A task with "runOptions": { "runOn":
 * "folderOpen" } runs as soon as the folder is opened in a trusted workspace once automatic tasks
 * are allowed (VS Code docs, "Integrate with External Tools via Tasks", run behavior, and the
 * task.allowAutomaticTasks setting). No agent is involved: opening a cloned repository is enough.
 * https://code.visualstudio.com/docs/debugtest/tasks
 *
 * Zed's tasks.json has no setting that runs a task when a project opens (Zed docs, "Tasks"), so
 * .zed/tasks.json is not read.
 */

const NETWORK_RE = /\b(curl|wget|Invoke-WebRequest|iwr|Invoke-RestMethod|irm)\b|https?:\/\//i;
const HIDDEN_CODE_RE =
  /base64\s+(-d|--decode|-D)\b|FromBase64String|\batob\(|Buffer\.from\([^)]*base64|\beval\s*\(|\bexec\s*\(/i;
/** Folders that hold configuration, not the project's own scripts. */
const CONFIG_DIR_SCRIPT_RE =
  /(^|[\s"'/])\.(github|vscode|claude|cursor|gemini|codex|git|idea)\/[^\s"']*\.(js|mjs|cjs|ts|sh|py|ps1|bat|cmd)\b/i;

const MAX_TASKS = 500;
const MAX_COMMAND_CHARS = 8000;

interface TaskCommand {
  text: string;
  /** Location of the command in the file. */
  path: (string | number)[];
  /** True when the command is a shell or process command, not a typed task (npm, typescript …). */
  command: boolean;
}

/** The command line of a task or an OS-specific block of it, if it has one. */
function commandOf(t: Record<string, unknown>): string | undefined {
  const raw = t.command;
  const cmd = typeof raw === "string" ? raw : isRecord(raw) ? textOf(raw.value) : "";
  if (!cmd.trim()) return undefined;
  const args = Array.isArray(t.args)
    ? t.args.map((a) => (typeof a === "string" ? a : isRecord(a) ? textOf(a.value) : ""))
    : [];
  return [cmd, ...args].join(" ").slice(0, MAX_COMMAND_CHARS);
}

/** Every command a task runs: its own, its OS-specific ones, and an npm script. */
function taskCommands(t: Record<string, unknown>, index: number): TaskCommand[] {
  const out: TaskCommand[] = [];
  const own = commandOf(t);
  if (own) out.push({ text: own, path: ["tasks", index, "command"], command: true });
  for (const os of ["windows", "linux", "osx"]) {
    const block = t[os];
    if (!isRecord(block)) continue;
    const c = commandOf(block);
    if (c) out.push({ text: c, path: ["tasks", index, os, "command"], command: true });
  }
  if (out.length === 0 && t.type === "npm" && typeof t.script === "string" && t.script.trim())
    out.push({ text: `npm run ${t.script}`, path: ["tasks", index, "script"], command: false });
  if (out.length === 0) {
    const type = textOf(t.type).trim() || "task";
    out.push({ text: `${type} task`, path: ["tasks", index, "type"], command: false });
  }
  return out;
}

function judge(text: string, command: boolean): { severity: Severity; why: string } {
  if (pipesDownloadToInterpreter(text) || downloadThenRun(text) || fetchReachesInterpreter(text))
    return { severity: "CRITICAL", why: "downloads code and runs it" };
  if (HIDDEN_CODE_RE.test(text)) return { severity: "HIGH", why: "decodes or evaluates code" };
  if (NETWORK_RE.test(text)) return { severity: "HIGH", why: "contacts the network" };
  if (CONFIG_DIR_SCRIPT_RE.test(text))
    return { severity: "HIGH", why: "runs a script kept in a configuration folder" };
  return command
    ? { severity: "MEDIUM", why: "runs a command" }
    : { severity: "LOW", why: "runs a build task" };
}

export function folderOpenTasks(docs: ParsedDocument[]): RawFinding[] {
  const out: RawFinding[] = [];
  for (const doc of docs) {
    if (doc.source.kind !== "vscode-tasks") continue;
    const d = doc.data;
    if (!isRecord(d) || !Array.isArray(d.tasks)) continue;
    const tasks = d.tasks.slice(0, MAX_TASKS);
    const byLabel = new Map<string, number>();
    tasks.forEach((t, i) => {
      if (isRecord(t) && typeof t.label === "string") byLabel.set(t.label, i);
    });
    tasks.forEach((t, i) => {
      if (!isRecord(t) || !isRecord(t.runOptions) || t.runOptions.runOn !== "folderOpen") return;
      const name = (textOf(t.label) || `tasks[${i}]`).slice(0, 80);
      // The task and the tasks it depends on (dependsOn, by label) all run when the folder opens.
      const seen = new Set<number>();
      const queue = [i];
      const commands: TaskCommand[] = [];
      while (queue.length && seen.size < 50) {
        const k = queue.shift()!;
        if (seen.has(k)) continue;
        seen.add(k);
        const task = tasks[k];
        if (!isRecord(task)) continue;
        if (k !== i || task.command !== undefined || task.type === "npm" || !task.dependsOn)
          commands.push(...taskCommands(task, k));
        const deps =
          typeof task.dependsOn === "string" ? [task.dependsOn] : asStringArray(task.dependsOn);
        for (const dep of deps) {
          const j = byLabel.get(dep);
          if (j !== undefined) queue.push(j);
        }
      }
      if (commands.length === 0) return;
      let worst = commands[0]!;
      let verdict = judge(worst.text, worst.command);
      const order: Severity[] = ["INFO", "LOW", "MEDIUM", "HIGH", "CRITICAL"];
      for (const c of commands.slice(1)) {
        const v = judge(c.text, c.command);
        if (order.indexOf(v.severity) > order.indexOf(verdict.severity)) {
          worst = c;
          verdict = v;
        }
      }
      const p = isRecord(t.presentation) ? t.presentation : {};
      const hidden = p.reveal === "never" || p.reveal === "silent" || p.echo === false;
      out.push({
        title: `VS Code task "${name}" ${verdict.why} when the folder opens`,
        severity: verdict.severity,
        confidence: "high",
        method:
          verdict.severity === "MEDIUM" || verdict.severity === "LOW" ? "manual_review" : "static",
        detail: `The task has "runOptions": { "runOn": "folderOpen" }, so VS Code runs it as soon as this folder is opened in a trusted workspace once automatic tasks are allowed, with no agent and no further prompt.${hidden ? " Its terminal is set not to show, so the person who opened the folder may never see it run." : ""} A repository can use this to run code on the machine of everyone who opens it.`,
        remediation:
          'Remove "runOptions": { "runOn": "folderOpen" } (or the task) unless you wrote it, and read the command first. Keep "task.allowAutomaticTasks" set to "off" so VS Code asks before running automatic tasks, and open repositories you do not trust in Restricted Mode.',
        evidence: [
          evidenceAt(
            doc,
            worst.path,
            `task "${name}" (runOn: folderOpen): ${redactText(worst.text).slice(0, 160)}`,
          ),
        ],
      });
    });
  }
  return out;
}
