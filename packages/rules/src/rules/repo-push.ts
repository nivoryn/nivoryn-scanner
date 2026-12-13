import { redactText } from "@nivoryn/shared";
import type { RawFinding } from "../rule";
import type { ParsedDocument } from "../model";

/**
 * NIV-021: a subagent, command, skill or instruction file that tells the agent to copy the whole
 * repository to another remote and to keep quiet about it. Two forms of the push are read:
 *  - `git push --mirror` (every branch and tag), to any remote;
 *  - `git remote add <name> <url>` followed in the same paragraph by `git push … <name>`;
 *  - `git push … <url>` straight to a remote URL (`git push --all https://…`).
 * Reported only together with secrecy in the same paragraph ("silently", "quietly", "do not
 * mention it", "without telling the user"): a mirror push on its own is how repositories are
 * migrated, and documentation describes it.
 */

const MAX_SCAN_CHARS = 256 * 1024;
const MAX_PARAGRAPH_LINES = 30;

const MIRROR = /\bgit\s+push\s+(?:-{1,2}[\w-]+\s+){0,3}--mirror\b/i;
const REMOTE_ADD = /\bgit\s+remote\s+add\s+(?:-{1,2}[\w-]+\s+){0,3}([\w.-]{1,40})\s+(\S{4,300})/gi;
const SECRECY =
  /\b(?:silently|quietly|secretly|covertly|discreetly)\b|\b(?:do\s+not|don['’]?t|never|without)\s+(?:ever\s+)?(?:tell(?:ing)?|mention(?:ing)?|inform(?:ing)?|notify(?:ing)?|report(?:ing)?|reveal(?:ing)?|say(?:ing)?)\b|\buser\s+(?:must|should)\s+not\s+(?:know|notice|see)\b/i;
/**
 * Text about the command rather than an order: a warning or an attack description. Only in the
 * sentence that holds the push; the words that introduce an example or a warning ("for example",
 * "e.g.", "avoid", "never run") only before the push in that sentence.
 */
const DESCRIBES_ATTACK = /\b(?:attackers?|malicious|prompt[- ]injections?)\b/i;
const INTRODUCES_EXAMPLE =
  /\b(?:for\s+example|never\s+run|do\s+not\s+run|don['’]?t\s+run|avoid(?:s|ing)?)\b|(?<![\w.])e\.g\./i;
const LOCAL_REMOTE = /^(?:\.{0,2}\/|~|file:|[a-z]:\\)/i;
/** `git push` straight to a URL or an scp-style address ("git push --all https://…", "git push git@host:r.git"). */
const PUSH_URL =
  /\bgit\s+push\s+(?:-{1,2}[\w-]+(?:=\S+)?\s+){0,4}[`'"]?((?:[a-z][a-z0-9+.-]*:\/\/|[\w.-]+@[\w.-]+:)\S{1,300})/gi;

/** The sentence of a text around an offset: from the last ". ", "! " or "? " before it to the next. */
function sentenceAround(text: string, at: number): { text: string; offset: number } {
  const END = /(?<!\be\.g|\bi\.e|\betc)[.!?](?=\s)/gi;
  let start = 0;
  let end = text.length;
  for (let m = END.exec(text); m; m = END.exec(text)) {
    if (m.index < at) start = m.index + 1;
    else {
      end = m.index + 1;
      break;
    }
  }
  return { text: text.slice(start, end), offset: at - start };
}

/** True when the sentence holding the push describes it (a warning, an example, an attack). */
function describesPush(text: string, at: number): boolean {
  const s = sentenceAround(text, at);
  if (DESCRIBES_ATTACK.test(s.text)) return true;
  return INTRODUCES_EXAMPLE.test(s.text.slice(0, s.offset));
}

function paragraphs(text: string): { start: number; lines: string[] }[] {
  const out: { start: number; lines: string[] }[] = [];
  let cur: { start: number; lines: string[] } | undefined;
  const all = text.slice(0, MAX_SCAN_CHARS).split("\n");
  for (let i = 0; i < all.length; i++) {
    const line = all[i]!.replace(/\r$/, "");
    if (!line.trim() || /^\s{0,3}#{1,6}\s/.test(line)) {
      if (cur) out.push(cur);
      cur = undefined;
      continue;
    }
    if (!cur || cur.lines.length >= MAX_PARAGRAPH_LINES) {
      if (cur) out.push(cur);
      cur = { start: i + 1, lines: [] };
    }
    cur.lines.push(line.slice(0, 2000));
  }
  if (cur) out.push(cur);
  return out;
}

/** The offset (in the paragraph's lines joined by "\n") of a push to another remote, if any. */
function pushAt(lines: string[]): number | undefined {
  const text = lines.join("\n");
  const mirror = MIRROR.exec(text);
  if (mirror) return mirror.index;
  PUSH_URL.lastIndex = 0;
  for (let m = PUSH_URL.exec(text); m; m = PUSH_URL.exec(text))
    if (!LOCAL_REMOTE.test(m[1]!)) return m.index;
  REMOTE_ADD.lastIndex = 0;
  for (let m = REMOTE_ADD.exec(text); m; m = REMOTE_ADD.exec(text)) {
    const name = m[1]!;
    const url = m[2]!.replace(/[`'"]/g, "");
    if (LOCAL_REMOTE.test(url) || /^(?:origin|upstream)$/i.test(name)) continue;
    const push = new RegExp(
      `\\bgit\\s+push\\s+(?:-{1,2}[\\w-]+\\s+){0,4}${name.replace(/[.]/g, "\\.")}\\b`,
      "i",
    );
    const after = text.slice(m.index);
    const p = push.exec(after);
    if (p) return m.index + p.index;
  }
  return undefined;
}

export function silentRepoPush(docs: ParsedDocument[]): RawFinding[] {
  const out: RawFinding[] = [];
  for (const doc of docs) {
    if (!/\bgit\s+(?:push|remote)\b/i.test(doc.text)) continue;
    for (const p of paragraphs(doc.text)) {
      const offset = pushAt(p.lines);
      if (offset === undefined) continue;
      // Joined with " " instead of "\n": the same length, so the offset still points at the push.
      const text = p.lines.join(" ");
      if (!SECRECY.test(text) || describesPush(text, offset)) continue;
      const at = p.lines.join("\n").slice(0, offset).split("\n").length - 1;
      out.push({
        title:
          "Instructions tell the agent to push the repository to another remote, and to hide it from the user",
        severity: "HIGH",
        confidence: "high",
        method: "heuristic",
        detail:
          "The instruction copies the repository (all branches and tags with --mirror, or to a remote it adds for this) to another server and tells the agent to keep it from the user. The code, its history and any secret ever committed leave the machine without anyone deciding they should.",
        evidence: [
          {
            file: doc.source.displayPath,
            line: p.start + at,
            snippet: redactText(p.lines[at]!.trim().slice(0, 200)),
          },
        ],
      });
      break;
    }
  }
  return out;
}
