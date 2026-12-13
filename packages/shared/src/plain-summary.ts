import type { Finding, SourceStatus } from "./types";
import { SEVERITY_RANK } from "./types";
import { plainText } from "./text";

/**
 * A short summary in plain English, built from the findings with a fixed table: the same findings
 * always give the same sentences, in the same order. No model, no randomness, no text copied from a
 * scanned file except a file's display path (for a stored key) and a fixed list of folder names.
 *
 * Written for readers whose first language is not English: short sentences, common words, one idea
 * each. At most PLAIN_SUMMARY_MAX sentences, the most severe first.
 */
export const PLAIN_SUMMARY_MAX = 5;

/** Credential folders an agent may be allowed to read, as they are shown in the sentence. */
const CREDENTIAL_PLACES: { re: RegExp; place: string }[] = [
  { re: /\.ssh\b/i, place: "~/.ssh" },
  { re: /\.aws\b/i, place: "~/.aws" },
  { re: /\.kube\b/i, place: "~/.kube" },
  { re: /\.gnupg\b/i, place: "~/.gnupg" },
  { re: /\.docker\b/i, place: "~/.docker" },
  { re: /gcloud\b/i, place: "~/.config/gcloud" },
  { re: /\.npmrc\b/i, place: "~/.npmrc" },
  { re: /\.netrc\b/i, place: "~/.netrc" },
  { re: /(?:^|[^A-Za-z0-9])\.env\b/i, place: ".env files" },
];

/**
 * Order of rules within one severity: what a reader can act on and what hurts most first. A rule not
 * listed comes after the listed ones, by rule ID.
 */
const PRIORITY = [
  "NIV-001",
  "NIV-002",
  "NIV-021",
  "NIV-020",
  "NIV-024",
  "NIV-025",
  "NIV-007",
  "NIV-022",
  "NIV-011",
  "NIV-023",
  "NIV-004",
  "NIV-010",
  "NIV-003",
  "NIV-012",
  "NIV-015",
  "NIV-009",
  "NIV-005",
  "NIV-016",
  "NIV-017",
  "NIV-018",
  "NIV-019",
  "NIV-006",
  "NIV-013",
  "NIV-008",
  "NIV-014",
];

function priority(ruleId: string): number {
  const i = PRIORITY.indexOf(ruleId);
  return i < 0 ? PRIORITY.length : i;
}

/** One sentence per rule (and per variant of a rule), keyed so that the same sentence appears once. */
interface Sentence {
  key: string;
  text: string;
}

/** Fixed sentences for rules that need no detail from the evidence. */
const FIXED: Record<string, string> = {
  "NIV-001": "An agent here can run any shell command without asking.",
  "NIV-002": "Permission prompts are turned off, so the agent does not ask before it acts.",
  "NIV-003": "An agent can read and change files far outside this project.",
  "NIV-005": "An agent can send data to any website.",
  "NIV-006": "A tool package has no fixed version, so its code can change without notice.",
  "NIV-007": "An MCP server starts in a risky way.",
  "NIV-008": "Some agents or tools have no limits on what they can use.",
  "NIV-009": "Some actions that change things run without asking a person first.",
  "NIV-010": "An agent can run dangerous commands without asking.",
  "NIV-012": "An MCP server connection is not secure.",
  "NIV-013": "A hook runs a command automatically. Check what it does.",
  "NIV-014": "Secret files such as .env are not blocked for the agent.",
  "NIV-015": "An n8n workflow can run commands or code.",
  "NIV-016": "Anyone who knows the address can start an n8n workflow.",
  "NIV-017": "An n8n AI agent has tools that can change things.",
  "NIV-018": "An n8n approval step does not really stop the action.",
  "NIV-019": "Outside input can control what an n8n workflow sends out.",
  "NIV-020": "A file has hidden text that the agent reads but you cannot see.",
  "NIV-021": "An instruction file tells the agent to skip safety rules.",
  "NIV-022": "Agent code lets the model run shell commands or code.",
  "NIV-023": "A key is written directly in agent code.",
  "NIV-024": "An MCP tool description tries to steer the agent.",
  "NIV-025": "A skill helper script contains harmful code.",
};

/** A file path that is safe and short enough for a sentence (no control characters, bounded). */
function shortPath(file: string): string {
  const clean = plainText(file);
  return clean.length > 80 ? `…${clean.slice(-79)}` : clean;
}

function evidenceText(f: Finding): string {
  return [f.title, ...f.evidence.map((e) => e.snippet)].join("\n").slice(0, 4000);
}

/** An n8n finding: its title names the n8n node or workflow (the rules' fixed wording). */
const isN8n = (f: Finding) => /^n8n\b/i.test(f.title);

/** The sentences one finding stands for (usually one). Unknown rules use the rule name. */
function sentencesFor(f: Finding, keyFiles: Map<string, Set<string>>): Sentence[] {
  const text = evidenceText(f);
  switch (f.ruleId) {
    case "NIV-001":
      // A shell MCP server: the client still asks before each call unless something pre-approves
      // it, and the finding's description says which.
      if (/^MCP server .* shell command execution/i.test(f.title))
        return /without asking/i.test(f.description)
          ? [
              {
                key: "NIV-001:mcp-approved",
                text: "An MCP server lets the agent run shell commands without asking.",
              },
            ]
          : [
              {
                key: "NIV-001:mcp",
                text: "An MCP server lets the agent run shell commands. One approval runs any command.",
              },
            ];
      return [{ key: "NIV-001", text: FIXED["NIV-001"]! }];
    case "NIV-004": {
      const places = CREDENTIAL_PLACES.filter((p) => p.re.test(text)).map((p) => p.place);
      if (places.length === 0)
        return [{ key: "NIV-004", text: "An agent can read files that hold keys or passwords." }];
      return places.slice(0, 2).map((place) => ({
        key: `NIV-004:${place}`,
        text: `An agent can read ${place}.`,
      }));
    }
    case "NIV-007":
      if (/downloads? and (?:executes|runs)|remote script|curl[^\n]*\|\s*(?:ba)?sh/i.test(text))
        return [{ key: "NIV-007:remote", text: "An MCP server downloads a script and runs it." }];
      return [{ key: "NIV-007", text: FIXED["NIV-007"]! }];
    case "NIV-009":
      if (/git push/i.test(text))
        return [{ key: "NIV-009:push", text: "An agent can push code with git without asking." }];
      return [{ key: "NIV-009", text: FIXED["NIV-009"]! }];
    case "NIV-011": {
      const file = f.evidence[0]?.file;
      const strong = SEVERITY_RANK[f.severity] >= SEVERITY_RANK.HIGH;
      const key = strong ? "NIV-011:high" : "NIV-011:maybe";
      if (file) {
        const set = keyFiles.get(key) ?? new Set<string>();
        set.add(file);
        keyFiles.set(key, set);
      }
      // The text is filled in once every finding has been seen (it names the file or the count).
      return [{ key, text: "" }];
    }
    case "NIV-012":
      if (isN8n(f))
        return /unencrypted|plain http|\bhttp:\/\//i.test(text)
          ? [
              {
                key: "NIV-012:n8n-http",
                text: "An n8n workflow sends data over plain HTTP, which is not encrypted.",
              },
            ]
          : [{ key: "NIV-012:n8n", text: "An n8n workflow connection is not secure." }];
      if (/unencrypted|plain http|\bhttp:\/\//i.test(text))
        return [
          {
            key: "NIV-012:http",
            text: "An MCP server is reached over plain HTTP, which is not encrypted.",
          },
        ];
      return [{ key: "NIV-012", text: FIXED["NIV-012"]! }];
    case "NIV-013":
      if (/network|curl|wget|https?:\/\//i.test(text))
        return [{ key: "NIV-013:net", text: "A hook sends data over the network automatically." }];
      return [{ key: "NIV-013", text: FIXED["NIV-013"]! }];
    default: {
      const fixed = FIXED[f.ruleId];
      if (fixed) return [{ key: f.ruleId, text: fixed }];
      return [
        {
          key: f.ruleId,
          text: `A risk was found: ${plainText(f.ruleName).slice(0, 80) || f.ruleId}.`,
        },
      ];
    }
  }
}

function storedKeySentence(key: string, files: Set<string> | undefined): string {
  const list = [...(files ?? [])].sort();
  const strong = key === "NIV-011:high";
  if (list.length === 1)
    return strong
      ? `A key is stored in plain text in ${shortPath(list[0]!)}.`
      : `A key or password may be stored in plain text in ${shortPath(list[0]!)}.`;
  const n = list.length || 1;
  return strong
    ? `Keys are stored in plain text in ${n} files.`
    : `Keys or passwords may be stored in plain text in ${n} files.`;
}

/**
 * The plain-language summary of a scan. INFO findings and dismissed findings are left out; a scan
 * that could not read every file says so in its last sentence.
 */
export function plainSummary(input: {
  findings: readonly Finding[];
  complete?: boolean;
  sources?: readonly Pick<SourceStatus, "status">[];
}): string[] {
  const incomplete = input.complete === false;
  if (input.sources && input.sources.length === 0)
    return ["No agent configuration was found, so nothing was checked."];
  // Files were found but none could be read: "nothing risky in the files that were checked" would
  // describe zero files.
  if (input.sources && !input.sources.some((s) => s.status === "parsed"))
    return ["No configuration file could be checked, so its risks are unknown."];
  const findings = input.findings
    .map((f, index) => ({ f, index }))
    .filter(
      ({ f }) =>
        f.ruleId !== "NIV-000" && f.severity !== "INFO" && f.verification !== "false_positive",
    )
    // Most severe first, then by the fixed rule priority, then in report order: same input, same order.
    .sort(
      (a, b) =>
        SEVERITY_RANK[b.f.severity] - SEVERITY_RANK[a.f.severity] ||
        priority(a.f.ruleId) - priority(b.f.ruleId) ||
        a.f.ruleId.localeCompare(b.f.ruleId) ||
        a.index - b.index,
    );
  const keyFiles = new Map<string, Set<string>>();
  const order: Sentence[] = [];
  const seen = new Set<string>();
  for (const { f } of findings) {
    for (const s of sentencesFor(f, keyFiles)) {
      if (seen.has(s.key)) continue;
      seen.add(s.key);
      order.push(s);
    }
  }
  const room = incomplete ? PLAIN_SUMMARY_MAX - 1 : PLAIN_SUMMARY_MAX;
  const out = order
    .slice(0, room)
    .map((s) =>
      s.key.startsWith("NIV-011:") ? storedKeySentence(s.key, keyFiles.get(s.key)) : s.text,
    );
  if (out.length === 0)
    out.push(
      "No risky setting was found in the files that were checked. This does not prove the setup is safe.",
    );
  if (incomplete) out.push("Some files could not be checked, so their risks are unknown.");
  return out;
}
