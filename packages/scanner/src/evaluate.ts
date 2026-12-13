import { parse as parseJsonc, type ParseError } from "jsonc-parser";
import {
  createAssessmentId,
  neutralizeText,
  plainSummary,
  REPORT_SCHEMA_VERSION,
  type Finding,
  type ScanResult,
  type SourceStatus,
} from "@nivoryn/shared";
import {
  inventoryOf,
  isN8nWorkflowData,
  isToolListData,
  runRules,
  summarize,
  type ImportedBy,
  type ParsedDocument,
  type SkillFile,
} from "@nivoryn/rules";
import { parseInstructionDocument } from "./instructions";
import { languageOf, lexCode } from "@nivoryn/rules";
import type { ConfigSource } from "@nivoryn/shared";
import { classifyVirtualPath, isRelevantText, SUPPORTED_SOURCES_DESCRIPTION } from "./candidates";
import { parseAgentDocument, parseJsonDocument, parseTomlDocument } from "./parse";
import { parseYamlDocument } from "./yaml";

export { classifyVirtualPath };
import { VERSION } from "./version";

export const MAX_FILE_BYTES = 5 * 1024 * 1024;

export interface ScanOptions {
  path?: string;
  /** Additional files to evaluate (e.g. n8n exports outside the probed directories). */
  files?: string[];
  includeUserConfig?: boolean;
  /** Overrides for tests. */
  home?: string;
  os?: NodeJS.Platform;
  env?: NodeJS.ProcessEnv;
  now?: Date;
}

export class ScanError extends Error {}

export const NOT_CHECKED = [
  "Runtime behaviour of MCP servers and the tools they actually expose (servers are never started).",
  "Source code of MCP servers, plugins or skills, and their dependencies.",
  "OAuth scopes and permissions granted to remote MCP servers and connected SaaS accounts.",
  "Prompt-injection resilience of the agent's prompts and workflows.",
  "Network egress controls enforced outside the configuration (proxies, firewalls, sandboxes).",
  "Managed / enterprise policy files and command-line flags passed when the agent is launched.",
  "Whether configuration files containing secrets are committed to version control.",
  "Agent source code beyond a short list of framework settings: in Python and JavaScript/TypeScript files that import an agent framework or model SDK, only shell and code-execution tools, permission bypasses and hardcoded keys are looked for. Custom tools, data flow, other languages, files over 1 MB and imports after the first 64 KB of a file are not analysed.",
  "The meaning of instruction files (AGENTS.md, CLAUDE.md, rules, skills): they are checked for hidden characters, and commands and skills for the tools their allowed-tools pre-approve, not for what their visible text tells the agent to do.",
  "Shell commands a Claude Code command or skill runs when it is invoked (!`command` lines in its text).",
  "Codex CLI command rules (.codex/rules/*.rules), requirements.toml and command-line flags such as --dangerously-bypass-approvals-and-sandbox.",
  "For n8n: credentials stored in the n8n instance, instance-level settings (N8N_* environment variables), community node code and workflow execution history.",
];

export const LIMITATIONS = [
  "This is a static review of configuration files. It cannot prove that an agent or system is secure.",
  "Absence of findings means no supported rule matched; it does not mean the configuration is safe.",
  "Heuristic findings are inferred from names and patterns and may be false positives; they are labelled as such.",
  "Rules reflect configuration formats documented at the time of release; new product versions may add settings that are not evaluated.",
];

/** A file's text plus where it came from; the unit evaluated by the rule engine. */
export interface SourceText {
  source: ConfigSource;
  text?: string;
  /** Set when the file could not be read; the source is then reported as not evaluated. */
  failure?: { status: "unreadable" | "skipped"; detail: string };
  /** Probed sources are dropped silently if their content is not the expected shape. */
  probe?: boolean;
  /** Dropped silently when the text mentions no setting NIVORYN evaluates (.vscode/settings.json). */
  onlyIfRelevant?: boolean;
  /** Set for a file read because a memory file imports it with `@path`. */
  importedBy?: ImportedBy;
  /** For a SKILL.md: files in its folder that cannot be read as text (listed, never run). */
  skillFiles?: SkillFile[];
}

interface EvaluateContext {
  includeUserConfig: boolean;
  projectName: string;
  projectRoot: string;
  now?: Date;
}

function parseSource(entry: SourceText): ReturnType<typeof parseJsonDocument> | "drop" {
  const text = entry.text ?? "";
  if (entry.source.kind === "claude-code-agent") return parseAgentDocument(entry.source, text);
  if (entry.source.kind === "codex-config" || entry.source.kind === "gemini-command")
    return parseTomlDocument(entry.source, text);
  if (entry.source.kind === "continue-mcp" || entry.source.kind === "goose-config")
    return parseYamlDocument(entry.source, text);
  // Instruction files are plain text: there is nothing to parse and nothing that can fail.
  if (entry.source.kind === "agent-instructions") {
    const doc = parseInstructionDocument(entry.source, text, entry.importedBy);
    if (entry.skillFiles) doc.skillFiles = entry.skillFiles;
    return { ok: true, doc };
  }
  // Agent source code: lexed into code, comments and string literals; nothing is run or imported.
  if (entry.source.kind === "agent-code")
    return {
      ok: true,
      doc: {
        source: entry.source,
        data: lexCode(text, languageOf(entry.source.displayPath) ?? "python"),
        text,
      },
    };
  // A skill's helper script is read as text; nothing in it is parsed or run.
  if (entry.source.kind === "skill-script")
    return { ok: true, doc: { source: entry.source, data: null, text } };
  const probedJson = entry.source.kind === "n8n-workflow" || entry.source.kind === "mcp-tool-list";
  const outcome = parseJsonDocument(entry.source, text, { allowArray: probedJson });
  if (probedJson) {
    // Probed JSON is recognised by its shape, whatever the file is called: an n8n export first,
    // then a list of MCP tool definitions. Anything else is dropped (or reported when explicit).
    if (outcome.ok && isN8nWorkflowData(outcome.doc.data)) {
      if (entry.source.kind === "n8n-workflow") return outcome;
      const source = {
        ...entry.source,
        kind: "n8n-workflow" as const,
        label: "n8n workflow export",
      };
      return { ok: true, doc: { ...outcome.doc, source } };
    }
    if (outcome.ok && isToolListData(outcome.doc.data)) {
      if (entry.source.kind === "mcp-tool-list") return outcome;
      const source = {
        ...entry.source,
        kind: "mcp-tool-list" as const,
        label: entry.source.label.endsWith("(explicit)")
          ? "MCP tool list (explicit)"
          : "MCP tool list",
      };
      return { ok: true, doc: { ...outcome.doc, source } };
    }
    if (entry.probe) return "drop";
    if (entry.source.kind === "mcp-tool-list")
      return outcome.ok
        ? {
            ok: false,
            detail:
              "Not a recognised MCP tool list (no tools array with named tools). The file was not evaluated.",
          }
        : outcome;
    return outcome.ok
      ? {
          ok: false,
          detail:
            "Not a recognised n8n workflow export (no nodes array). The file was not evaluated.",
        }
      : outcome;
  }
  return outcome;
}

/** Probed JSON in a dedicated workflow folder, or named like an n8n export, is reported when it fails. */
function likelyWorkflowFile(displayPath: string): boolean {
  const p = displayPath.replace(/\\/g, "/").toLowerCase();
  return /(^|\/)(workflows|n8n|\.n8n)\//.test(p) || /(n8n|workflow)[^/]*\.json$/.test(p);
}

function isJsonText(text: string): boolean {
  try {
    JSON.parse(text);
    return true;
  } catch {
    // JSON with comments or trailing commas, as the scanner itself reads it (a commented
    // tsconfig.json next to the exports): valid, just not a workflow.
    try {
      const errors: ParseError[] = [];
      parseJsonc(text, errors, { allowTrailingComma: true });
      return errors.length === 0;
    } catch {
      return false;
    }
  }
}

/** The frontmatter name and description of a SKILL.md, read leniently (one-line values only). */
function skillFrontmatter(text: string): { name: string; description: string } {
  const out = { name: "", description: "" };
  if (!/^---\r?\n/.test(text)) return out;
  const end = text.indexOf("\n---", 3);
  const head = text.slice(0, end === -1 ? 4000 : Math.min(end, 8000));
  for (const line of head.split("\n")) {
    const m = /^(name|description)[ \t]*:[ \t]*(.*)$/.exec(line.trim());
    if (m) out[m[1] as "name" | "description"] = m[2]!.replace(/^["']|["']$/g, "").slice(0, 500);
  }
  return out;
}

/**
 * Give each skill helper script the name and description of the skill it belongs to (the SKILL.md
 * in the nearest folder above it), so a rule can tell whether what the script touches is the
 * skill's job.
 */
function attachSkills(documents: ParsedDocument[]): void {
  const skills = new Map<string, { name: string; description: string; file: string }>();
  for (const d of documents) {
    const p = d.source.displayPath.replace(/\\/g, "/");
    if (d.source.kind === "agent-instructions" && p.endsWith("/SKILL.md"))
      skills.set(p.slice(0, -"/SKILL.md".length), { ...skillFrontmatter(d.text), file: p });
  }
  for (const d of documents) {
    if (d.source.kind !== "skill-script") continue;
    let dir = d.source.displayPath.replace(/\\/g, "/");
    for (let cut = dir.lastIndexOf("/"); cut > 0; cut = dir.lastIndexOf("/")) {
      dir = dir.slice(0, cut);
      const skill = skills.get(dir);
      if (skill) {
        d.skill = skill;
        break;
      }
    }
  }
}

/** Pure evaluation: texts in, scan result out. Used for disk scans and in-memory (uploaded) files. */
export function evaluateSources(entries: SourceText[], ctx: EvaluateContext): ScanResult {
  const sources: SourceStatus[] = [];
  const documents: ParsedDocument[] = [];
  for (let entry of entries) {
    if (entry.failure) {
      if (!entry.probe || likelyWorkflowFile(entry.source.displayPath))
        sources.push({ ...entry.source, ...entry.failure });
      continue;
    }
    // A leading byte-order mark (uploaded or pasted text) is not part of the content.
    if (entry.text?.charCodeAt(0) === 0xfeff) entry = { ...entry, text: entry.text.slice(1) };
    if (entry.onlyIfRelevant && !isRelevantText(entry.source.kind, entry.text ?? "")) continue;
    let outcome: ReturnType<typeof parseSource>;
    try {
      outcome = parseSource(entry);
    } catch (e) {
      // A parser must never stop the scan (a file nested deeper than the stack allows, for one).
      outcome = {
        ok: false,
        detail: `The file could not be parsed (${e instanceof RangeError ? "nested too deeply" : "parser error"}). The file was not evaluated.`,
      };
    }
    if (outcome === "drop") {
      // A file in a workflow folder that is not valid JSON is almost certainly a broken export:
      // report it instead of dropping it, so it cannot silently pass a CI gate.
      if (!likelyWorkflowFile(entry.source.displayPath) || isJsonText(entry.text ?? "")) continue;
      outcome = {
        ok: false,
        detail: "Invalid JSON in a workflow folder. The file was not evaluated.",
      };
    }
    if (outcome.ok) {
      documents.push(outcome.doc);
      // The kind can change with the shape (a probed JSON file that is a tool list).
      sources.push({ ...outcome.doc.source, status: "parsed" });
    } else {
      sources.push({ ...entry.source, status: "parse_error", detail: outcome.detail });
    }
  }

  attachSkills(documents);
  const { findings, coverage, failures, truncated } = runRules({
    documents,
    includeUserConfig: ctx.includeUserConfig,
  });
  const incomplete = sources.filter((s) => s.status !== "parsed");

  // Diagnostic findings make incomplete coverage visible next to real findings.
  const diagnostics: Finding[] = incomplete.map((s, i) => ({
    id: `D-${String(i + 1).padStart(3, "0")}`,
    ruleId: "NIV-000",
    ruleName: "Configuration not evaluated",
    severity: "INFO",
    title: neutralizeText(`${s.displayPath} could not be evaluated`),
    description: s.detail ?? "The file could not be evaluated.",
    risk: "Any risky settings in this file are unknown. Treat it as unreviewed, not as safe.",
    remediation: "Fix the file (or its permissions) and re-run the scan, or review it manually.",
    confidence: "high",
    method: "static",
    evidence: [{ file: s.displayPath, snippet: s.detail ?? s.status }],
    verification: "automated",
  }));

  // A rule that stopped on a file leaves that file partly unchecked: visible, and the scan incomplete.
  const ruleDiagnostics: Finding[] = failures.flatMap((f) =>
    f.files.map((file) => ({
      id: "",
      ruleId: "NIV-000",
      ruleName: "Configuration not evaluated",
      severity: "INFO" as const,
      title: `${f.ruleId} could not be evaluated on ${file}`,
      description: `Rule ${f.ruleId} (${f.ruleName}) stopped with an internal error (${f.reason}) on this file, so its result for the file is unknown. The other rules were evaluated.`,
      risk: "Risky settings this rule checks for are unknown in this file. Treat it as unreviewed for this rule, not as safe.",
      remediation:
        "Report the problem to the NIVORYN maintainers (the file itself is not needed: the rule id and the error class are enough to start), and review this file manually for what the rule checks.",
      confidence: "high" as const,
      method: "static" as const,
      evidence: [{ file, snippet: `${f.ruleId}: ${f.reason}` }],
      verification: "automated" as const,
    })),
  );
  const truncationNotices: Finding[] = truncated.map((t) => ({
    id: "",
    ruleId: "NIV-000",
    ruleName: "Configuration not evaluated",
    severity: "INFO" as const,
    title: `${t.omitted} more ${t.ruleId} finding${t.omitted === 1 ? "" : "s"} in ${t.file} not listed`,
    description: `${t.ruleId} (${t.ruleName}) reported more findings in this file than a report lists; the most severe are shown and ${t.omitted} less severe ones are left out.`,
    risk: "The findings that are not listed are as real as the ones that are.",
    remediation: "Fix the listed findings and scan again; the remaining ones will then be listed.",
    confidence: "high" as const,
    method: "static" as const,
    evidence: [{ file: t.file, snippet: `${t.ruleId}: ${t.omitted} not listed` }],
    verification: "automated" as const,
  }));
  const extra = [...ruleDiagnostics, ...truncationNotices].map((f, i) => ({
    ...f,
    id: `D-${String(diagnostics.length + i + 1).padStart(3, "0")}`,
  }));

  const notChecked = [...NOT_CHECKED];
  if (!ctx.includeUserConfig) {
    notChecked.unshift(
      "User-level configuration in the home directory (re-run with --include-user-config to include it).",
    );
  }

  return {
    schemaVersion: REPORT_SCHEMA_VERSION,
    tool: { name: "nivoryn", version: VERSION },
    assessmentId: createAssessmentId(ctx.now),
    createdAt: (ctx.now ?? new Date()).toISOString(),
    project: { name: ctx.projectName, root: ctx.projectRoot },
    scope: {
      includeUserConfig: ctx.includeUserConfig,
      supportedSources: SUPPORTED_SOURCES_DESCRIPTION,
    },
    complete: incomplete.length === 0 && failures.length === 0,
    sources,
    findings: [...findings, ...diagnostics, ...extra],
    coverage,
    summary: summarize(findings),
    plainSummary: plainSummary({
      findings,
      complete: incomplete.length === 0 && failures.length === 0,
      sources,
    }),
    notChecked,
    limitations: LIMITATIONS,
    inventory: safeInventory(documents),
  };
}

/** The inventory never stops a scan: on an internal error it is left empty. */
function safeInventory(documents: ParsedDocument[]): ScanResult["inventory"] {
  try {
    return inventoryOf(documents);
  } catch {
    return {
      mcpServers: [],
      permissions: [],
      hooks: [],
      extensions: [],
      n8nWorkflows: [],
      truncated: true,
    };
  }
}

export const MAX_VIRTUAL_FILES = 25;

/**
 * Scan files held in memory (e.g. sanitized configuration uploaded to the review service).
 * Nothing touches the filesystem. Unrecognised files are reported as not evaluated.
 */
export function scanFiles(
  files: { path: string; content: string }[],
  opts: { projectName?: string; now?: Date } = {},
): ScanResult {
  if (files.length > MAX_VIRTUAL_FILES)
    throw new ScanError(`At most ${MAX_VIRTUAL_FILES} files can be scanned at once.`);
  const entries: SourceText[] = files.map((f) => {
    const displayPath = f.path.replace(/\\/g, "/").replace(/^\/+/, "");
    const cls = classifyVirtualPath(displayPath);
    const source: ConfigSource = {
      displayPath,
      kind: cls?.kind ?? "generic-mcp",
      label: cls?.label ?? "Unrecognised file",
      scope: "project",
    };
    if (!cls)
      return {
        source,
        failure: { status: "skipped", detail: "Unsupported file type; not evaluated." },
      };
    if (Buffer.byteLength(f.content, "utf8") > MAX_FILE_BYTES) {
      return { source, failure: { status: "skipped", detail: "File too large; not evaluated." } };
    }
    return { source, text: f.content };
  });
  return evaluateSources(entries, {
    includeUserConfig: false,
    projectName: opts.projectName ?? "uploaded-configuration",
    projectRoot: "(uploaded files)",
    now: opts.now,
  });
}
