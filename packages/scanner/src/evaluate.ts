import {
  createAssessmentId,
  REPORT_SCHEMA_VERSION,
  type Finding,
  type ScanResult,
  type SourceStatus,
} from "@nivoryn/shared";
import { isN8nWorkflowData, runRules, summarize, type ParsedDocument } from "@nivoryn/rules";
import type { ConfigSource } from "@nivoryn/shared";
import { PROJECT_CANDIDATES, SUPPORTED_SOURCES_DESCRIPTION } from "./candidates";
import { parseAgentDocument, parseJsonDocument } from "./parse";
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
  "Agent frameworks not listed as supported (e.g. LangChain, CrewAI, OpenAI Agents SDK).",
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
  const outcome = parseJsonDocument(entry.source, text, {
    allowArray: entry.source.kind === "n8n-workflow",
  });
  if (entry.source.kind === "n8n-workflow") {
    if (outcome.ok && isN8nWorkflowData(outcome.doc.data)) return outcome;
    if (entry.probe) return "drop";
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
    return false;
  }
}

/** Pure evaluation: texts in, scan result out. Used for disk scans and in-memory (uploaded) files. */
export function evaluateSources(entries: SourceText[], ctx: EvaluateContext): ScanResult {
  const sources: SourceStatus[] = [];
  const documents: ParsedDocument[] = [];
  for (const entry of entries) {
    if (entry.failure) {
      if (!entry.probe || likelyWorkflowFile(entry.source.displayPath))
        sources.push({ ...entry.source, ...entry.failure });
      continue;
    }
    let outcome = parseSource(entry);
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
      sources.push({ ...entry.source, status: "parsed" });
    } else {
      sources.push({ ...entry.source, status: "parse_error", detail: outcome.detail });
    }
  }

  const { findings, coverage } = runRules({ documents, includeUserConfig: ctx.includeUserConfig });
  const incomplete = sources.filter((s) => s.status !== "parsed");

  // Diagnostic findings make incomplete coverage visible next to real findings.
  const diagnostics: Finding[] = incomplete.map((s, i) => ({
    id: `D-${String(i + 1).padStart(3, "0")}`,
    ruleId: "NIV-000",
    ruleName: "Configuration not evaluated",
    severity: "INFO",
    title: `${s.displayPath} could not be evaluated`,
    description: s.detail ?? "The file could not be evaluated.",
    risk: "Any risky settings in this file are unknown. Treat it as unreviewed, not as safe.",
    remediation: "Fix the file (or its permissions) and re-run the scan, or review it manually.",
    confidence: "high",
    method: "static",
    evidence: [{ file: s.displayPath, snippet: s.detail ?? s.status }],
    verification: "automated",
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
    complete: incomplete.length === 0,
    sources,
    findings: [...findings, ...diagnostics],
    coverage,
    summary: summarize(findings),
    notChecked,
    limitations: LIMITATIONS,
  };
}

/** Classify an uploaded file by its (virtual) path, mirroring disk discovery. */
export function classifyVirtualPath(path: string): Pick<ConfigSource, "kind" | "label"> | null {
  const p = path.replace(/\\/g, "/").replace(/^\.\//, "");
  const name = p.split("/").pop() ?? "";
  for (const c of PROJECT_CANDIDATES)
    if (p === c.relPath || p.endsWith(`/${c.relPath}`)) return { kind: c.kind, label: c.label };
  if (/(^|\/)\.claude\/agents\/[^/]+\.md$/.test(p))
    return { kind: "claude-code-agent", label: "Claude Code subagent definition" };
  if (name === ".claude.json")
    return { kind: "claude-code-user", label: "Claude Code user state (MCP servers)" };
  if (name === "settings.json" && p.includes(".claude/"))
    return { kind: "claude-code-settings", label: "Claude Code settings" };
  if (name === "claude_desktop_config.json")
    return { kind: "claude-desktop", label: "Claude Desktop configuration" };
  if (/(^|\/)(mcp|mcp_config|\.mcp)\.json$/.test(p))
    return { kind: "generic-mcp", label: "MCP configuration" };
  if (name.endsWith(".json")) return { kind: "n8n-workflow", label: "n8n workflow export" };
  return null;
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
