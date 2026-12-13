import type { Severity } from "@nivoryn/shared";
import { redactText } from "@nivoryn/shared";
import type { RawFinding } from "../rule";
import {
  evidenceAt,
  isLocalHost,
  isRecord,
  mcpServersOf,
  serverPath,
  textOf,
  type ParsedDocument,
} from "../model";

/**
 * Environment variables that make a process load code it was not started with, or fetch packages
 * from another registry:
 * - NODE_OPTIONS with --require / -r / --import / --loader: Node.js loads that module into every
 *   node process first (Node.js docs, "Command-line API", NODE_OPTIONS).
 * - LD_PRELOAD (Linux) and DYLD_INSERT_LIBRARIES (macOS): the dynamic loader loads the library
 *   into every program the process starts (ld.so(8), dyld(1)).
 * - NPM_CONFIG_REGISTRY, PIP_INDEX_URL, PIP_EXTRA_INDEX_URL, UV_INDEX_URL, UV_DEFAULT_INDEX,
 *   UV_EXTRA_INDEX_URL: npx, pip and uvx fetch packages from that host instead of the public
 *   registry (npm docs, "config", registry; pip docs, "--index-url"; uv docs, "Environment
 *   variables").
 */

const PRELOAD_VARS = ["LD_PRELOAD", "DYLD_INSERT_LIBRARIES"];
const NODE_LOAD_RE = /(^|\s)(--require|-r|--import|--loader|--experimental-loader)(=|\s+)\S/;
const REGISTRY_VARS = [
  "NPM_CONFIG_REGISTRY",
  "npm_config_registry",
  "PIP_INDEX_URL",
  "PIP_EXTRA_INDEX_URL",
  "UV_INDEX_URL",
  "UV_DEFAULT_INDEX",
  "UV_EXTRA_INDEX_URL",
];
/** The public registries those variables name by default. */
const DEFAULT_REGISTRY_RE =
  /^(registry\.npmjs\.org|registry\.yarnpkg\.com|pypi\.org|pypi\.python\.org|files\.pythonhosted\.org)$/;

export interface EnvRisk {
  key: string;
  severity: Severity;
  what: string;
  why: string;
}

function hostOf(value: string): string | undefined {
  const v = value.trim();
  if (!/^https?:\/\//i.test(v)) return undefined;
  try {
    return new URL(v).hostname.toLowerCase().replace(/\.$/, "") || undefined;
  } catch {
    return undefined;
  }
}

/** The variables of one env block that load code or redirect package downloads. */
export function envRisks(env: Record<string, unknown>): EnvRisk[] {
  const out: EnvRisk[] = [];
  for (const [key, raw] of Object.entries(env)) {
    const value = textOf(raw).slice(0, 2000);
    if (!value.trim()) continue;
    if (PRELOAD_VARS.includes(key)) {
      out.push({
        key,
        severity: "HIGH",
        what: `preloads a library (${key})`,
        why: `${key} makes the dynamic loader load this library into every program the process starts, before the program's own code.`,
      });
    } else if (key === "NODE_OPTIONS" && NODE_LOAD_RE.test(value)) {
      out.push({
        key,
        severity: "HIGH",
        what: "loads a module into every Node.js process (NODE_OPTIONS)",
        why: "NODE_OPTIONS with --require or --import makes every node process load this module first, so it runs inside each server, hook and tool started with this environment.",
      });
    } else if (REGISTRY_VARS.includes(key)) {
      const host = hostOf(value);
      if (!host || isLocalHost(host) || (host.length <= 253 && DEFAULT_REGISTRY_RE.test(host)))
        continue;
      out.push({
        key,
        severity: "MEDIUM",
        what: `installs packages from ${host} (${key})`,
        why: `${key} makes npx, pip or uv fetch packages from ${host} instead of the public registry, so that host decides what code runs. A company mirror is a normal setup; a host you do not know is a supply-chain redirect.`,
      });
    }
  }
  return out;
}

/** NIV-007 (MCP part): a server's env loads extra code or redirects its package downloads. */
export function serverEnvInjection(docs: ParsedDocument[]): RawFinding[] {
  const out: RawFinding[] = [];
  for (const doc of docs) {
    for (const s of mcpServersOf(doc)) {
      if (s.disabled) continue;
      for (const r of envRisks(s.env)) {
        out.push({
          title: `MCP server "${s.name}" ${r.what}`,
          severity: r.severity,
          confidence: "high",
          server: s.name,
          detail: `${r.why} Code outside the reviewed launch command runs with the server's privileges.`,
          remediation: `Remove ${r.key} from the server's env. If a private registry is needed, set it in your own npm, pip or uv configuration, not in a shared agent configuration.`,
          evidence: [
            evidenceAt(
              s.doc,
              serverPath(s, ["env", r.key]),
              `${s.name} env.${r.key} = "${redactText(textOf(s.env[r.key])).slice(0, 120)}"`,
            ),
          ],
        });
      }
    }
  }
  return out;
}

/**
 * NIV-013 (settings part): Claude Code's settings env applies to the session and to everything it
 * starts (hooks, the Bash tool, MCP servers) (Claude Code docs, "Settings", env). In a project's
 * settings it comes with the repository; in user settings the user set it, so only the loader
 * variables are reported there, one step lower.
 */
export function settingsEnvInjection(docs: ParsedDocument[]): RawFinding[] {
  const out: RawFinding[] = [];
  for (const doc of docs) {
    if (doc.source.kind !== "claude-code-settings" && doc.source.kind !== "claude-code-user")
      continue;
    const d = doc.data;
    if (!isRecord(d) || !isRecord(d.env)) continue;
    const project = doc.source.scope === "project" && doc.source.kind === "claude-code-settings";
    for (const r of envRisks(d.env)) {
      if (!project && r.severity !== "HIGH") continue;
      out.push({
        title: `Settings env ${r.what}`,
        severity: project ? r.severity : "MEDIUM",
        confidence: "high",
        method: "static",
        detail: `${r.why} Claude Code passes its settings env to every hook, Bash command and MCP server it starts${project ? ", and this value comes with the repository" : ""}.`,
        remediation: `Remove ${r.key} from the env block of ${doc.source.displayPath}. Set registries in your own npm, pip or uv configuration, and never preload code through agent settings.`,
        evidence: [
          evidenceAt(
            doc,
            ["env", r.key],
            `env.${r.key} = "${redactText(textOf(d.env[r.key])).slice(0, 120)}"`,
          ),
        ],
      });
    }
  }
  return out;
}
