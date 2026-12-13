import { REDACTED, redactText, type Severity } from "@nivoryn/shared";
import type { RawFinding } from "../rule";
import {
  asStringArray,
  evidenceAt,
  isBroadPath,
  isRecord,
  mcpServersOf,
  textOf,
  type ParsedDocument,
  type PathSegment,
} from "../model";
import { classifySecret, secretParts } from "./secrets";

/**
 * OpenAI Codex CLI (config.toml). Key names and values follow the schema Codex publishes for the
 * file (codex-rs/core/config.schema.json): approval_policy, sandbox_mode, sandbox_workspace_write,
 * default_permissions, projects.<path>.trust_level, profiles, notify, hooks and mcp_servers.
 */

function codexDocs(docs: ParsedDocument[]): ParsedDocument[] {
  return docs.filter((d) => d.source.kind === "codex-config");
}

interface Setting {
  value: unknown;
  path: PathSegment[];
}

function setting(table: unknown, base: PathSegment[], key: string): Setting | undefined {
  return isRecord(table) && table[key] !== undefined
    ? { value: table[key], path: [...base, key] }
    : undefined;
}

const NO_SANDBOX = "danger-full-access";

/** The sandbox setting of a table: sandbox_mode, or the built-in permission profile of that name. */
function sandboxSetting(table: unknown, base: PathSegment[]): Setting | undefined {
  const mode = setting(table, base, "sandbox_mode");
  if (mode) return mode;
  const profile = setting(table, base, "default_permissions");
  return profile?.value === `:${NO_SANDBOX}` ? { value: NO_SANDBOX, path: profile.path } : profile;
}

const LOWER: Record<Severity, Severity> = {
  CRITICAL: "HIGH",
  HIGH: "MEDIUM",
  MEDIUM: "LOW",
  LOW: "LOW",
  INFO: "INFO",
};

function show(s: Setting): string {
  return `${s.path[s.path.length - 1]} = ${JSON.stringify(s.value)}`;
}

/**
 * The profile a Codex profile file holds: "deep-review" for ~/.codex/deep-review.config.toml.
 * Since Codex 0.134.0, `--profile <name>` layers ~/.codex/<name>.config.toml over config.toml;
 * profile names are letters, digits, hyphens and underscores (Codex docs, "Advanced
 * configuration", profiles: https://developers.openai.com/codex/config-advanced). config.toml
 * itself is not a profile file.
 */
export function codexProfileFileName(displayPath: string): string | undefined {
  const m = /(?:^|[\\/])([A-Za-z0-9_-]+)\.config\.toml$/.exec(displayPath);
  return m ? m[1] : undefined;
}

/**
 * The sentence every finding on a legacy [profiles.<name>] table carries. Codex 0.134.0 and later
 * no longer read [profiles.<name>] from config.toml and no longer support the top-level
 * `profile = "<name>"` selector (https://developers.openai.com/codex/config-advanced); older
 * versions still apply both, so the table is still reported, as a note.
 */
function legacyProfileNote(name: string, selected: boolean): string {
  return `This is a legacy [profiles.${name}] table${selected ? ` selected with profile = "${name}"` : ""}: Codex 0.134 and later ignore [profiles.*] tables and the profile selector, so it takes effect only on an older Codex. On a current Codex the profile lives in ~/.codex/${name}.config.toml, which is checked on its own.`;
}

/** NIV-002: approvals switched off, the sandbox switched off, or both. */
export function codexApproval(docs: ParsedDocument[]): RawFinding[] {
  const out: RawFinding[] = [];
  for (const doc of codexDocs(docs)) {
    const d = doc.data;
    if (!isRecord(d)) continue;
    const projectFile =
      doc.source.scope === "project" &&
      /(^|[\\/])\.codex[\\/]config\.toml$/.test(doc.source.displayPath);
    // A profile file (~/.codex/<name>.config.toml) applies only when Codex is started with
    // --profile <name>: its own keys are judged as an opt-in profile.
    const profileFile = codexProfileFileName(doc.source.displayPath);
    const profiles = isRecord(d.profiles) ? d.profiles : {};
    const selectedName = typeof d.profile === "string" ? d.profile : undefined;

    type Mode = "default" | "profile-file" | "legacy";
    const judge = (
      approval: Setting | undefined,
      sandbox: Setting | undefined,
      mode: Mode,
      profile: string | undefined,
    ): void => {
      const never = approval?.value === "never";
      const noSandbox = sandbox?.value === NO_SANDBOX;
      if (!never && !noSandbox) return;
      const suffix =
        mode === "legacy"
          ? ` in legacy profile "${profile}"`
          : mode === "profile-file"
            ? ` in profile "${profile}"`
            : "";
      const base: Severity = never && noSandbox ? "CRITICAL" : noSandbox ? "HIGH" : "MEDIUM";
      // Round 5: a profile one has to choose with --profile that keeps the sandbox on
      // (workspace-write or read-only): commands it runs without asking stay inside the sandbox,
      // and only when that profile is chosen. Reviewers split evenly on these, so they are notes. A
      // profile that also turns the sandbox off keeps its finding, one step below the default
      // configuration. Legacy tables are notes, since current Codex ignores them, except one that
      // turns the sandbox off: on an older Codex that still reads it, commands chosen by the model
      // run with the full rights of the user account, so it stays a LOW finding (not in a project's
      // .codex/config.toml, where Codex never read profiles).
      const severity: Severity =
        mode === "legacy"
          ? noSandbox && !projectFile
            ? "LOW"
            : "INFO"
          : mode === "profile-file"
            ? never && !noSandbox
              ? "INFO"
              : LOWER[base]
            : base;
      const readOnly = never && !noSandbox && sandbox?.value === "read-only";
      const evidence = [approval, sandbox]
        .filter((s): s is Setting => !!s && (s.value === "never" || s.value === NO_SANDBOX))
        .map((s) => evidenceAt(doc, s.path, show(s)));
      out.push({
        title:
          never && noSandbox
            ? `Codex runs every command without approval and without a sandbox${suffix}`
            : noSandbox
              ? `The Codex sandbox is turned off${suffix} (${NO_SANDBOX})`
              : `Codex never asks for approval${suffix} (approval_policy = "never")`,
        severity,
        confidence: "high",
        ...(severity === "INFO" ? { method: "manual_review" as const } : {}),
        detail: [
          never && !noSandbox
            ? readOnly
              ? 'Commands still run inside the "read-only" sandbox, which blocks file writes and network access, so a command run without asking can only read.'
              : "Commands still run inside the sandbox, which is then the only barrier: check its network and writable-root settings."
            : "",
          noSandbox && !never
            ? "Without the sandbox, every command the model is allowed to run has the full rights of the user account."
            : "",
          mode === "profile-file"
            ? `It applies only when Codex is started with --profile ${profile}: Codex 0.134 and later then load this file over ~/.codex/config.toml.`
            : "",
          mode === "legacy" ? legacyProfileNote(profile ?? "", profile === selectedName) : "",
          mode === "legacy" && projectFile
            ? "Codex also ignores profiles in a project's .codex/config.toml; a config.toml with profiles is usually a user config kept in a repository (dotfiles)."
            : mode !== "legacy" && projectFile
              ? "Codex loads a project's .codex/config.toml once the project is marked as trusted."
              : "",
        ]
          .filter(Boolean)
          .join(" "),
        evidence,
      });
    };

    // The file's own top-level keys. Codex 0.134 and later ignore the profile selector, so a
    // selected legacy profile no longer overrides them.
    const topApproval = setting(d, [], "approval_policy");
    const topSandbox = sandboxSetting(d, []);
    judge(
      topApproval,
      topSandbox,
      profileFile !== undefined ? "profile-file" : "default",
      profileFile,
    );
    // Legacy [profiles.<name>] tables: older Codex versions layer them over the top level.
    for (const [name, p] of Object.entries(profiles)) {
      if (!isRecord(p)) continue;
      const pbase: PathSegment[] = ["profiles", name];
      const approval = setting(p, pbase, "approval_policy");
      const sandbox = sandboxSetting(p, pbase);
      // Only profiles that themselves switch something off; inherited values are reported above.
      if (approval?.value !== "never" && sandbox?.value !== NO_SANDBOX) continue;
      const effApproval = approval ?? topApproval;
      const effSandbox = sandbox ?? topSandbox;
      const never = effApproval?.value === "never";
      const noSandbox = effSandbox?.value === NO_SANDBOX;
      // A profile that switches off nothing beyond the top level adds no risk of its own.
      if (
        (!never || topApproval?.value === "never") &&
        (!noSandbox || topSandbox?.value === NO_SANDBOX)
      )
        continue;
      judge(effApproval, effSandbox, "legacy", name);
    }
  }
  return out;
}

/** NIV-003: the sandbox may write far outside the project. */
export function codexFilesystem(docs: ParsedDocument[]): RawFinding[] {
  const out: RawFinding[] = [];
  for (const doc of codexDocs(docs)) {
    const d = doc.data;
    if (!isRecord(d)) continue;
    if (isRecord(d.sandbox_workspace_write)) {
      asStringArray(d.sandbox_workspace_write.writable_roots).forEach((dir, i) => {
        if (!isBroadPath(dir)) return;
        out.push({
          title: `The Codex sandbox may write to a broad path ("${dir}")`,
          confidence: "high",
          evidence: [
            evidenceAt(
              doc,
              ["sandbox_workspace_write", "writable_roots", i],
              `writable_roots: "${dir}"`,
            ),
          ],
        });
      });
    }
    // A permission profile selected with default_permissions: "<path>" = "write".
    const selected = typeof d.default_permissions === "string" ? d.default_permissions : "";
    const profile = isRecord(d.permissions) ? d.permissions[selected] : undefined;
    if (isRecord(profile) && isRecord(profile.filesystem)) {
      for (const [dir, mode] of Object.entries(profile.filesystem)) {
        if (mode !== "write" || !isBroadPath(dir)) continue;
        out.push({
          title: `The Codex permission profile "${selected}" allows writing to a broad path ("${dir}")`,
          confidence: "high",
          evidence: [
            evidenceAt(doc, ["permissions", selected, "filesystem", dir], `"${dir}" = "write"`),
          ],
        });
      }
    }
  }
  return out;
}

/** NIV-005: sandboxed commands may reach any host. */
export function codexNetwork(docs: ParsedDocument[]): RawFinding[] {
  const out: RawFinding[] = [];
  for (const doc of codexDocs(docs)) {
    const d = doc.data;
    if (!isRecord(d) || !isRecord(d.sandbox_workspace_write)) continue;
    if (d.sandbox_workspace_write.network_access !== true) continue;
    // The table is only read in workspace-write mode (the default for a trusted project).
    if (d.sandbox_mode !== undefined && d.sandbox_mode !== "workspace-write") continue;
    out.push({
      title: "Commands run by Codex have unrestricted network access",
      confidence: "high",
      detail:
        "network_access = true lets every sandboxed command reach any host. That is the way out for data when a prompt injection gets the agent to run a command.",
      evidence: [
        evidenceAt(doc, ["sandbox_workspace_write", "network_access"], "network_access = true"),
      ],
    });
  }
  return out;
}

/** NIV-008: a home directory or a whole disk marked as a trusted project. */
export function codexTrust(docs: ParsedDocument[]): RawFinding[] {
  const out: RawFinding[] = [];
  for (const doc of codexDocs(docs)) {
    const d = doc.data;
    if (!isRecord(d) || !isRecord(d.projects)) continue;
    for (const [dir, project] of Object.entries(d.projects)) {
      if (!isRecord(project) || project.trust_level !== "trusted" || !isBroadPath(dir)) continue;
      out.push({
        title: `Codex treats a broad path as a trusted project ("${dir}")`,
        confidence: "high",
        detail:
          "The trust level decides which approval policy and sandbox apply, and whether a project's own .codex/ configuration is loaded. Here the trusted project is a home directory or a whole disk, so an agent started there may write to everything below it.",
        evidence: [
          evidenceAt(doc, ["projects", dir, "trust_level"], `"${dir}": trust_level = "trusted"`),
        ],
      });
    }
  }
  return out;
}

/** NIV-013: commands Codex runs by itself (lifecycle hooks are handled with Claude Code's). */
export function codexNotify(docs: ParsedDocument[]): RawFinding[] {
  const out: RawFinding[] = [];
  for (const doc of codexDocs(docs)) {
    const d = doc.data;
    // Codex reads notify from the user's own config only.
    if (!isRecord(d) || doc.source.scope !== "user") continue;
    const command = asStringArray(d.notify);
    if (!command.length) continue;
    out.push({
      title: "Codex runs an external command on notifications (notify)",
      confidence: "high",
      detail:
        "The command receives a description of each finished turn. Review what the program does and who can change it.",
      evidence: [
        evidenceAt(doc, ["notify"], `notify: ${redactText(command.join(" ")).slice(0, 160)}`),
      ],
    });
  }
  return out;
}

/** NIV-011: credentials written into config.toml outside the MCP server env, headers and args. */
export function codexSecrets(docs: ParsedDocument[]): RawFinding[] {
  const out: RawFinding[] = [];
  const add = (
    doc: ParsedDocument,
    path: PathSegment[],
    what: string,
    key: string,
    value: unknown,
    server?: string,
  ): void => {
    const c = classifySecret(key, value);
    if (!c) return;
    out.push({
      title: `Literal credential in Codex config (${what})`,
      severity: c.severity,
      confidence: c.confidence,
      method: c.method,
      detail: `Value not shown: ${c.reason}.`,
      secretValues: secretParts(textOf(value)),
      ...(server ? { server } : {}),
      evidence: [evidenceAt(doc, path, `${what} = ${REDACTED}`)],
    });
  };
  for (const doc of codexDocs(docs)) {
    const d = doc.data;
    if (!isRecord(d)) continue;
    for (const s of mcpServersOf(doc)) {
      if (isRecord(s.raw.oauth))
        add(
          doc,
          [...s.path, "oauth", "client_secret"],
          `mcp_servers.${s.name}.oauth.client_secret`,
          "client_secret",
          s.raw.oauth.client_secret,
          s.name,
        );
    }
    if (isRecord(d.model_providers)) {
      for (const [id, provider] of Object.entries(d.model_providers)) {
        if (!isRecord(provider)) continue;
        const base: PathSegment[] = ["model_providers", id];
        add(
          doc,
          [...base, "experimental_bearer_token"],
          `model_providers.${id}.experimental_bearer_token`,
          "token",
          provider.experimental_bearer_token,
        );
        for (const table of ["http_headers", "query_params"] as const) {
          const values = provider[table];
          if (!isRecord(values)) continue;
          for (const [key, value] of Object.entries(values)) {
            const authHeader = /^(authorization|x-api-key|api-key|cookie)$/i.test(key);
            add(
              doc,
              [...base, table, key],
              `model_providers.${id}.${table}.${key}`,
              authHeader ? "token" : key,
              value,
            );
          }
        }
      }
    }
    if (isRecord(d.shell_environment_policy) && isRecord(d.shell_environment_policy.set)) {
      for (const [key, value] of Object.entries(d.shell_environment_policy.set))
        add(
          doc,
          ["shell_environment_policy", "set", key],
          `shell_environment_policy.set.${key}`,
          key,
          value,
        );
    }
  }
  return out;
}
