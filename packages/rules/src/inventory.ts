import {
  isSecretLikeKey,
  neutralizeText,
  redactText,
  type InventoryExtension,
  type InventoryHook,
  type InventoryMcpServer,
  type InventoryPermissions,
  type InventoryWorkflow,
  type ScanInventory,
} from "@nivoryn/shared";
import {
  executableName,
  isRecord,
  isWildcardSpecifier,
  mcpServersOf,
  permissionRulesOf,
  textOf,
  type ParsedDocument,
} from "./model";
import { packageExecution } from "./rules/mcp";
import { agentTools, n8nWorkflowsOf, toolHosts } from "./n8n";

/**
 * What the scanned configuration contains, for merging many scans into one team record
 * (`nivoryn team merge`). Only names and settings are kept: no environment values, header values,
 * command arguments (except a package name and version) or file contents. Every string is redacted
 * and stripped of hidden characters, and each list is capped.
 */

export const MAX_INVENTORY_ITEMS = 2000;
const MAX_TEXT = 200;

function clean(text: string): string {
  const t = neutralizeText(redactText(text)).replace(/\s+/g, " ").trim();
  return t.length > MAX_TEXT ? `${t.slice(0, MAX_TEXT - 1)}…` : t;
}

/** Package name and version of a spec such as "@scope/pkg@1.2.3", "pkg==1.0", "image:tag". */
export function splitPackageSpec(spec: string): { name: string; version?: string } {
  const s = spec.trim();
  if (/^[a-z][a-z0-9+.-]*:\/\//i.test(s)) {
    // A URL (deno run https://…): keep host and path, drop credentials and query.
    try {
      const u = new URL(s);
      return { name: `${u.hostname}${u.pathname}` };
    } catch {
      return { name: s };
    }
  }
  const reg = /^(npm|jsr):/i.exec(s);
  const body = reg ? s.slice(reg[0].length) : s;
  const py = /^([A-Za-z0-9_.[\]-]+)\s*(==|>=|<=|~=|!=|>|<)\s*(.+)$/.exec(body);
  if (py) return { name: py[1]!, version: `${py[2] === "==" ? "" : py[2]}${py[3]}` };
  const at = body.lastIndexOf("@");
  if (at > 0) return { name: body.slice(0, at), version: body.slice(at + 1) || undefined };
  // Container image: name:tag or name@sha256:…
  const colon = body.lastIndexOf(":");
  if (colon > 0 && !body.slice(colon).includes("/"))
    return { name: body.slice(0, colon), version: body.slice(colon + 1) || undefined };
  return { name: body };
}

function remoteTransport(declared: string | undefined, url: string): string {
  if (declared && declared !== "stdio") return declared.toLowerCase();
  if (/^wss?:/i.test(url)) return "websocket";
  return /\/sse\/?(\?|$)/i.test(url) ? "sse" : "http";
}

function hostOf(url: string): string | undefined {
  try {
    return new URL(url.trim()).hostname.toLowerCase() || undefined;
  } catch {
    return undefined;
  }
}

/** A credential is configured for a remote server: an auth-like header, OAuth or a token setting. */
function hasAuth(raw: Record<string, unknown>, headers: Record<string, unknown>): boolean {
  if (Object.keys(headers).some((k) => /^(authorization|proxy-authorization)$/i.test(k)))
    return true;
  if (Object.keys(headers).some((k) => isSecretLikeKey(k))) return true;
  return ["oauth", "auth", "bearer_token_env_var", "bearerTokenEnvVar"].some(
    (k) => raw[k] !== undefined && raw[k] !== false && raw[k] !== null,
  );
}

function mcpInventory(docs: ParsedDocument[]): InventoryMcpServer[] {
  const out: InventoryMcpServer[] = [];
  for (const s of docs.flatMap(mcpServersOf)) {
    const base = {
      name: clean(s.name),
      file: clean(s.doc.source.displayPath),
      scope: s.doc.source.scope,
      disabled: s.disabled,
    };
    if (s.url !== undefined && !s.command) {
      const host = hostOf(s.url);
      out.push({
        ...base,
        transport: clean(remoteTransport(s.transport, s.url)),
        pinning: "none",
        ...(host ? { host: clean(host) } : {}),
        auth: hasAuth(s.raw, s.headers),
      });
      continue;
    }
    let pe: ReturnType<typeof packageExecution>;
    try {
      pe = packageExecution(s);
    } catch {
      pe = undefined;
    }
    const entry: InventoryMcpServer = { ...base, transport: "stdio", pinning: "none" };
    if (pe) {
      const { name, version } = splitPackageSpec(pe.spec);
      entry.package = clean(name);
      if (version) entry.version = clean(version);
      entry.pinning = pe.pinned === "local" ? "local" : pe.pinned ? "pinned" : "unpinned";
    } else if (s.command) {
      entry.package = clean(executableName(s.command));
    }
    out.push(entry);
  }
  return out;
}

const PRODUCT: Record<string, string> = {
  "claude-code-settings": "Claude Code",
  "claude-code-user": "Claude Code",
  "gemini-settings": "Gemini CLI",
  "vscode-settings": "VS Code",
  "codex-config": "Codex CLI",
};

function permissionInventory(docs: ParsedDocument[]): InventoryPermissions[] {
  const out: InventoryPermissions[] = [];
  for (const doc of docs) {
    const product = PRODUCT[doc.source.kind];
    if (!product || !isRecord(doc.data)) continue;
    const d = doc.data;
    let rules: ReturnType<typeof permissionRulesOf> = [];
    try {
      rules = permissionRulesOf(doc);
    } catch {
      rules = [];
    }
    const entry: InventoryPermissions = {
      file: clean(doc.source.displayPath),
      scope: doc.source.scope,
      product,
      allow: rules.filter((r) => r.list === "allow").length,
      deny: rules.filter((r) => r.list === "deny").length,
      broadShell: rules.some(
        (r) =>
          r.list === "allow" &&
          (r.tool === "Bash" || r.tool === "PowerShell") &&
          isWildcardSpecifier(r.specifier),
      ),
    };
    if (doc.source.kind === "codex-config") {
      const mode = textOf(d.approval_policy);
      const sandbox = textOf(d.sandbox_mode);
      if (mode) entry.mode = clean(mode);
      if (sandbox) entry.sandbox = clean(sandbox);
    } else if (isRecord(d.permissions) && typeof d.permissions.defaultMode === "string") {
      entry.mode = clean(d.permissions.defaultMode);
    }
    if (d.skipDangerousModePermissionPrompt === true) entry.skipBypassPrompt = true;
    if (
      entry.mode ||
      entry.sandbox ||
      entry.skipBypassPrompt ||
      entry.allow ||
      entry.deny ||
      entry.broadShell
    )
      out.push(entry);
  }
  return out;
}

const HOOK_KINDS = ["claude-code-settings", "claude-code-user", "codex-config"];

function hookInventory(docs: ParsedDocument[]): InventoryHook[] {
  const out: InventoryHook[] = [];
  for (const doc of docs) {
    if (!HOOK_KINDS.includes(doc.source.kind)) continue;
    const d = doc.data;
    if (!isRecord(d) || !isRecord(d.hooks)) continue;
    for (const [event, matchers] of Object.entries(d.hooks)) {
      if (!Array.isArray(matchers)) continue;
      for (const m of matchers) {
        if (!isRecord(m) || !Array.isArray(m.hooks)) continue;
        for (const h of m.hooks) {
          if (!isRecord(h)) continue;
          const command = textOf(h.command).trim();
          const first = command.split(/\s+/)[0] ?? "";
          out.push({
            file: clean(doc.source.displayPath),
            event: clean(event),
            executable: clean(
              first
                ? executableName(first.replace(/^["']|["']$/g, ""))
                : textOf(h.type) || "unknown",
            ),
          });
        }
      }
    }
  }
  return out;
}

function extensionInventory(docs: ParsedDocument[]): InventoryExtension[] {
  const out: InventoryExtension[] = [];
  for (const doc of docs) {
    if (doc.grant) {
      out.push({
        file: clean(doc.source.displayPath),
        kind: doc.grant.kind,
        name: clean(doc.grant.name),
        tools: doc.grant.tools.length,
      });
    } else if (doc.source.kind === "claude-code-agent" && doc.frontmatter) {
      const v = doc.frontmatter.values;
      const tools = (v.tools ?? "").split(",").filter((t) => t.trim()).length;
      out.push({
        file: clean(doc.source.displayPath),
        kind: "subagent",
        name: clean(v.name ?? doc.source.displayPath),
        tools,
      });
    }
  }
  return out;
}

function workflowInventory(docs: ParsedDocument[]): InventoryWorkflow[] {
  const out: InventoryWorkflow[] = [];
  for (const doc of docs) {
    if (doc.source.kind !== "n8n-workflow") continue;
    let workflows: ReturnType<typeof n8nWorkflowsOf> = [];
    try {
      workflows = n8nWorkflowsOf(doc);
    } catch {
      continue;
    }
    for (const wf of workflows) {
      if (wf.embeddedIn) continue;
      let hosts: ReturnType<typeof toolHosts> = [];
      let tools = 0;
      try {
        hosts = toolHosts(wf);
        tools = new Set(hosts.flatMap((h) => agentTools(wf, h))).size;
      } catch {
        hosts = [];
      }
      out.push({
        file: clean(doc.source.displayPath),
        name: clean(wf.name || "(unnamed workflow)"),
        nodes: wf.nodes.length,
        agents: hosts.length,
        tools,
      });
    }
  }
  return out;
}

/** The inventory of the parsed documents of one scan. */
export function inventoryOf(docs: ParsedDocument[]): ScanInventory {
  let truncated = false;
  const cap = <T>(list: T[]): T[] => {
    if (list.length <= MAX_INVENTORY_ITEMS) return list;
    truncated = true;
    return list.slice(0, MAX_INVENTORY_ITEMS);
  };
  const inv: ScanInventory = {
    mcpServers: cap(mcpInventory(docs)),
    permissions: cap(permissionInventory(docs)),
    hooks: cap(hookInventory(docs)),
    extensions: cap(extensionInventory(docs)),
    n8nWorkflows: cap(workflowInventory(docs)),
  };
  if (truncated) inv.truncated = true;
  return inv;
}
