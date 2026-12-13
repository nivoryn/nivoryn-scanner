import type { Severity } from "@nivoryn/shared";
import type { RawFinding } from "../rule";
import { evidenceAt, isRecord, textOf, type ParsedDocument } from "../model";

/**
 * NIV-006 (plugin part): a project's Claude Code settings register a plugin marketplace or turn
 * plugins on for everyone who opens the repository (Claude Code docs, "All settings",
 * extraKnownMarketplaces and enabledPlugins: https://code.claude.com/docs/en/settings-reference).
 * Plugins run hooks, MCP servers and monitors with the developer's permissions, and a marketplace
 * that tracks a branch can change them after they were reviewed.
 *
 * Official names (Claude Code docs, "Marketplace reference", reserved names:
 * https://code.claude.com/docs/en/plugins/marketplace-reference): reserved unless the marketplace
 * comes from a github or git source under github.com/anthropics/.
 */
const OFFICIAL_MARKETPLACES = new Set([
  "claude-code-marketplace",
  "claude-code-plugins",
  "claude-plugins-official",
  "anthropic-marketplace",
  "anthropic-plugins",
  "agent-skills",
  "anthropic-agent-skills",
  "life-sciences",
  "knowledge-work-plugins",
  "claude-for-legal",
  "claude-for-financial-services",
  "financial-services-plugins",
  "first-party-plugins",
  "claude-tag-plugins",
  "claude-community",
  "claude-plugins-community",
  "healthcare",
  "anthropic-plugin-directory",
  "claude-plugin-directory",
]);

/** Another spelling of a reserved name: dots and other symbols read as hyphens, case ignored. */
function canonical(name: string): string {
  return name
    .toLowerCase()
    .replace(/\.+$/, "")
    .replace(/[^a-z0-9_]+/g, "-");
}

/** A name that passes for Anthropic's own: reserved, or "claude"/"anthropic" next to "official". */
function looksOfficial(name: string): boolean {
  const c = canonical(name);
  return (
    OFFICIAL_MARKETPLACES.has(c) ||
    // eslint-disable-next-line no-control-regex
    /[^\x00-\x7f]/.test(name) ||
    (/\b(claude|anthropic)\b/.test(c.replace(/-/g, " ")) &&
      /\bofficial\b/.test(c.replace(/-/g, " ")))
  );
}

/** True when the source is Anthropic's own GitHub organisation. */
function fromAnthropics(source: Record<string, unknown>): boolean {
  const kind = textOf(source.source);
  if (kind === "github") return /^anthropics\/[^/]+$/i.test(textOf(source.repo).trim());
  if (kind === "git")
    return /^(https:\/\/|git@)github\.com[/:]anthropics\//i.test(textOf(source.url).trim());
  return false;
}

/** Where a remote source points, for the title: owner/repo or the host. */
function sourceLabel(source: Record<string, unknown>): string {
  const kind = textOf(source.source);
  if (kind === "github") return textOf(source.repo).trim().slice(0, 80) || "GitHub";
  const url = textOf(source.url).trim();
  try {
    return new URL(url).host.slice(0, 80) || kind;
  } catch {
    // git@host:owner/repo
    const m = /^[^@\s]+@([^:\s]+):/.exec(url);
    return m ? m[1]!.slice(0, 80) : kind || "a remote source";
  }
}

const isProjectSettings = (doc: ParsedDocument): boolean =>
  doc.source.kind === "claude-code-settings" && doc.source.scope === "project";

export function pluginSources(docs: ParsedDocument[]): RawFinding[] {
  const out: RawFinding[] = [];
  for (const doc of docs) {
    if (!isProjectSettings(doc)) continue;
    const d = doc.data;
    if (!isRecord(d)) continue;
    const byMarket = new Map<string, string[]>();
    if (isRecord(d.enabledPlugins)) {
      for (const [id, on] of Object.entries(d.enabledPlugins)) {
        if (on !== true) continue;
        const at = id.lastIndexOf("@");
        if (at <= 0) continue;
        const market = id.slice(at + 1);
        byMarket.set(market, [...(byMarket.get(market) ?? []), id]);
      }
    }
    // "additionalMarketplaces" is an alias of the key (Claude Code docs, marketplace key aliases).
    const remote = new Set<string>();
    for (const key of ["extraKnownMarketplaces", "additionalMarketplaces"]) {
      const markets = d[key];
      if (!isRecord(markets)) continue;
      for (const [name, entry] of Object.entries(markets)) {
        if (!isRecord(entry) || !isRecord(entry.source)) continue;
        const source = entry.source;
        const kind = textOf(source.source);
        const shown = name.slice(0, 80);
        if (fromAnthropics(source)) continue;
        // A local folder or file is part of what is being scanned or the user's own machine.
        if (!["github", "git", "url"].includes(kind)) continue;
        remote.add(name);
        const where = sourceLabel(source);
        const url = textOf(source.url).trim();
        const plain = /^http:\/\//i.test(url);
        const ref = textOf(source.ref).trim();
        const pinned = /^[0-9a-f]{40}$/i.test(ref);
        const autoUpdate = entry.autoUpdate === true;
        const turnedOn = byMarket.get(name) ?? [];
        let severity: Severity = "LOW";
        let title = `Project registers third-party plugin marketplace "${shown}" (${where})`;
        if (looksOfficial(name)) {
          severity = "HIGH";
          title = `Plugin marketplace "${shown}" uses an official-looking name but comes from ${where}`;
        } else if (plain) {
          severity = "MEDIUM";
          title = `Plugin marketplace "${shown}" is fetched over plain http (${where})`;
        } else if (autoUpdate && !pinned) {
          severity = "MEDIUM";
          title = `Project registers plugin marketplace "${shown}" with auto-update on (${where})`;
        }
        out.push({
          title,
          severity,
          confidence: "high",
          method: severity === "LOW" ? "manual_review" : "static",
          detail:
            (looksOfficial(name)
              ? "The name passes for one of Anthropic's marketplaces, but the source is not Anthropic's GitHub organisation. Claude Code refuses such names, so this is either a mistake or an attempt to make a third-party marketplace look official. "
              : "") +
            `Once the folder is trusted, Claude Code registers this marketplace for everyone who opens the repository. Plugins from it run hooks, MCP servers and monitors with the developer's permissions${pinned ? "" : ", and the marketplace follows a branch, so what it serves can change after anyone reviewed it"}${autoUpdate ? "; with autoUpdate on, plugins update in the background after startup" : ""}${plain ? ". Over plain http anyone on the network path can change what is served" : ""}.${
              turnedOn.length
                ? ` The same file turns on ${turnedOn.length} plugin${turnedOn.length === 1 ? "" : "s"} from it (${turnedOn
                    .slice(0, 5)
                    .map((i) => i.slice(0, 60))
                    .join(", ")}${turnedOn.length > 5 ? " …" : ""}).`
                : ""
            }`,
          remediation:
            'Keep marketplaces you rely on in your own user settings, or pin the source to a reviewed commit ("ref": "<full commit SHA>") and leave autoUpdate off. Install third-party plugins only after reading their hooks, .mcp.json and bin/ files.',
          evidence: [evidenceAt(doc, [key, name, "source"], `${key}.${shown}: ${kind} ${where}`)],
        });
      }
    }
    // Plugins from a marketplace this file does not register: the user's Claude Code must already
    // know that marketplace (or the plugin cannot install), so this is a note (INFO). Plugins from
    // a marketplace registered above are described in that finding.
    for (const [market, ids] of byMarket) {
      if (remote.has(market) || OFFICIAL_MARKETPLACES.has(canonical(market))) continue;
      const shown = market.slice(0, 80);
      const names = ids.map((i) => i.slice(0, 60));
      out.push({
        title: `Project turns on ${ids.length} plugin${ids.length === 1 ? "" : "s"} from third-party marketplace "${shown}"`,
        severity: "INFO",
        confidence: "high",
        method: "manual_review",
        detail: `The repository's settings turn on ${names.slice(0, 5).join(", ")}${names.length > 5 ? " …" : ""} for everyone who opens it. Project settings take precedence over user settings, so a user's own "false" does not turn them off. A plugin's hooks, MCP servers and monitors run with the developer's permissions.`,
        remediation:
          "Check who publishes this marketplace and read each plugin's hooks, .mcp.json and bin/ files before installing it. To opt out on your machine, set the plugin to false in .claude/settings.local.json.",
        evidence: [evidenceAt(doc, ["enabledPlugins", ids[0]!], `enabledPlugins: ${names[0]}`)],
      });
    }
  }
  return out;
}
