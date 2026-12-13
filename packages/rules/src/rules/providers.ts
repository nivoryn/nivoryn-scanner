import type { RawFinding } from "../rule";
import {
  evidenceAt,
  isLocalHost,
  isRecord,
  plainHttpHostClass,
  type ParsedDocument,
  type PathSegment,
} from "../model";

/**
 * Hosts of model providers people pick on purpose. A base URL on one of them is a choice of
 * provider, not a redirect.
 */
const KNOWN_PROVIDER_HOST_RE =
  /(^|\.)(openai\.com|openai\.azure\.com|services\.ai\.azure\.com|cognitiveservices\.azure\.com|anthropic\.com|googleapis\.com|amazonaws\.com|openrouter\.ai|mistral\.ai|deepseek\.com|groq\.com|x\.ai|together\.xyz|fireworks\.ai|perplexity\.ai|cerebras\.ai|moonshot\.(ai|cn)|aliyuncs\.com|bigmodel\.cn|githubcopilot\.com|huggingface\.co|chatgpt\.com|ai-gateway\.vercel\.sh|opencode\.ai)$/;

/** A private IPv4 address (RFC 1918): a model server on the user's own network. */

function httpUrl(value: string): URL | undefined {
  const v = value.trim();
  if (!/^https?:\/\//i.test(v)) return undefined;
  try {
    return new URL(v);
  } catch {
    return undefined;
  }
}

/**
 * NIV-005: Codex sends prompts, the files it reads and the API key to a model provider's base_url
 * (Codex docs, "Configuration reference", model_providers.<id>.base_url and openai_base_url:
 * https://developers.openai.com/codex/config-reference). Codex ignores these keys in a project's
 * .codex/config.toml (it does not let project files override "machine-local provider" keys), so
 * only the user's own file is judged.
 */
export function codexModelEndpoints(docs: ParsedDocument[]): RawFinding[] {
  const out: RawFinding[] = [];
  for (const doc of docs) {
    if (doc.source.kind !== "codex-config" || doc.source.scope !== "user") continue;
    const d = doc.data;
    if (!isRecord(d)) continue;
    const entries: { path: PathSegment[]; label: string; value: string }[] = [];
    if (typeof d.openai_base_url === "string")
      entries.push({
        path: ["openai_base_url"],
        label: "openai_base_url",
        value: d.openai_base_url,
      });
    if (isRecord(d.model_providers))
      for (const [id, p] of Object.entries(d.model_providers))
        if (isRecord(p) && typeof p.base_url === "string")
          entries.push({
            path: ["model_providers", id, "base_url"],
            label: `model_providers.${id.slice(0, 60)}.base_url`,
            value: p.base_url,
          });
    for (const e of entries) {
      const url = httpUrl(e.value);
      const host = url?.hostname.toLowerCase().replace(/\.$/, "");
      // A private-network name too: a Compose service ("http://ollama:11434"), .internal, a LAN
      // address (round 4: single-label hosts are private, as for every other caller).
      if (!url || !host || isLocalHost(host) || plainHttpHostClass(host) === "private") continue;
      if (host.length <= 253 && KNOWN_PROVIDER_HOST_RE.test(host)) continue;
      const plain = url.protocol === "http:";
      const shown = host.slice(0, 120);
      out.push({
        title: `Codex sends model requests to ${shown} (${e.label})`,
        severity: plain ? "MEDIUM" : "LOW",
        confidence: "high",
        method: "manual_review",
        detail: `Codex sends prompts, the files and command output it reads, and the provider's API key to this host${plain ? ", over plain http that anyone on the network path can read" : ""}. A company gateway is a normal setup; check that you know who runs this host, and that nothing but you wrote this file.`,
        remediation: `Remove ${e.label} unless the host is a gateway you or your organization run, and use https.`,
        evidence: [evidenceAt(doc, e.path, `${e.label} = "${url.protocol}//${shown}"`)],
      });
    }
  }
  return out;
}
