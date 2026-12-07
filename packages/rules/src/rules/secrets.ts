import {
  detectSecretFormats,
  isSecretLikeKey,
  isVariableReference,
  looksLikeCredential,
  keyWords,
  REDACTED,
  SECRET_PATTERNS,
  secretMatches,
} from "@nivoryn/shared";
import type { RawFinding } from "../rule";
import {
  evidenceAt,
  isRecord,
  lineAt,
  mcpServersOf,
  PLACEHOLDER_RE,
  type ParsedDocument,
} from "../model";

interface Classified {
  severity: "HIGH" | "MEDIUM";
  confidence: "high" | "medium";
  method: "static" | "heuristic";
  reason: string;
}

/**
 * True for documentation placeholders written in the many ways templates use: "Bearer <token>",
 * "\"your_api_key\"", "bot[your-telegram-bot-token]", "Key api_key", "DUBLAB_API_KEY",
 * "add tavily token". Only applied to values found under secret-like keys or auth headers.
 */
/**
 * A short password in a connection string to a database on this machine (postgres://user:pw@localhost),
 * as in docker-compose and tutorial defaults. Not a credential anyone else can use.
 */
export function localDevUrlPassword(text: string): boolean {
  const m = /^[a-z][a-z0-9+.-]*:\/\/[^:@/\s]+:([^@/\s]+)@([^:/?#\s]+)/i.exec(text.trim());
  if (!m) return false;
  const host = m[2]!.toLowerCase();
  const local =
    /^(localhost|127(\.\d+){3}|0\.0\.0\.0|\[?::1\]?|host\.docker\.internal|postgres|db|mysql|redis|mongo(db)?)$/.test(
      host,
    );
  return local && decodeURIComponent(m[1]!).length <= 16;
}

export function isPlaceholderSecret(value: string): boolean {
  const unquoted = value.trim().replace(/^["'`]+|["'`]+$/g, "");
  // "<Scheme> <token>" with a vendor scheme (Klaviyo-API-Key, DeepL-Auth-Key, SSWS, Zoho-oauthtoken):
  // judge the token, so the space after the scheme does not make it read as prose.
  const scheme = /^[A-Za-z][A-Za-z0-9-]{1,30}\s+(\S{12,})$/.exec(unquoted);
  const v =
    scheme && looksLikeCredential(scheme[1]!)
      ? scheme[1]!
      : unquoted.replace(/^(bearer|basic|key|api-key|apikey|token|bot)\s*/i, "").trim();
  return (
    !v ||
    PLACEHOLDER_RE.test(v) ||
    /[<[{]|your|_here\b|placeholder|replace|insert|x{4,}/i.test(v) || // <token>, [token], {TOKEN}
    /^[A-Z][A-Z0-9]*(_[A-Z0-9]+)+$/.test(v) || // an environment-variable name, not a value
    /^(api[_-]?key|token|secret|password|pat|access[_-]?token)$/i.test(v) || // the field's own name
    /^__\w+__$/.test(v) || // a marker such as "__schema_init__"
    /\s/.test(v) // prose ("add tavily token"), not a credential
  );
}

/** A file location (where a key lives), not the key itself: "C:\\keys\\sa.json", "./certs/client.pem". */
function isFilePath(v: string): boolean {
  return (
    /^(https?:\/\/|\/|\.{1,2}[\\/]|~[\\/]|[A-Za-z]:[\\/]|\\\\)/.test(v) ||
    /^[\w.\\/ -]+\.(json|pem|key|p12|pfx|crt|cer|jks|keystore|txt|ya?ml|env|ini|toml|db|sqlite)$/i.test(
      v,
    )
  );
}

/** Values of a Cookie header ("a=1; sid=…") that look like generated session credentials. */
function cookieSecrets(value: string): string[] {
  if (!/^[^=;\s]+=[^;]*(;\s*[^=;\s]+=[^;]*)*;?\s*$/.test(value)) return [];
  return value
    .split(";")
    .map((pair) => pair.slice(pair.indexOf("=") + 1).trim())
    .filter((v) => looksLikeCredential(v));
}

/**
 * The exact strings that must never appear in output for a value classified as a credential:
 * the whole value and, for "<Scheme> <token>" or cookie strings, the secret parts on their own.
 */
export function secretParts(value: string): string[] {
  const v = value.trim();
  const scheme = /^[A-Za-z][A-Za-z0-9-]{1,30}\s+(\S+)$/.exec(v);
  return [
    ...new Set([v, ...(scheme ? [scheme[1]!] : []), ...cookieSecrets(v), ...secretMatches(v)]),
  ];
}

/** Classify a literal value found under a key. Returns undefined if it is not a likely secret. */
export function classifySecret(key: string, value: unknown): Classified | undefined {
  if (typeof value !== "string") return undefined;
  const v = value.trim();
  if (!v || isVariableReference(v) || PLACEHOLDER_RE.test(v)) return undefined;
  if (keyWords(key).some((w) => /^cookies?$/.test(w)) && cookieSecrets(v).length) {
    return {
      severity: "MEDIUM",
      confidence: "high",
      method: "heuristic",
      reason: "session cookie with a generated value",
    };
  }
  // Values that embed a variable reference (e.g. "Bearer ${TOKEN}") are references, not literals.
  if (/\$\{[^}]+\}|\$[A-Z_][A-Z0-9_]*/.test(v) && !detectSecretFormats(v).length) return undefined;
  const formats = detectSecretFormats(v);
  if (formats.length) {
    return {
      severity: "HIGH",
      confidence: "high",
      method: "static",
      reason: `matches known format: ${formats.join(", ")}`,
    };
  }
  if (
    isSecretLikeKey(key) &&
    v.length >= 12 &&
    !isPlaceholderSecret(v) &&
    !isFilePath(v) &&
    !/^(true|false|\d+)$/i.test(v)
  ) {
    return {
      severity: "MEDIUM",
      confidence: looksLikeCredential(v) ? "high" : "medium",
      method: "heuristic",
      reason: "literal value under a secret-like key name",
    };
  }
  return undefined;
}

/** Known credential formats in a command string, ignoring "Bearer <placeholder>" style examples. */
function literalFormats(text: string): string[] {
  return detectSecretFormats(text).filter((f) => {
    const m = /Bearer\s+(\S+)/i.exec(text);
    return !(
      f === "Bearer token" &&
      m &&
      (PLACEHOLDER_RE.test(m[1]!.replace(/["')]+$/, "")) || isVariableReference(m[1]!))
    );
  });
}

export function exposedSecrets(docs: ParsedDocument[]): RawFinding[] {
  const out: RawFinding[] = [];

  // Disabled servers too: the credential is in the file whether or not the server runs.
  for (const s of docs.flatMap(mcpServersOf)) {
    for (const [key, value] of Object.entries(s.env)) {
      const c =
        typeof value === "string" && localDevUrlPassword(value)
          ? undefined
          : classifySecret(key, value);
      if (c) {
        out.push({
          title: `Literal credential in MCP server "${s.name}" environment (${key})`,
          severity: c.severity,
          confidence: c.confidence,
          method: c.method,
          server: s.name,
          detail: `Value not shown: ${c.reason}.`,
          secretValues: secretParts(String(value)),
          evidence: [
            evidenceAt(s.doc, [...s.path, "env", key], `${s.name} env.${key} = ${REDACTED}`),
          ],
        });
      }
    }
    for (const [key, value] of Object.entries(s.headers)) {
      const c =
        classifySecret(key, value) ??
        (/^(authorization|x-api-key|api-key|cookie)$/i.test(key)
          ? classifySecret("token", value)
          : undefined);
      if (c) {
        out.push({
          title: `Literal credential in MCP server "${s.name}" headers (${key})`,
          severity: "HIGH",
          confidence: c.confidence,
          method: c.method,
          server: s.name,
          detail: `Value not shown: ${c.reason}.`,
          secretValues: secretParts(String(value)),
          evidence: [
            evidenceAt(
              s.doc,
              [...s.path, "headers", key],
              `${s.name} headers.${key} = ${REDACTED}`,
            ),
          ],
        });
      }
    }
    s.args.forEach((arg, i) => {
      const prev = s.args[i - 1] ?? "";
      // --flag=value, or KEY=value (docker -e, env wrappers)
      const inline =
        /^--?([A-Za-z0-9_-]+)=(.+)$/.exec(arg) ?? /^([A-Za-z_][A-Za-z0-9_]*)=(.+)$/.exec(arg);
      // "Name: value" after -H/--header (mcp-remote, curl): a credential header typed into the args
      const header = /^(-H|--header)$/.test(prev)
        ? /^([A-Za-z0-9_.-]{1,64})\s*:\s*(\S[\s\S]*)$/.exec(arg)
        : null;
      const literal = header ? header[2]! : inline ? inline[2]! : arg;
      const c = localDevUrlPassword(literal)
        ? undefined
        : header
          ? classifySecret(header[1]!, header[2]!)
          : inline
            ? classifySecret(inline[1]!, inline[2]!)
            : /^--?[A-Za-z0-9_-]+$/.test(prev) && !arg.startsWith("-")
              ? classifySecret(prev.replace(/^-+/, ""), arg)
              : detectSecretFormats(arg).length
                ? classifySecret("", arg)
                : undefined;
      if (c) {
        out.push({
          title: `Literal credential in MCP server "${s.name}" command-line arguments`,
          severity: c.severity,
          confidence: c.confidence,
          method: c.method,
          server: s.name,
          detail: `Value not shown: ${c.reason}. Command-line arguments are also visible to other local processes.`,
          secretValues: secretParts(literal),
          evidence: [
            evidenceAt(s.doc, [...s.path, "args", i], `${s.name} args[${i}] = ${REDACTED}`),
          ],
        });
      }
    });
    if (s.url) {
      const urlSecrets: string[] = [];
      try {
        const u = new URL(s.url);
        if (
          u.password &&
          !isVariableReference(decodeURIComponent(u.password)) &&
          !localDevUrlPassword(s.url)
        )
          urlSecrets.push(u.password, decodeURIComponent(u.password));
        for (const [k, v] of u.searchParams) if (classifySecret(k, v)) urlSecrets.push(v);
      } catch {
        urlSecrets.push(...secretMatches(s.url));
      }
      if (urlSecrets.length) {
        out.push({
          title: `Credential embedded in MCP server "${s.name}" URL`,
          severity: "HIGH",
          confidence: "high",
          method: "static",
          server: s.name,
          secretValues: urlSecrets,
          evidence: [
            evidenceAt(
              s.doc,
              [...s.path, "url"],
              `${s.name} url contains credentials (${REDACTED})`,
            ),
          ],
        });
      }
    }
  }

  // Claude Code settings "env" blocks
  for (const doc of docs) {
    if (!["claude-code-settings", "claude-code-user"].includes(doc.source.kind)) continue;
    const d = doc.data;
    if (!isRecord(d) || !isRecord(d.env)) continue;
    for (const [key, value] of Object.entries(d.env)) {
      const c = classifySecret(key, value);
      if (c) {
        out.push({
          title: `Literal credential in Claude Code settings env (${key})`,
          severity: c.severity,
          confidence: c.confidence,
          method: c.method,
          detail: `Value not shown: ${c.reason}.`,
          secretValues: secretParts(String(value)),
          evidence: [evidenceAt(doc, ["env", key], `env.${key} = ${REDACTED}`)],
        });
      }
    }
  }

  // Claude Code permission rules and hook commands: a credential typed into a command, e.g.
  // Bash(curl -H "Authorization: Bearer <literal token>" …). Known formats only; placeholders skipped.
  for (const doc of docs) {
    if (!["claude-code-settings", "claude-code-user"].includes(doc.source.kind)) continue;
    const d = doc.data;
    if (!isRecord(d)) continue;
    if (isRecord(d.permissions)) {
      for (const list of ["allow", "ask", "deny"] as const) {
        const rules = d.permissions[list];
        if (!Array.isArray(rules)) continue;
        rules.forEach((rule, i) => {
          if (typeof rule !== "string") return;
          const formats = literalFormats(rule);
          if (!formats.length) return;
          out.push({
            title: `Credential embedded in a permission rule (${formats.join(", ")})`,
            severity: "HIGH",
            confidence: "high",
            method: "static",
            detail:
              "Value not shown. A credential written into a permission rule is stored in plain text in the settings file and is visible to the agent and anyone who can read the repository.",
            secretValues: secretMatches(rule),
            evidence: [
              evidenceAt(
                doc,
                ["permissions", list, i],
                `permissions.${list}[${i}] contains ${formats.join(", ")}: ${REDACTED}`,
              ),
            ],
          });
        });
      }
    }
    if (isRecord(d.hooks)) {
      for (const [event, matchers] of Object.entries(d.hooks)) {
        if (!Array.isArray(matchers)) continue;
        matchers.forEach((m, mi) => {
          if (!isRecord(m) || !Array.isArray(m.hooks)) return;
          m.hooks.forEach((h, hi) => {
            if (!isRecord(h) || typeof h.command !== "string") return;
            const formats = literalFormats(h.command);
            if (!formats.length) return;
            out.push({
              title: `Credential embedded in a ${event} hook command (${formats.join(", ")})`,
              severity: "HIGH",
              confidence: "high",
              method: "static",
              detail:
                "Value not shown. A credential written into a hook command is stored in plain text in the settings file and is visible to the agent and anyone who can read the repository.",
              secretValues: secretMatches(h.command),
              evidence: [
                evidenceAt(
                  doc,
                  ["hooks", event, mi, "hooks", hi, "command"],
                  `hooks.${event}[${mi}].hooks[${hi}] contains ${formats.join(", ")}: ${REDACTED}`,
                ),
              ],
            });
          });
        });
      }
    }
  }

  // Agent definitions (Markdown): known formats only, anywhere in the file.
  for (const doc of docs) {
    if (doc.source.kind !== "claude-code-agent") continue;
    for (const { name, pattern } of SECRET_PATTERNS) {
      pattern.lastIndex = 0;
      const m = pattern.exec(doc.text);
      pattern.lastIndex = 0;
      if (m) {
        out.push({
          title: `Credential found in agent definition (${name})`,
          severity: "HIGH",
          confidence: "high",
          method: "static",
          secretValues: secretMatches(m[0]),
          evidence: [
            {
              file: doc.source.displayPath,
              line: lineAt(doc.text, m.index),
              snippet: `${name}: ${REDACTED}`,
            },
          ],
        });
      }
    }
  }
  return out;
}
