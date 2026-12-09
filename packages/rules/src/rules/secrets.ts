import {
  credentialPathSegments,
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
  textOf,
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
    /_here\b|placeholder|replace|insert|x{4,}|change[-_ ]?me|changeit/i.test(v) ||
    // <token>, [token], {TOKEN}, {{ secrets.X }}: a name in brackets. A bracket inside a generated
    // password ("k8#Lm<2pQ9!vX{4zT") is not one, and neither is a value that starts a JSON structure.
    /<[^<>]{0,64}>|\[[A-Za-z_][^[\]]{0,64}\]|\{\{?\s{0,4}[A-Za-z_$][^{}]{0,64}\}/.test(v) ||
    /^[[{]/.test(v) ||
    // "your" as a word ("your-api-key", "sk-your-key", "enterYourKeyHere"), not inside a random key
    /(?:^|[^A-Za-z0-9])your/i.test(v) ||
    /[a-z]Your[A-Z_-]|YOUR/.test(v) ||
    isEnvVarName(v) || // an environment-variable name, not a value
    /^(api[_-]?key|token|secret|password|pat|access[_-]?token)$/i.test(v) || // the field's own name
    /^__\w+__$/.test(v) || // a marker such as "__schema_init__"
    /\s/.test(v) || // prose ("add tavily token"), not a credential
    // Placeholders written in another language or script. Generated credentials are ASCII, so
    // Korean, Japanese, Chinese, Cyrillic, Arabic, Thai or Devanagari text is an instruction, and so
    // is "sua_openai_api_key_aqui", "ganti_dengan_api_key_anda" or "jeton-exemple-factice".
    /[\p{Script=Cyrillic}\p{Script=Arabic}\p{Script=Devanagari}\p{Script=Thai}\p{Script=Hiragana}\p{Script=Katakana}\p{Script=Han}\p{Script=Hangul}]/u.test(
      v,
    ) ||
    FOREIGN_PLACEHOLDER_RE.test(v) ||
    // Fixture and development values: "fixture-token-abc123", "demo_api_key_12345", "dev-root-token",
    // "sample-not-a-secret", "set-me-before-running", "paste-from-dashboard".
    DEV_VALUE_RE.test(v) ||
    // A run of one or two characters ("aaaa…", the Algorand sandbox token) is a default, not a key.
    new Set(v).size <= 2
  );
}

/** Placeholder words in other languages, as whole parts of a value joined by "_", "-" or ".". */
const FOREIGN_PLACEHOLDER_RE =
  /(?:^|[-_.])(?:aqui|aquí|seu|sua|teu|tua|tu|su|votre|exemple|factice|ganti|dengan|anda|masukkan|disini|reemplaza|reemplazar|reemplace|sustituir|substitua|substituir|inserisci|inserire|tuo|dein|deine|ersetzen|eintragen|jouw|vervang|vervangen)(?=[-_.]|$)/i;

/** Words that mark a value as a test fixture or a development default, as whole parts of the value. */
const DEV_VALUE_RE =
  /(?:^|[-_.])(?:fixtures?|demo|sample|dummy|fake|mock)(?=[-_.]|\d*$)|set[-_]?me(?=[-_.]|$)|paste[-_](?:from|here|in)(?=[-_.]|$)|not[-_]a[-_](?:real[-_])?(?:secret|key|token|password)|dev[-_]root[-_]token/i;

/**
 * "GITHUB_PERSONAL_ACCESS_TOKEN", "OAUTH2_CLIENT_SECRET": upper-case words joined by "_". A part that
 * mixes many letters and digits ("PROD_9F8A7B6C5D4E3F2A") is a generated value, not a word.
 */
function isEnvVarName(v: string): boolean {
  if (!/^[A-Z][A-Z0-9]*(_[A-Z0-9]+)+$/.test(v)) return false;
  return !v
    .split("_")
    .some((p) => p.length >= 8 && /[0-9].*[0-9]/.test(p) && /[A-Z].*[A-Z]/.test(p));
}

/** A key that holds a password or passphrase: PGPASSWORD, DB_PASS, MYSQL_PWD, VAULT_PASSPHRASE. */
function isPasswordKey(key: string): boolean {
  const last = keyWords(key).at(-1) ?? "";
  return /^(pass|passwd|pwd)$|(password|passphrase)$/.test(last);
}

/** Default and example passwords that are not anyone's credential. */
const WEAK_DEFAULT_RE =
  /pass(word)?|passwd|secret|change|example|sample|test|demo|admin|root|default|guest|user|postgres|mysql|redis|mongo|qwerty|letmein|welcome|12345|dev|local/i;
/** Also in leetspeak: P@ssw0rd, W3lc0me!, Adm1n (1 read as i and as l). */
function weakDefault(v: string): boolean {
  if (WEAK_DEFAULT_RE.test(v)) return true;
  const leet = v
    .replace(/[@4]/g, "a")
    .replace(/[$5]/g, "s")
    .replace(/0/g, "o")
    .replace(/3/g, "e")
    .replace(/7/g, "t");
  return (
    WEAK_DEFAULT_RE.test(leet.replace(/[1!]/g, "i")) ||
    WEAK_DEFAULT_RE.test(leet.replace(/[1!]/g, "l"))
  );
}

/** Words that make a spaced value an instruction ("set in the env file") rather than a passphrase. */
const NOT_PASSPHRASE_WORDS = new Set(
  "your here enter set use see the a an in on of to from with for is are be not no none required optional env environment file variable var value values password passwd passphrase secret key token example sample placeholder change replace insert todo tbd vault keychain manager default same as eg must should will put add get leave empty blank this that it".split(
    " ",
  ),
);

/** "correct horse battery staple": three to eight plain words, none of them an instruction word. */
function isPassphrase(v: string): boolean {
  const t = v.trim();
  // A WordPress application password: six groups of four letters and digits ("abcd EFGH 1234 …").
  if (/^([A-Za-z0-9]{4} ){5}[A-Za-z0-9]{4}$/.test(t) && /[0-9]/.test(t)) return true;
  const words = t.split(/\s+/);
  return (
    t.length >= 16 &&
    t.length <= 256 &&
    words.length >= 3 &&
    words.length <= 8 &&
    // Plain words only: "y0ur app1 p4ss w0rd" is a template's stand-in, not a passphrase.
    words.every((w) => /^[A-Za-z]{2,}[.,!]?$/.test(w)) &&
    !words.some((w) => NOT_PASSPHRASE_WORDS.has(w.toLowerCase().replace(/[.,!]+$/, ""))) &&
    // The best-known example passphrase of all (xkcd 936).
    t.toLowerCase() !== "correct horse battery staple"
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

/**
 * True if the value contains a variable reference: "${NAME}" (also "${env:NAME}", "${{ secrets.X }}")
 * anywhere, or "$NAME" standing as its own word ("Bearer $TOKEN", "postgres://u:$PGPASS@db"). A "$"
 * inside a run of letters and digits is part of a literal: "9fK$Wq2zLp8vNx" is a password (frozen
 * case C19). Both tests are linear: the gaps are bounded and stop at the next "$" or brace.
 */
function embedsReference(v: string): boolean {
  return (
    /\$\{\{?[^{}$]{1,256}\}/.test(v) ||
    /(?:^|[^A-Za-z0-9_$])\$[A-Z_][A-Z0-9_]{0,127}(?![A-Za-z0-9_])/.test(v)
  );
}

/** Classify a literal value found under a key. Returns undefined if it is not a likely secret. */
export function classifySecret(key: string, value: unknown): Classified | undefined {
  if (typeof value !== "string") return undefined;
  const v = value.trim();
  if (!v || isVariableReference(v) || PLACEHOLDER_RE.test(v)) return undefined;
  // A public blockchain address (an ERC-20 contract, a wallet), not a key.
  if (/^0x[0-9a-fA-F]{40}$/.test(v)) return undefined;
  if (keyWords(key).some((w) => /^cookies?$/.test(w)) && cookieSecrets(v).length) {
    return {
      severity: "MEDIUM",
      confidence: "high",
      method: "heuristic",
      reason: "session cookie with a generated value",
    };
  }
  // Values that embed a variable reference (e.g. "Bearer ${TOKEN}") are references, not literals.
  if (embedsReference(v) && !detectSecretFormats(v).length) return undefined;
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
    !/^(true|false|\d+)$/i.test(v) &&
    // The name of a credential class or mechanism ("AzureCliCredential", "DefaultAzureCredential",
    // "ManagedIdentityCredential"), which says how to sign in, not a secret.
    !/^[A-Z][A-Za-z]{2,60}(?:Credentials?|Provider|Identity|Auth|Authentication)$/.test(v)
  ) {
    return {
      severity: "MEDIUM",
      confidence: looksLikeCredential(v) ? "high" : "medium",
      method: "heuristic",
      reason: "literal value under a secret-like key name",
    };
  }
  // Passwords are often shorter than generated keys ("Winter2024!") or several words. Only under a
  // password key, with letters and a digit or symbol, and not a default such as "admin123".
  if (isPasswordKey(key)) {
    const passphrase = /\s/.test(v) && isPassphrase(v);
    const short =
      v.length >= 8 &&
      v.length < 12 &&
      /[A-Za-z]/.test(v) &&
      /[^A-Za-z]/.test(v) &&
      !weakDefault(v) &&
      !isPlaceholderSecret(v) &&
      !isFilePath(v);
    if (passphrase || short)
      return {
        severity: "MEDIUM",
        confidence: "medium",
        method: "heuristic",
        reason: passphrase
          ? "literal passphrase under a password key name"
          : "literal password under a password key name",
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

function safeDecode(s: string): string {
  try {
    return decodeURIComponent(s);
  } catch {
    return s;
  }
}

/**
 * URLs written inside a shell string, at most 16: the text from "https://" up to a blank, a quote or
 * a shell operator. Linear: each URL ends where the next one could start at the earliest.
 */
function urlsIn(text: string): string[] {
  if (!/\s/.test(text)) return [];
  const out: string[] = [];
  for (const m of text.matchAll(/\b(?:https?|wss?):\/\/[^\s"'`;|&<>()]+/gi)) {
    out.push(m[0]);
    if (out.length >= 16) break;
  }
  return out;
}

/**
 * Credentials inside a URL: a password that is not a reference, placeholder or local default, query
 * values under secret-like names, and credential path segments (known formats, Zapier tokens).
 */
function urlSecrets(url: string): string[] {
  let u: URL;
  try {
    u = new URL(url);
  } catch {
    return secretMatches(url);
  }
  const out: string[] = [];
  const password = safeDecode(u.password);
  if (
    u.password &&
    !isVariableReference(password) &&
    !isPlaceholderSecret(password) &&
    !localDevUrlPassword(url)
  )
    out.push(u.password, password);
  // At most 256 parameters, and none shorter than any credential classifySecret reports (8): a
  // megabyte of "a=1&" was a quarter of a million classifications.
  let params = 0;
  for (const pair of u.search.slice(1).split("&")) {
    const eq = pair.indexOf("=");
    if (eq < 0 || pair.length - eq - 1 < 8) continue;
    if (++params > 256) break;
    const raw = pair.slice(eq + 1);
    const v = safeDecode(raw.replace(/\+/g, " "));
    // Both forms: the encoded one is what other evidence (a shell string) shows.
    if (classifySecret(safeDecode(pair.slice(0, eq)), v)) out.push(v, raw);
  }
  out.push(...credentialPathSegments(u));
  return [...new Set(out)];
}

/**
 * Header names that carry a credential although the generic key list does not know them:
 * Ocp-Apim-Subscription-Key, X-Functions-Key, X-Key. Keys that only identify a request or a cache
 * entry, and public keys, are not credentials.
 */
export function isCredentialHeaderName(name: string): boolean {
  const words = keyWords(name);
  const last = words.at(-1) ?? "";
  return (
    /^(key|apikey|token|secret|signature|password)$/.test(last) &&
    !words.some((w) =>
      /^(idempotency|cache|public|publishable|site|partition|sort|primary|foreign|dedup|deduplication|routing|lookup|request|trace|correlation|event|message)$/.test(
        w,
      ),
    )
  );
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
          secretValues: secretParts(textOf(value)),
          evidence: [
            evidenceAt(s.doc, [...s.path, "env", key], `${s.name} env.${key} = ${REDACTED}`),
          ],
        });
      }
    }
    for (const [key, value] of Object.entries(s.headers)) {
      const c =
        classifySecret(key, value) ??
        (/^(authorization|x-api-key|api-key|cookie)$/i.test(key) || isCredentialHeaderName(key)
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
          secretValues: secretParts(textOf(value)),
          evidence: [
            evidenceAt(
              s.doc,
              [...s.path, s.headersKey, key],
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
      // A hosted MCP URL handed to a bridge (mcp-remote https://…?api_key=…, a Zapier token path),
      // as the argument or inside a shell string (bash -c "npx mcp-remote https://…?api_key=…").
      const urls =
        c || header ? [] : /^(https?|wss?):\/\//i.test(literal) ? [literal] : urlsIn(arg);
      if (urls.length) {
        const inUrl = [...new Set(urls.flatMap(urlSecrets))];
        if (inUrl.length)
          out.push({
            title: `Credential embedded in a URL argument of MCP server "${s.name}"`,
            severity: "HIGH",
            confidence: "high",
            method: inUrl.some((v) => detectSecretFormats(v).length) ? "static" : "heuristic",
            server: s.name,
            detail:
              "Value not shown. Anyone with this URL can use the server as you; command-line arguments are also visible to other local processes. Pass the key in an environment variable or a header read from one.",
            secretValues: inUrl,
            evidence: [
              evidenceAt(
                s.doc,
                [...s.path, "args", i],
                `${s.name} args[${i}] contains credentials (${REDACTED})`,
              ),
            ],
          });
        if (/^(https?|wss?):\/\//i.test(literal)) return;
      }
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
      const inUrl = urlSecrets(s.url);
      if (inUrl.length) {
        out.push({
          title: `Credential embedded in MCP server "${s.name}" URL`,
          severity: "HIGH",
          confidence: "high",
          method: "static",
          server: s.name,
          secretValues: inUrl,
          evidence: [
            evidenceAt(
              s.doc,
              [...s.path, s.urlKey],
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
          secretValues: secretParts(textOf(value)),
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
    for (const { name, pattern, ignore } of SECRET_PATTERNS) {
      pattern.lastIndex = 0;
      const m = pattern.exec(doc.text);
      pattern.lastIndex = 0;
      if (m && !ignore?.(doc.text, m.index)) {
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
