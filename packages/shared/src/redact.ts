/**
 * Secret redaction utilities.
 *
 * The scanner must never emit secret values. Every evidence snippet passes through
 * `redactText` before it is stored in a finding, and environment / header values are
 * never copied into evidence at all (only their key names are).
 */

export const REDACTED = "[REDACTED]";

/** Patterns for well-known credential formats. Order matters: specific before generic. */
export const SECRET_PATTERNS: { name: string; pattern: RegExp }[] = [
  {
    name: "Private key block",
    pattern: /-----BEGIN [A-Z ]*PRIVATE KEY-----[\s\S]*?(-----END [A-Z ]*PRIVATE KEY-----|$)/g,
  },
  { name: "Anthropic API key", pattern: /sk-ant-[A-Za-z0-9_-]{16,}/g },
  { name: "Context7 API key", pattern: /ctx7sk-[A-Za-z0-9-]{20,}/g },
  // The lookbehind keeps "sk-" from matching inside a word: a Notion slug ("My-Task-2a9b…"), a path
  // ("hooks/ask-before-risky-commands.sh"). Keys glued to a prefix have their own pattern (Context7).
  {
    name: "OpenAI API key",
    pattern: /(?<![A-Za-z0-9])sk-(?:proj-|svcacct-)?[A-Za-z0-9_-]{20,}/g,
  },
  {
    name: "Stripe secret key",
    pattern: /(?:sk|rk)_(?:live|test)_[A-Za-z0-9]{16,}/g,
  },
  { name: "Stripe webhook secret", pattern: /whsec_[A-Za-z0-9]{16,}/g },
  { name: "GitHub token", pattern: /(?:ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9]{20,}/g },
  { name: "GitHub fine-grained token", pattern: /github_pat_[A-Za-z0-9_]{20,}/g },
  { name: "GitLab token", pattern: /glpat-[A-Za-z0-9_-]{20,}/g },
  { name: "Slack token", pattern: /xox[abposr]-[A-Za-z0-9-]{10,}/g },
  { name: "AWS access key ID", pattern: /\b(?:AKIA|ASIA)[A-Z0-9]{16}\b/g },
  { name: "Google API key", pattern: /AIza[0-9A-Za-z_-]{35}/g },
  // Quantifiers below are bounded on purpose: an unbounded run that has to be re-scanned from every
  // possible start makes hostile input (a megabyte of "postgres://a:" or "eyJ…-eyJ…") quadratic.
  {
    name: "JSON Web Token",
    pattern: /\beyJ[A-Za-z0-9_-]{8,4096}\.[A-Za-z0-9_-]{8,4096}\.[A-Za-z0-9_-]{8,4096}/g,
  },
  {
    name: "Supabase/Postgres connection string password",
    pattern: /(postgres(?:ql)?:\/\/[^:\s/]{1,256}:)[^@\s]{1,512}(@)/g,
  },
  { name: "URL credentials", pattern: /(https?:\/\/[^:\s/@]{1,256}:)[^@\s/]{1,512}(@)/g },
  {
    // mysql://, mongodb(+srv)://, redis(s)://, amqp://, mssql:// ... (postgres and http(s) above).
    // redis://:password@host has an empty user part.
    name: "Connection string password",
    pattern:
      /\b(?!(?:postgres(?:ql)?|https?):)([a-z][a-z0-9+.-]{0,31}:\/\/[^:\s/@]{0,256}:)(?![$%{])[^@\s/]{1,512}(@)/gi,
  },
  {
    // mysql -pSECRET / mysqldump -pSECRET: the password is glued to -p (lowercase; -P is the port).
    name: "MySQL command-line password",
    pattern:
      /(\b(?:mysql|mysqldump|mysqladmin|mysqlimport|mysqlcheck|mariadb|mariadb-dump)\b[^\n|;&]{0,400}?\s-p)(?![$%{])[^\s"']+/g,
  },
  {
    // curl -u user:SECRET / --user user:SECRET
    name: "Command-line user:password",
    pattern: /((?:^|\s)(?:-u|--user)\s{1,8}[^:\s"']{1,256}:)(?![$%{])[^\s"']+/g,
  },
  {
    // DB_PASS=..., MYSQL_PASS=..., PASS=... (the generic assignment rule only knows "password")
    name: "Password variable",
    pattern: /(\b[A-Z0-9_]*PASS\s*=\s*)(?![$%{])[^\s"',}]+/g,
  },
  {
    // Authorization: Basic <base64>, Authorization: Token <hex>, Authorization: <raw key> and vendor
    // schemes (Klaviyo-API-Key, DeepL-Auth-Key, SSWS …) written into a command or rule. Bearer has its
    // own entry below. Needs a digit and 16+ characters, so prose such as "Authorization: Basic
    // authentication" is not reported as a credential.
    name: "Authorization header",
    pattern:
      /((?:proxy-)?authorization["']?\s{0,8}[:=]\s{0,8}["']?(?:(?!bearer\b)[A-Za-z][A-Za-z0-9-]{1,30}\s{1,8})?)(?![$%{<[])(?=[A-Za-z0-9._~+/=:-]{0,64}[0-9])[A-Za-z0-9._~+/=:-]{16,}/gi,
  },
  { name: "Bearer token", pattern: /(Bearer\s{1,8})[A-Za-z0-9._~+/=-]{8,}/gi },
];

/**
 * Masked in any text, but too loose to count as a detected credential: any Authorization value of
 * 8+ characters and the whole value of a Cookie header.
 */
const REDACT_ONLY_PATTERNS: RegExp[] = [
  /((?:proxy-)?authorization["']?\s{0,8}[:=]\s{0,8}["']?(?:(?!bearer\b)[A-Za-z][A-Za-z0-9-]{1,30}\s{1,8})?)(?![$%{<[])[A-Za-z0-9._~+/=:-]{8,}(?![A-Za-z0-9._~+/=:-])(?!\s{1,8}[$%{<[])/gi,
  /((?:^|[\s"'`;(-])(?:set-)?cookie["']?\s{0,8}[:=]\s{0,8}["']?)(?![\s$%{<[])[^"'`\n]{8,2048}/gi,
];

/** Words of a key name: "X-Api-Key" → x, api, key; "authToken" → auth, token; "DB_PASS" → db, pass. */
export function keyWords(key: string): string[] {
  return key
    .slice(0, 256)
    .replace(/([a-z0-9])([A-Z])/g, "$1 $2")
    .replace(/([A-Z]+)([A-Z][a-z])/g, "$1 $2")
    .toLowerCase()
    .split(/[^a-z0-9]+/)
    .filter(Boolean);
}

/** A whole word that names a secret. Whole words only: "author", "authority" and "tokenizer" are not. */
const SECRET_WORD_RE =
  /^(secrets?|token|passwords?|passwd|pwd|passphrase|credentials?|bearer|cookies?|session|o?auth2?|authorization|authentication|signing|apikey)$/;
/** One lower-case word that ends in a secret word: "accesstoken", "webhooksecret", "pgpassword", "phpsessid". */
const SECRET_SUFFIX_RE =
  /(token|secret|password|passwd|passphrase|apikey|accesskey|privatekey|credentials?|sessionid|sessid)$/;
/** A last word saying the value describes the secret (where it is, how long it lives) rather than being it. */
const DESCRIPTOR_WORD_RE =
  /^(url|uri|endpoint|host|hostname|domain|port|path|file|filename|dir|directory|type|mode|method|scheme|strategy|provider|flow|name|label|title|description|enabled|disabled|required|limits?|count|length|size|min|max|timeout|ttl|expiry|expires|expiration|lifetime|duration|prefix|suffix|format|version|example|sample|placeholder|hint|help|scopes?|audience|issuer|realm|region|field|param|parameter|location|kind|status|error|message|user|username|email|login|id|json|ya?ml|toml|ini|txt|pem|crt|cer|p12|pfx|cfg|conf|properties)$/;

/** Keys whose values should be treated as secrets regardless of content. */
export function isSecretLikeKey(key: string): boolean {
  const words = keyWords(key);
  const last = words[words.length - 1];
  if (!last) return false;
  // "TOKEN_URL", "PASSWORD_MIN_LENGTH", "client_secret_file", "private_key_id": about a secret, not one.
  // A session id and a secret id are credentials themselves.
  const sessionId = last === "id" && /^(sess(ion)?|secret)$/.test(words[words.length - 2] ?? "");
  if (DESCRIPTOR_WORD_RE.test(last) && !sessionId) return false;
  return words.some(
    (w, i) =>
      SECRET_WORD_RE.test(w) ||
      SECRET_SUFFIX_RE.test(w) ||
      (w === "pass" && i === words.length - 1) ||
      (w === "key" && /(api|access|private)$/.test(words[i - 1] ?? "")),
  );
}

/** Returns the names of credential formats found in a value (never the value itself). */
/** Text inside a matched "secret" that marks it as an example rather than a real credential. */
const PLACEHOLDER_MATCH_RE =
  /your|_here\b|here$|x{4,}|replace|insert|dummy|placeholder|<[^>]*>|username|@example\.(com|org|net)\b|:(?:pass|password|pwd|secret|changeme)@/i;
/** "Bearer authentication", "Bearer credentials": an English word after Bearer, not a token. */
const PROSE_BEARER_RE = /^[Bb]earer\s+[a-z]+$/;

/**
 * A match that documentation cut short ("Bearer sk-or-v1-...", "Bearer spd_live_…"): an example of the
 * format, not a credential. `end` is the index just after the match in `text`.
 */
function truncatedExample(match: string, text: string, end: number): boolean {
  return /(\.{3}|…)$/.test(match) || /^(\.{3}|…)/.test(text.slice(end, end + 3));
}

export function detectSecretFormats(input: string): string[] {
  const value = input.length > MAX_DETECT_CHARS ? input.slice(0, MAX_DETECT_CHARS) : input;
  const found = new Set<string>();
  for (const { name, pattern } of SECRET_PATTERNS) {
    pattern.lastIndex = 0;
    // A format only counts if at least one match is not an obvious documentation placeholder
    // ("Bearer YOUR_TOKEN_HERE", "sk-YOUR_OPENAI_KEY_xxxx"): templates are full of those.
    for (const m of value.matchAll(pattern)) {
      if (PLACEHOLDER_MATCH_RE.test(m[0]) || PROSE_BEARER_RE.test(m[0])) continue;
      if (truncatedExample(m[0], value, m.index + m[0].length)) continue;
      found.add(name);
      break;
    }
    pattern.lastIndex = 0;
  }
  return [...found];
}

/**
 * The secret part of every known-format match in a text (prefix and suffix groups removed), so a
 * caller can make sure those exact values never reach output. Placeholders are skipped.
 */
export function secretMatches(input: string): string[] {
  const value = input.length > MAX_DETECT_CHARS ? input.slice(0, MAX_DETECT_CHARS) : input;
  const out = new Set<string>();
  for (const { pattern } of SECRET_PATTERNS) {
    pattern.lastIndex = 0;
    for (const m of value.matchAll(pattern)) {
      if (PLACEHOLDER_MATCH_RE.test(m[0]) || PROSE_BEARER_RE.test(m[0])) continue;
      if (truncatedExample(m[0], value, m.index + m[0].length)) continue;
      const prefix = typeof m[1] === "string" && m[0].startsWith(m[1]) ? m[1] : "";
      const suffix = typeof m[2] === "string" && m[0].endsWith(m[2]) ? m[2] : "";
      const secret = m[0].slice(prefix.length, m[0].length - suffix.length);
      if (secret.length >= 6) out.add(secret);
    }
    pattern.lastIndex = 0;
  }
  return [...out];
}

/** True if the value is a reference to an environment variable or secret store rather than a literal. */
export function isVariableReference(value: string): boolean {
  const v = value.trim();
  return (
    /^\$\{?[A-Za-z_][A-Za-z0-9_]*(:-[^}]*)?\}?$/.test(v) || // $VAR or ${VAR}
    /^\$\{(env|input|secret|secrets):[^}]+\}$/.test(v) || // VS Code / Cursor ${env:VAR} ${input:id}
    /^\$(env|input):[A-Za-z0-9_.-]+$/.test(v) || // $input:id (no braces)
    /^%[A-Za-z_][A-Za-z0-9_]*%$/.test(v) || // Windows %VAR%
    /^\{\{\s*[A-Za-z0-9_.]+\s*\}\}$/.test(v) || // {{ secrets.X }}
    /^op:\/\//.test(v) // 1Password reference
  );
}

/** Shannon entropy in bits per character. */
export function shannonEntropy(value: string): number {
  if (!value) return 0;
  const freq = new Map<string, number>();
  for (const ch of value) freq.set(ch, (freq.get(ch) ?? 0) + 1);
  let entropy = 0;
  for (const count of freq.values()) {
    const p = count / value.length;
    entropy -= p * Math.log2(p);
  }
  return entropy;
}

/** Heuristic: a literal that looks like a generated credential. */
export function looksLikeCredential(value: string): boolean {
  const v = value.trim();
  if (v.length < 16 || v.length > MAX_DETECT_CHARS || /\s/.test(v)) return false;
  if (isVariableReference(v)) return false;
  if (/^(https?:|file:|\/|\.\/|~\/|[A-Za-z]:\\)/.test(v)) return false;
  return shannonEntropy(v) >= 3.5 && /[0-9]/.test(v) && /[A-Za-z]/.test(v);
}

/** Evidence snippets longer than this are truncated before redaction (bounds regex cost on hostile input). */
export const MAX_SNIPPET_CHARS = 2000;
/** Values longer than this are only checked up to this length when detecting secret formats. */
export const MAX_DETECT_CHARS = 8192;

/** Replace any recognised secret material inside free text. */
export function redactText(text: string): string {
  let out =
    text.length > MAX_SNIPPET_CHARS ? `${text.slice(0, MAX_SNIPPET_CHARS)}…[truncated]` : text;
  for (const { pattern } of SECRET_PATTERNS) {
    pattern.lastIndex = 0;
    out = out.replace(pattern, (match, ...groups) => {
      // Patterns with a prefix/suffix capture group keep the non-secret structure.
      const prefix = typeof groups[0] === "string" && match.startsWith(groups[0]) ? groups[0] : "";
      const suffix =
        typeof groups[1] === "string" && groups[1] && match.endsWith(groups[1]) && prefix
          ? groups[1]
          : "";
      return `${prefix}${REDACTED}${suffix}`;
    });
  }
  for (const pattern of REDACT_ONLY_PATTERNS) {
    pattern.lastIndex = 0;
    out = out.replace(pattern, (_m, prefix: string) => `${prefix}${REDACTED}`);
  }
  // Inline assignments like --api-key=abc123, TOKEN=abc123 or X-Api-Key: abc123
  out = out.replace(
    /((?:--?)?([A-Za-z0-9_.-]{2,64})\s{0,4}[=:]\s{0,4})(["']?)([^\s"',}]+)(["']?)/g,
    (m: string, k: string, key: string, q1: string, v: string, q2: string) =>
      !isSecretLikeKey(key) ||
      /authorization$/i.test(key) || // handled above, scheme word kept
      isVariableReference(v) ||
      v.startsWith(REDACTED)
        ? m
        : `${k}${q1}${REDACTED}${q2}`,
  );
  return out;
}

/** Flag or variable names whose value is masked in a command line even when it is not a known secret name. */
function isSensitiveArgName(name: string): boolean {
  return isSecretLikeKey(name) || /(^|[-_])(key|pat|pin|otp|license|licence|auth)$/i.test(name);
}

/** Mask credentials inside a URL: password, secret-looking query values and key-like path segments. */
export function redactUrl(url: string): string {
  let u: URL;
  try {
    u = new URL(url);
  } catch {
    return redactText(url);
  }
  if (!/^(https?|wss?):$/.test(u.protocol)) return redactText(url);
  const path = u.pathname
    .split("/")
    .map((seg) => (looksLikeCredential(safeDecode(seg)) ? REDACTED : seg))
    .join("/");
  const query = [...u.searchParams]
    .map(([k, v]) =>
      v && !isVariableReference(v) && (isSensitiveArgName(k) || looksLikeCredential(v))
        ? `${k}=${REDACTED}`
        : `${k}=${v}`,
    )
    .join("&");
  const auth = u.username ? `${u.username}${u.password ? `:${REDACTED}` : ""}@` : "";
  return redactText(`${u.protocol}//${auth}${u.host}${path}${query ? `?${query}` : ""}${u.hash}`);
}

function safeDecode(s: string): string {
  try {
    return decodeURIComponent(s);
  } catch {
    return s;
  }
}

/** "Name: value" as given to curl -H or mcp-remote --header: mask the value of a credential header. */
function redactHeaderArg(arg: string): string | undefined {
  const m = /^([A-Za-z0-9_.-]{1,64})\s{0,4}:\s{0,4}(\S[\s\S]*)$/.exec(arg);
  if (!m) return undefined;
  const name = m[1]!;
  const value = m[2]!.trim();
  if (!/^((proxy-)?authorization|(set-)?cookie)$/i.test(name) && !isSensitiveArgName(name))
    return undefined;
  const scheme = /^([A-Za-z][A-Za-z0-9-]{1,30})\s+(\S[\s\S]*)$/.exec(value);
  const secret = scheme ? scheme[2]! : value;
  if (isVariableReference(secret) || /^[$%{<[]/.test(secret)) return arg;
  return `${name}: ${scheme ? `${scheme[1]} ` : ""}${REDACTED}`;
}

/**
 * A bare argument that reads as a package or image name ("mcp-server-postgres-v2@1.4.0"), not as a
 * generated key: lower-case, with at least one plain word and no long unbroken run.
 */
function looksLikePackageName(arg: string): boolean {
  if (!/^(@[a-z0-9._-]+\/)?[a-z0-9._-]+([@:][\w.^~*-]+)?$/.test(arg)) return false;
  const parts = arg.split(/[-._@:/]+/).filter(Boolean);
  return parts.some((p) => /^[a-z]{3,}$/.test(p)) && parts.every((p) => p.length <= 20);
}

/**
 * Redact a command-line argument list. Masks the value after a secret-like flag (--access-token V),
 * NAME=value and --flag=value pairs with a secret-like name (docker -e WALLET_PRIVATE_KEY=V),
 * credential headers (--header "Authorization: Basic V"), credentials inside URLs, and any bare
 * argument that looks like a generated key.
 */
export function redactArgs(args: string[]): string[] {
  const out: string[] = [];
  for (let i = 0; i < args.length; i++) {
    const arg = args[i] ?? "";
    const prev = args[i - 1];
    if (!arg || isVariableReference(arg)) {
      out.push(arg);
      continue;
    }
    if (
      prev &&
      /^--?[A-Za-z0-9_-]+$/.test(prev) &&
      isSensitiveArgName(prev) &&
      !arg.startsWith("-")
    ) {
      out.push(REDACTED);
      continue;
    }
    const header = redactHeaderArg(arg);
    if (header !== undefined) {
      out.push(header);
      continue;
    }
    const pair = /^(--?[A-Za-z0-9_.-]+|[A-Za-z_][A-Za-z0-9_.-]*)=([\s\S]+)$/.exec(arg);
    if (pair && !isVariableReference(pair[2]!)) {
      const value = pair[2]!;
      if (isSensitiveArgName(pair[1]!) || (looksLikeCredential(value) && !value.includes("/"))) {
        out.push(`${pair[1]}=${REDACTED}`);
        continue;
      }
      out.push(
        `${pair[1]}=${/^(https?|wss?):\/\//i.test(value) ? redactUrl(value) : redactText(value)}`,
      );
      continue;
    }
    if (/^(https?|wss?):\/\//i.test(arg)) {
      out.push(redactUrl(arg));
      continue;
    }
    out.push(
      looksLikeCredential(arg) && !arg.includes("/") && !looksLikePackageName(arg)
        ? REDACTED
        : redactText(arg),
    );
  }
  return out;
}

/**
 * Replace every occurrence of values the scanner has identified as credentials. A last line of
 * defence: whatever a rule prints, a value NIV-011 classified as a secret never appears in output.
 */
export function scrubValues(text: string, values: readonly string[]): string {
  let out = text;
  for (const v of values) if (v.length >= 6 && out.includes(v)) out = out.split(v).join(REDACTED);
  return out;
}

/** Maximum JSON nesting accepted anywhere. Real agent configs are < 20 levels deep. */
export const MAX_JSON_DEPTH = 128;

/**
 * Linear, non-recursive scan for the maximum bracket nesting depth of JSON(C) text, ignoring
 * brackets inside strings and comments. Used to reject hostile input before recursive parsing.
 */
export function jsonNestingDepth(text: string): number {
  let depth = 0;
  let max = 0;
  let inString = false;
  for (let i = 0; i < text.length; i++) {
    const c = text.charCodeAt(i);
    if (inString) {
      if (c === 92)
        i++; // backslash escape
      else if (c === 34) inString = false;
      continue;
    }
    if (c === 34) inString = true;
    else if (c === 47 && text.charCodeAt(i + 1) === 47) {
      const nl = text.indexOf("\n", i);
      i = nl === -1 ? text.length : nl;
    } else if (c === 47 && text.charCodeAt(i + 1) === 42) {
      const end = text.indexOf("*/", i + 2);
      i = end === -1 ? text.length : end + 1;
    } else if (c === 91 || c === 123) {
      depth++;
      if (depth > max) max = depth;
    } else if (c === 93 || c === 125) depth--;
  }
  return max;
}
