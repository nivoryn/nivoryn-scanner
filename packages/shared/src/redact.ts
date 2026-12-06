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
  { name: "OpenAI API key", pattern: /sk-(?:proj-|svcacct-)?[A-Za-z0-9_-]{20,}/g },
  { name: "Stripe secret key", pattern: /(?:sk|rk)_(?:live|test)_[A-Za-z0-9]{16,}/g },
  { name: "Stripe webhook secret", pattern: /whsec_[A-Za-z0-9]{16,}/g },
  { name: "GitHub token", pattern: /(?:ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9]{20,}/g },
  { name: "GitHub fine-grained token", pattern: /github_pat_[A-Za-z0-9_]{20,}/g },
  { name: "GitLab token", pattern: /glpat-[A-Za-z0-9_-]{20,}/g },
  { name: "Slack token", pattern: /xox[abposr]-[A-Za-z0-9-]{10,}/g },
  { name: "AWS access key ID", pattern: /\b(?:AKIA|ASIA)[A-Z0-9]{16}\b/g },
  { name: "Google API key", pattern: /AIza[0-9A-Za-z_-]{35}/g },
  {
    name: "JSON Web Token",
    pattern: /\beyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}/g,
  },
  {
    name: "Supabase/Postgres connection string password",
    pattern: /(postgres(?:ql)?:\/\/[^:\s/]+:)[^@\s]+(@)/g,
  },
  { name: "URL credentials", pattern: /(https?:\/\/[^:\s/@]+:)[^@\s/]+(@)/g },
  {
    // mysql://, mongodb(+srv)://, redis(s)://, amqp://, mssql:// ... (postgres and http(s) above).
    // redis://:password@host has an empty user part.
    name: "Connection string password",
    pattern:
      /\b(?!(?:postgres(?:ql)?|https?):)([a-z][a-z0-9+.-]*:\/\/[^:\s/@]*:)(?![$%{])[^@\s/]+(@)/gi,
  },
  {
    // mysql -pSECRET / mysqldump -pSECRET: the password is glued to -p (lowercase; -P is the port).
    name: "MySQL command-line password",
    pattern:
      /(\b(?:mysql|mysqldump|mysqladmin|mysqlimport|mysqlcheck|mariadb|mariadb-dump)\b[^\n|;&]*?\s-p)(?![$%{])[^\s"']+/g,
  },
  {
    // curl -u user:SECRET / --user user:SECRET
    name: "Command-line user:password",
    pattern: /((?:^|\s)(?:-u|--user)\s+[^:\s"']+:)(?![$%{])[^\s"']+/g,
  },
  {
    // DB_PASS=..., MYSQL_PASS=..., PASS=... (the generic assignment rule only knows "password")
    name: "Password variable",
    pattern: /(\b[A-Z0-9_]*PASS\s*=\s*)(?![$%{])[^\s"',}]+/g,
  },
  { name: "Bearer token", pattern: /(Bearer\s+)[A-Za-z0-9._~+/=-]{8,}/gi },
];

/** Keys whose values should be treated as secrets regardless of content. */
const SECRET_KEY_PATTERN =
  /(api[-_]?key|apikey|secret|token|passw(or)?d|passwd|pwd|(?:^|[_-])pass$|auth|credential|private[-_]?key|access[-_]?key|session|cookie|bearer|signing)/i;

export function isSecretLikeKey(key: string): boolean {
  return SECRET_KEY_PATTERN.test(key);
}

/** Returns the names of credential formats found in a value (never the value itself). */
/** Text inside a matched "secret" that marks it as an example rather than a real credential. */
const PLACEHOLDER_MATCH_RE =
  /your|_here\b|here$|x{4,}|replace|insert|dummy|placeholder|<[^>]*>|username|@example\.(com|org|net)\b|:(?:pass|password|pwd|secret|changeme)@/i;
/** "Bearer authentication", "Bearer credentials": an English word after Bearer, not a token. */
const PROSE_BEARER_RE = /^[Bb]earer\s+[a-z]+$/;

export function detectSecretFormats(input: string): string[] {
  const value = input.length > MAX_DETECT_CHARS ? input.slice(0, MAX_DETECT_CHARS) : input;
  const found = new Set<string>();
  for (const { name, pattern } of SECRET_PATTERNS) {
    pattern.lastIndex = 0;
    // A format only counts if at least one match is not an obvious documentation placeholder
    // ("Bearer YOUR_TOKEN_HERE", "sk-YOUR_OPENAI_KEY_xxxx"): templates are full of those.
    const matches = value.match(pattern) ?? [];
    if (matches.some((m) => !PLACEHOLDER_MATCH_RE.test(m) && !PROSE_BEARER_RE.test(m)))
      found.add(name);
    pattern.lastIndex = 0;
  }
  return [...found];
}

/** True if the value is a reference to an environment variable or secret store rather than a literal. */
export function isVariableReference(value: string): boolean {
  const v = value.trim();
  return (
    /^\$\{?[A-Za-z_][A-Za-z0-9_]*(:-[^}]*)?\}?$/.test(v) || // $VAR or ${VAR}
    /^\$\{(env|input|secret|secrets):[^}]+\}$/.test(v) || // VS Code / Cursor ${env:VAR} ${input:id}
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
  // Inline assignments like --api-key=abc123 or TOKEN=abc123
  out = out.replace(
    /((?:--?)?[A-Za-z0-9_-]*(?:api[-_]?key|secret|token|password|passwd|pwd|credential)[A-Za-z0-9_-]*\s*[=:]\s*)("?)([^\s"',}]+)("?)/gi,
    (_m, k: string, q1: string, v: string, q2: string) =>
      isVariableReference(v) || v === REDACTED ? `${k}${q1}${v}${q2}` : `${k}${q1}${REDACTED}${q2}`,
  );
  return out;
}

/** Redact a single command-line argument list, also masking values that follow secret-like flags. */
export function redactArgs(args: string[]): string[] {
  const out: string[] = [];
  for (let i = 0; i < args.length; i++) {
    const arg = args[i] ?? "";
    const prev = args[i - 1];
    if (
      prev &&
      /^--?[A-Za-z0-9_-]+$/.test(prev) &&
      isSecretLikeKey(prev) &&
      !isVariableReference(arg) &&
      !arg.startsWith("-")
    ) {
      out.push(REDACTED);
      continue;
    }
    out.push(looksLikeCredential(arg) && !arg.includes("/") ? REDACTED : redactText(arg));
  }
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
