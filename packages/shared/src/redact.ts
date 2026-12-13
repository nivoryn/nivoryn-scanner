/**
 * Secret redaction utilities.
 *
 * The scanner must never emit secret values. Every evidence snippet passes through
 * `redactText` before it is stored in a finding, and environment / header values are
 * never copied into evidence at all (only their key names are).
 */

export const REDACTED = "[REDACTED]";

/** Patterns for well-known credential formats. Order matters: specific before generic. */
export const SECRET_PATTERNS: {
  name: string;
  pattern: RegExp;
  /** A match that is not a credential in its context (text before it): still masked, not reported. */
  ignore?: (text: string, index: number) => boolean;
}[] = [
  {
    name: "Private key block",
    // PEM ("-----BEGIN RSA PRIVATE KEY-----") and OpenPGP ("-----BEGIN PGP PRIVATE KEY BLOCK-----").
    pattern:
      /-----BEGIN [A-Z ]*PRIVATE KEY(?: BLOCK)?-----[\s\S]*?(-----END [A-Z ]*PRIVATE KEY(?: BLOCK)?-----|$)/g,
  },
  { name: "Anthropic API key", pattern: /sk-ant-[A-Za-z0-9_-]{16,}/g },
  { name: "Context7 API key", pattern: /ctx7sk-[A-Za-z0-9-]{20,}/g },
  // The lookbehind keeps "sk-" from matching inside a word: a Notion slug ("My-Task-2a9b…"), a path
  // ("hooks/ask-before-risky-commands.sh"). Keys glued to a prefix have their own pattern (Context7).
  {
    name: "OpenAI API key",
    // "sk-ant-" is an Anthropic key (above), not a second credential of another kind.
    pattern: /(?<![A-Za-z0-9])sk-(?!ant-)(?:proj-|svcacct-)?[A-Za-z0-9_-]{20,}/g,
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
  { name: "npm access token", pattern: /(?<![A-Za-z0-9_])npm_[A-Za-z0-9]{36,40}(?![A-Za-z0-9])/g },
  { name: "Hugging Face token", pattern: /(?<![A-Za-z0-9_])hf_[A-Za-z0-9]{30,40}(?![A-Za-z0-9])/g },
  { name: "SendGrid API key", pattern: /\bSG\.[A-Za-z0-9_-]{22}\.[A-Za-z0-9_-]{43}\b/g },
  { name: "Shopify access token", pattern: /\bshp(?:at|ss|ca|pa)_[a-fA-F0-9]{32}\b/g },
  { name: "DigitalOcean token", pattern: /\bdo[opr]_v1_[a-f0-9]{64}\b/g },
  { name: "Supabase secret key", pattern: /\bsb_secret_[A-Za-z0-9_-]{20,}/g },
  // Quantifiers below are bounded on purpose: an unbounded run that has to be re-scanned from every
  // possible start makes hostile input (a megabyte of "postgres://a:" or "eyJ…-eyJ…") quadratic.
  {
    name: "JSON Web Token",
    pattern: /\beyJ[A-Za-z0-9_-]{8,4096}\.[A-Za-z0-9_-]{8,4096}\.[A-Za-z0-9_-]{8,4096}/g,
  },
  {
    name: "Supabase/Postgres connection string password",
    // The password runs to the "@" that is followed by the host: "u:p@ss@db" leaks nothing.
    pattern:
      /(postgres(?:ql)?:\/\/[^:\s/@]{1,256}:)[^\s/]{1,512}?(@)(?=(?=([^@\s/?#]{1,256}))\3(?!@))/g,
  },
  {
    name: "URL credentials",
    pattern: /(https?:\/\/[^:\s/@]{1,256}:)[^\s/]{1,512}?(@)(?=(?=([^@\s/?#]{1,256}))\3(?!@))/g,
  },
  {
    // mysql://, mongodb(+srv)://, redis(s)://, amqp://, mssql:// ... (postgres and http(s) above).
    // redis://:password@host has an empty user part.
    name: "Connection string password",
    pattern:
      /\b(?!(?:postgres(?:ql)?|https?):)([a-z][a-z0-9+.-]{0,31}:\/\/[^:\s/@]{0,256}:)(?![$%{])[^\s/]{1,512}?(@)(?=(?=([^@\s/?#]{1,256}))\3(?!@))/gi,
  },
  {
    // ADO.NET / ODBC / Npgsql connection strings: "Server=db;User Id=sa;Password=V;" or "…;Pwd=V".
    // The key starts the string or follows ";", and the value ends the string, a ";" or a quote, so
    // prose such as "password=abc is …" does not count. Default words ("postgres", "changeme"), masks
    // and strings for a database on this machine (Host=localhost) are not anyone's credential.
    name: "Key=value connection string password",
    pattern:
      /((?:^|;)\s{0,8}(?:password|pwd)\s{0,8}=\s{0,8})(?![$%{<[*]|(?:changeme|change_me|password\d*|passw0rd|pass|pwd|secret|example|test|demo|dev|local|admin|root|sa|guest|postgres|mysql|redis|mongo|123456\d*)\s{0,8}(?:[;"']|$))[^;\s"']{4,256}(?=\s{0,8}[;"']|$)/gi,
    ignore: (text, index) =>
      /(?:host|server|data source|address|addr)\s{0,4}=\s{0,4}(?:localhost|127\.0\.0\.1|\(local\)|\.)[,;:][^"'\n]*$/i.test(
        text.slice(Math.max(0, index - 256), index),
      ),
  },
  {
    // Azure Storage "AccountKey=…" and Service Bus / Event Hubs "SharedAccessKey=…". The storage
    // emulator's published development key (AccountName=devstoreaccount1) is not a credential.
    name: "Azure account key",
    pattern:
      /((?:^|;)\s{0,8}(?<!AccountName=devstoreaccount1;\s{0,8})(?:AccountKey|SharedAccessKey)\s{0,8}=\s{0,8})(?![$%{<[])[A-Za-z0-9+/]{16,256}={0,2}/gi,
  },
  {
    // https://api.telegram.org/bot<id>:<token>/… : the bot id, a colon, then 35 characters from "AA".
    name: "Telegram bot token",
    pattern: /((?<![0-9])[0-9]{6,12}:)AA[A-Za-z0-9_-]{32,36}(?![A-Za-z0-9_-])/g,
  },
  {
    // Anyone holding a webhook URL can post to the channel.
    name: "Discord webhook URL",
    pattern:
      /(discord(?:app)?\.com\/api\/(?:v\d{1,2}\/)?webhooks\/[0-9]{6,24}\/)[A-Za-z0-9_-]{40,100}/g,
  },
  {
    name: "Slack webhook URL",
    pattern:
      /(hooks\.slack\.com\/(?:services|workflows|triggers)\/T[A-Z0-9]{5,15}\/[A-Z0-9]{6,15}\/)[A-Za-z0-9]{16,48}/g,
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
    pattern: /(\b[A-Z0-9_]*PASS\s*=\s*)(?![$%{])(?:"[^"\n]{1,512}"|'[^'\n]{1,512}'|[^\s"',}]+)/g,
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
  // A password with "/" in it ("mongodb://u:ab/cd@host"): not a valid URL, so not reported, but masked.
  // "http://localhost:3000/@vite/client" is a port and a path, not a password.
  /([a-z][a-z0-9+.-]{0,31}:\/\/[^:\s/@]{0,256}:)(?!\d{1,5}(?:\/|$))(?![$%{])[^\s@]{1,512}?(@)(?=(?=([^@\s/?#]{1,256}))\3(?!@))/gi,
  // sshpass -p SECRET, docker/podman/helm login -p SECRET (-p is the port for ssh, so only these).
  /(\bsshpass\s{1,8}(?:-[A-Za-z]\s{1,8}\S{1,256}\s{1,8}){0,4}-p\s{0,8})(?![$%{-])(?:"[^"\n]{1,512}"|'[^'\n]{1,512}'|[^\s"']+)/g,
  /(\b(?:docker|podman|helm|oras|buildah|skopeo|nerdctl)\b[^\n|;&]{0,200}?\blogin\b[^\n|;&]{0,200}?\s-p\s{1,8})(?![$%{-])(?:"[^"\n]{1,512}"|'[^'\n]{1,512}'|[^\s"']+)/g,
  // Azure SAS signature, Twilio API key secrets, Discord bot tokens.
  /([?&]sig=)[A-Za-z0-9%+/=]{20,512}/g,
  /(?<![A-Za-z0-9])()SK[0-9a-f]{32}(?![A-Za-z0-9])/g,
  /(?<![A-Za-z0-9])()[MN][A-Za-z0-9]{23,25}\.[A-Za-z0-9_-]{6}\.[A-Za-z0-9_-]{27,38}(?![A-Za-z0-9_-])/g,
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
  /^(url|uri|endpoint|host|hostname|domain|port|path|file|filename|dir|directory|type|mode|method|scheme|strategy|provider|flow|name|label|title|description|enabled|disabled|required|limits?|count|length|size|min|max|timeout|ttl|expiry|expires|expiration|lifetime|duration|prefix|suffix|format|version|example|sample|placeholder|hint|help|scopes?|audience|issuer|realm|region|field|param|parameter|location|address|kind|status|error|message|user|username|email|login|id|json|ya?ml|toml|ini|txt|pem|crt|cer|p12|pfx|cfg|conf|properties)$/;

/** Words that make a "…Token" key a pagination or sync cursor (Google, AWS, Graph, MongoDB). */
const PAGINATION_WORD_RE =
  /^(page|pages|paging|pagination|next|prev|previous|sync|continuation|cursor|resume|delta|offset|marker)$/;

/** Keys whose values should be treated as secrets regardless of content. */
export function isSecretLikeKey(key: string): boolean {
  const words = keyWords(key);
  const last = words[words.length - 1];
  if (!last) return false;
  // nextPageToken, nextSyncToken, startPageToken, resumeToken: where a listing continues.
  if (last === "token" && words.some((w) => PAGINATION_WORD_RE.test(w))) return false;
  // "TOKEN_URL", "PASSWORD_MIN_LENGTH", "client_secret_file", "private_key_id": about a secret, not one.
  // A session id and a secret id are credentials themselves.
  const sessionId = last === "id" && /^(sess(ion)?|secret)$/.test(words[words.length - 2] ?? "");
  if (DESCRIPTOR_WORD_RE.test(last) && !sessionId) return false;
  return words.some(
    (w, i) =>
      SECRET_WORD_RE.test(w) ||
      SECRET_SUFFIX_RE.test(w) ||
      (w === "pass" && i === words.length - 1) ||
      (w === "key" &&
        /(api|access|private|subscription|functions?|master|admin|service|account|shared|signing|encryption)$/.test(
          words[i - 1] ?? "",
        )),
  );
}

/** Returns the names of credential formats found in a value (never the value itself). */
/** Text inside a matched "secret" that marks it as an example rather than a real credential. */
const PLACEHOLDER_MATCH_RE =
  /your|_here\b|here$|x{4,}|replace|insert|dummy|placeholder|<[^<>]{0,64}>|username|@example\.(com|org|net)\b|:(?:pass|password|pwd|secret|changeme)@/i;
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
  return detectSecretMatches(input).map((m) => m.name);
}

/**
 * The first counted match of each credential format in a text, with its offset: the same matches
 * `detectSecretFormats` counts (documentation placeholders, cut-short examples and ignored contexts
 * are skipped), for callers that need to say where the credential is.
 */
export function detectSecretMatches(
  input: string,
): { name: string; index: number; match: string }[] {
  const value = input.length > MAX_SCAN_CHARS ? input.slice(0, MAX_SCAN_CHARS) : input;
  const found: { name: string; index: number; match: string }[] = [];
  for (const { name, pattern, ignore } of SECRET_PATTERNS) {
    pattern.lastIndex = 0;
    // A format only counts if at least one match is not an obvious documentation placeholder
    // ("Bearer YOUR_TOKEN_HERE", "sk-YOUR_OPENAI_KEY_xxxx"): templates are full of those.
    for (const m of value.matchAll(pattern)) {
      if (PLACEHOLDER_MATCH_RE.test(m[0]) || PROSE_BEARER_RE.test(m[0])) continue;
      if (truncatedExample(m[0], value, m.index + m[0].length)) continue;
      if (ignore?.(value, m.index)) continue;
      found.push({ name, index: m.index, match: m[0] });
      break;
    }
    pattern.lastIndex = 0;
  }
  return found;
}

/**
 * The secret part of every known-format match in a text (prefix and suffix groups removed), so a
 * caller can make sure those exact values never reach output. Placeholders are skipped.
 */
export function secretMatches(input: string): string[] {
  const value = input.length > MAX_SCAN_CHARS ? input.slice(0, MAX_SCAN_CHARS) : input;
  const out = new Set<string>();
  for (const { pattern, ignore } of SECRET_PATTERNS) {
    pattern.lastIndex = 0;
    for (const m of value.matchAll(pattern)) {
      if (PLACEHOLDER_MATCH_RE.test(m[0]) || PROSE_BEARER_RE.test(m[0])) continue;
      if (truncatedExample(m[0], value, m.index + m[0].length)) continue;
      if (ignore?.(value, m.index)) continue;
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
/** Formats that are a password inside a URL or command line, not a generated token. */
const PASSWORD_FORMATS = new Set([
  "Supabase/Postgres connection string password",
  "URL credentials",
  "Connection string password",
  "Key=value connection string password",
  "MySQL command-line password",
  "Command-line user:password",
  "Password variable",
]);
/** localhost, loopback, Docker's host alias, or a one-word compose service name ("db", "postgres"). */
const LOCAL_HOST =
  /@(?:localhost|127\.\d+\.\d+\.\d+|0\.0\.0\.0|\[::1\]|host\.docker\.internal|[A-Za-z][A-Za-z0-9_-]*)(?::\d+)?(?:[/?]|$)/;

/**
 * Whether the literal default of ${VAR:-default} is a credential. A token format always counts.
 * A password in a URL counts only when the URL points somewhere other than this machine or a
 * compose service: "postgres://postgres:postgres@localhost/app" is a local dev default.
 */
function defaultIsCredential(fallback: string): boolean {
  const formats = detectSecretFormats(fallback);
  if (formats.some((f) => !PASSWORD_FORMATS.has(f))) return true;
  if (formats.length > 0) return !LOCAL_HOST.test(fallback);
  return !fallback.includes("://") && looksLikeCredential(fallback);
}

export function isVariableReference(value: string): boolean {
  const v = value.trim();
  // ${VAR:-default}: the default is a literal that ends up in the file. A real-looking credential
  // there is still a committed secret, so it is not treated as a reference (reported on dev.to).
  const withDefault = /^\$\{[A-Za-z_][A-Za-z0-9_]*:-([^}]*)\}$/.exec(v);
  if (withDefault) {
    const fallback = withDefault[1]!.trim();
    if (fallback && defaultIsCredential(fallback)) return false;
  }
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
/** Values longer than this never look like one generated credential (looksLikeCredential). */
export const MAX_DETECT_CHARS = 8192;
/**
 * Known credential formats are looked for in the first MAX_SCAN_CHARS characters of a value. It used
 * to be MAX_DETECT_CHARS, so a key after 8 KB of a Code node went unseen (audit E09). Every format
 * pattern is linear (bounded gaps), so a whole value is affordable; this only caps pathological input.
 */
export const MAX_SCAN_CHARS = 1_000_000;

/**
 * Text past MAX_SNIPPET_CHARS is cut, but only after masking a window this much longer: a secret that
 * straddles the cut is masked whole before the cut is made (audit WC-01).
 */
const SNIPPET_OVERLAP_CHARS = 1024;

/** Replace any recognised secret material inside free text. */
export function redactText(text: string): string {
  const cut = text.length > MAX_SNIPPET_CHARS;
  let out = cut ? text.slice(0, MAX_SNIPPET_CHARS + SNIPPET_OVERLAP_CHARS) : text;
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
    out = out.replace(pattern, (match: string, prefix: string, suffix: unknown) => {
      const keep = typeof suffix === "string" && suffix && match.endsWith(suffix) ? suffix : "";
      return `${prefix}${REDACTED}${keep}`;
    });
  }
  out = redactUrlsInText(out);
  // --token VALUE, --password "two words": a secret-like flag and its value, separated by a space.
  out = out.replace(
    /((?:^|[\s(])--?([A-Za-z][A-Za-z0-9_-]{0,63})\s{1,4})(?![-<>|;&])("[^"\n]{1,512}"|'[^'\n]{1,512}'|[^\s"'`)<>|;&]{1,2048})/g,
    (m: string, k: string, flag: string, v: string) =>
      !isSensitiveFlag(flag) ||
      v.startsWith("-") ||
      isVariableReference(unquote(v)) ||
      /^(\.{0,2}\/|~\/|[A-Za-z]:\\)|\.(pem|key|crt|cer|json|txt|p12|pfx|env)$/i.test(unquote(v)) || // a file holding it
      v.startsWith(REDACTED)
        ? m
        : `${k}${REDACTED}`,
  );
  // Inline assignments like --api-key=abc123, TOKEN=abc123, X-Api-Key: abc123 or "api_key":"abc123".
  // A quoted value is one value, spaces and all.
  out = out.replace(
    /((?:--?)?([A-Za-z0-9_.-]{2,64})["']?\s{0,4}[=:]\s{0,4})("[^"\n]{0,512}"|'[^'\n]{0,512}'|[^\s"',}]+)/g,
    (m: string, k: string, key: string, v: string) => {
      const quote = /^["']/.test(v) && v.length >= 2 && v.endsWith(v[0]!) ? v[0]! : "";
      const inner = quote ? v.slice(1, -1) : v;
      return !inner ||
        !isSecretLikeKey(key) ||
        /authorization$/i.test(key) || // handled above, scheme word kept
        isVariableReference(inner) ||
        inner.startsWith(REDACTED)
        ? m
        : `${k}${quote}${REDACTED}${quote}`;
    },
  );
  if (!cut) return out;
  // Nothing of a token cut in half survives: drop a run of token characters that touches the cut.
  let head = out.slice(0, MAX_SNIPPET_CHARS);
  if (/[A-Za-z0-9_+/=-]/.test(out[MAX_SNIPPET_CHARS] ?? ""))
    head = head.replace(/[A-Za-z0-9_+/=.-]{1,128}$/, "");
  return `${head}…[truncated]`;
}

function unquote(v: string): string {
  return /^(["']).*\1$/s.test(v) ? v.slice(1, -1) : v;
}

/** A flag whose next word is a secret: --token, --password, --api-key, --client-secret, -pat. */
function isSensitiveFlag(flag: string): boolean {
  // --token-stdin, --password-file, --key-id name where the secret comes from, not the secret.
  if (/(?:^|[-_])(stdin|file|path|env|id|name|url|uri|type|helper|cmd|command)$/i.test(flag))
    return false;
  return isSecretLikeKey(flag) || /(^|[-_])(key|pat|otp)$/i.test(flag);
}

/**
 * URLs inside free text (a hook command, an allow rule): key-like path segments ("/bot123:AAx…/",
 * "/services/T0/B0/xyz…"), secret query values (?code=, ?key=, ?sig=, or any value that looks
 * generated), the same in a "#access_token=" fragment, and a token used as the user name.
 */
function redactUrlsInText(text: string): string {
  return text.replace(
    /\b((?:https?|wss?):\/\/)([^\s"'`<>()[\]{}\\]{1,4096})/gi,
    (_m: string, scheme: string, rest: string) => {
      const at = rest.search(/[/?#]/);
      let authority = at === -1 ? rest : rest.slice(0, at);
      let tail = at === -1 ? "" : rest.slice(at);
      // https://<token>@host: a user name that looks generated is a credential.
      const userEnd = authority.lastIndexOf("@");
      if (userEnd > 0) {
        const user = authority.slice(0, userEnd);
        if (
          !user.includes(":") &&
          !user.startsWith(REDACTED) &&
          looksLikeCredential(safeDecode(user))
        )
          authority = `${REDACTED}${authority.slice(userEnd)}`;
      }
      const hashAt = tail.indexOf("#");
      const fragment = hashAt === -1 ? "" : tail.slice(hashAt + 1);
      if (hashAt !== -1) tail = tail.slice(0, hashAt);
      const qAt = tail.indexOf("?");
      const path = qAt === -1 ? tail : tail.slice(0, qAt);
      const query = qAt === -1 ? undefined : tail.slice(qAt + 1);
      const maskedPath = path
        .split("/")
        .map((seg) =>
          seg.length >= 16 &&
          !seg.includes(REDACTED) &&
          keyLikePathSegment(seg.replace(/:\*?$/, ""))
            ? REDACTED
            : seg,
        )
        .join("/");
      return `${scheme}${authority}${maskedPath}${query === undefined ? "" : `?${maskParams(query)}`}${hashAt === -1 ? "" : `#${maskParams(fragment)}`}`;
    },
  );
}

/** "a=1&code=SECRET": mask values with a secret name (or code / sig) and values that look generated. */
function maskParams(params: string): string {
  return params
    .split("&")
    .map((pair) => {
      const eq = pair.indexOf("=");
      if (eq <= 0) return pair;
      const k = pair.slice(0, eq);
      const v = pair.slice(eq + 1);
      const value = safeDecode(v.replace(/[:*)]+$/, ""));
      if (!value || value.startsWith(REDACTED) || isVariableReference(value)) return pair;
      return isSensitiveArgName(k) ||
        /^(code|sig|signature|sv?key)$/i.test(k) ||
        looksLikeCredential(value)
        ? `${k}=${REDACTED}`
        : pair;
    })
    .join("&");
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
    .map((seg) => (keyLikePathSegment(seg) ? REDACTED : seg))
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

/** A URL path segment that looks like a generated key: masked in output whatever the host. */
function keyLikePathSegment(seg: string): boolean {
  return looksLikeCredential(safeDecode(seg));
}

/**
 * Path segments of a URL that hold a credential: a segment in a known credential format, or the
 * connection token of a Zapier-hosted MCP URL (".../api/mcp/s/<token>/mcp", ".../mcp/<token>/sse"),
 * which Zapier says never to share. Other key-like segments (project and team ids, UUIDs) are only
 * masked in output, not reported. Returns the decoded secret values.
 */
export function credentialPathSegments(url: URL): string[] {
  // Known formats: one pass over the whole decoded path, not one per segment (a megabyte of "a/"
  // took seconds as half a million separate scans).
  const out = new Set(secretMatches(safeDecode(url.pathname)));
  if (/(^|\.)zapier\./i.test(url.hostname))
    for (const seg of url.pathname.split("/"))
      if (seg.length >= 20 && keyLikePathSegment(seg)) out.add(safeDecode(seg));
  return [...out];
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
  const index = scrubIndex(values);
  if (index.size === 0 || text.length < SCRUB_MIN) return text;
  // Every character inside any occurrence of any value is covered; each run of covered
  // characters becomes one REDACTED, so overlapping values leave no part of either visible.
  let out = "";
  let last = 0;
  let start = -1;
  let end = -1;
  for (let i = 0; i + SCRUB_MIN <= text.length; i++) {
    const hit = index.get(text.slice(i, i + SCRUB_MIN))?.find((v) => text.startsWith(v, i));
    if (hit === undefined) continue;
    if (start < 0 || i > end) {
      if (start >= 0) {
        out += text.slice(last, start) + REDACTED;
        last = end;
      }
      start = i;
    }
    end = Math.max(end, i + hit.length);
  }
  if (start < 0) return text;
  return out + text.slice(last, start) + REDACTED + text.slice(end);
}

/** Values shorter than this are never scrubbed: too likely to be ordinary text. */
const SCRUB_MIN = 6;
const SCRUB_INDEX = new WeakMap<readonly string[], Map<string, string[]>>();

/**
 * The values to scrub, grouped by their first SCRUB_MIN characters, longest first in each group.
 * Built once per list, so scrubbing many texts against many values costs a lookup per character
 * of text, not a search of the text per value (which was quadratic in a file with 90,000 keys).
 */
function scrubIndex(values: readonly string[]): Map<string, string[]> {
  let index = SCRUB_INDEX.get(values);
  if (index) return index;
  index = new Map();
  for (const v of new Set(values)) {
    if (v.length < SCRUB_MIN) continue;
    const key = v.slice(0, SCRUB_MIN);
    const group = index.get(key);
    if (group) group.push(v);
    else index.set(key, [v]);
  }
  for (const group of index.values()) group.sort((a, b) => b.length - a.length);
  SCRUB_INDEX.set(values, index);
  return index;
}

/** Maximum JSON nesting accepted anywhere. Real agent configs are < 20 levels deep. */
export const MAX_JSON_DEPTH = 128;

/** Line breaks: \n, \r, U+2028, U+2029. */
const isLineBreak = (c: number): boolean => c === 10 || c === 13 || c === 0x2028 || c === 0x2029;

/**
 * Linear, non-recursive scan for the maximum bracket nesting depth of JSON(C) text, ignoring
 * brackets inside strings and comments. Used to reject hostile input before recursive parsing.
 * It must never count less than the parser will nest: so a // comment and a string both end at
 * every line break a parser may accept (jsonc-parser ends a comment at a lone \r too, and
 * resumes after an unterminated string). Ending them early can only count more brackets.
 */
export function jsonNestingDepth(text: string): number {
  let depth = 0;
  let max = 0;
  let inString = false;
  for (let i = 0; i < text.length; i++) {
    const c = text.charCodeAt(i);
    if (inString) {
      if (isLineBreak(c)) inString = false;
      else if (c === 92 && !isLineBreak(text.charCodeAt(i + 1)))
        i++; // backslash escape
      else if (c === 34) inString = false;
      continue;
    }
    if (c === 34) inString = true;
    else if (c === 47 && text.charCodeAt(i + 1) === 47) {
      let j = i + 2;
      while (j < text.length && !isLineBreak(text.charCodeAt(j))) j++;
      i = j;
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
