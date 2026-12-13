import {
  credentialPathSegments,
  detectSecretFormats,
  detectSecretMatches,
  isSecretLikeKey,
  isVariableReference,
  looksLikeCredential,
  keyWords,
  REDACTED,
  secretMatches,
} from "@nivoryn/shared";
import type { RawFinding } from "../rule";
import {
  evidenceAt,
  isLocalHost,
  isRecord,
  lineAt,
  mcpServersOf,
  serverPath,
  PLACEHOLDER_RE,
  textOf,
  type McpServer,
  type ParsedDocument,
} from "../model";

interface Classified {
  // INFO: a public test key or a local test database's password (round 5).
  severity: "HIGH" | "MEDIUM" | "INFO";
  confidence: "high" | "medium";
  method: "static" | "heuristic" | "manual_review";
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
    // Round 6: the field's name run together as the value ("CLIENTSECRET", "CLIENTID", "APIKEY").
    FIELD_NAME_VALUE_RE.test(v) ||
    // Round 6: a value masked for display ("APY***…", "sk-****", "ghp_••••1234"): the real key is
    // not in the file.
    /\*{3,}|•{3,}|●{3,}/.test(v) ||
    /^__\w+__$/.test(v) || // a marker such as "__schema_init__"
    // Round 8: an export that was already redacted ("REDACTED", "[REDACTED]", "<redacted>", "***").
    /^(?:redacted|\[redacted\]|<redacted>|\*{3,})$/i.test(v) ||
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

/** Credential field names written as one word, as a value: CLIENTSECRET, CLIENTID, APIKEY, ACCESSTOKEN. */
const FIELD_NAME_VALUE_RE =
  /^(?:(?:MY|THE|OAUTH2?|CLIENT|CONSUMER|APP|APPLICATION|API|ACCESS|REFRESH|AUTH|BOT|PRIVATE|SECRET|SIGNING|WEBHOOK|SERVICE|ACCOUNT|PERSONAL|USER|BEARER)_?)*(?:SECRET|ID|KEY|TOKEN|PASSWORD|PASS|SID)$/i;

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

/** Passwords that test and tutorial setups use for a local database. */
const LOCAL_TEST_PASSWORD_RE =
  /^(?:test|tests|testing|postgres|postgresql|mysql|mariadb|mongo|redis|password|passw0rd|pass|secret|root|admin|dev|local|example|changeme|[a-z]+[-_](?:test|ci|dev|local)|(?:test|ci|dev|local)[-_][a-z-]+)$/i;

/**
 * A connection string to a database on this machine (localhost, 127.x, ::1) whose password is one
 * test setups use ("postgres", "test-key-ci"), or whose database is a test one ("app_test") with a
 * short password: a local test database, not a credential anyone else can use (round 5).
 */
function localTestDbPassword(text: string): boolean {
  const m =
    /^[a-z][a-z0-9+.-]*:\/\/[^:@/\s]+:([^@/\s]+)@(\[[^\]]+\]|[^:/?#\s]+)(?::\d+)?(?:\/([^?#\s]*))?/i.exec(
      text.trim(),
    );
  if (!m || !isLocalHost(m[2]!)) return false;
  const password = safeDecode(m[1]!);
  const db = m[3] ?? "";
  return (
    LOCAL_TEST_PASSWORD_RE.test(password) ||
    // Round 7: one to three characters ("a", "pw", "123") or an obvious placeholder
    // ("<password>", "xxx", "your_password", "****"): nothing anyone else could use.
    password.length <= 3 ||
    LOCAL_PLACEHOLDER_PASSWORD_RE.test(password) ||
    /_here\b|placeholder|change[-_]?me/i.test(password) ||
    (/(?:^|[-_])test$/i.test(db) && password.length <= 16)
  );
}

/** Placeholders written where a local database's password goes. */
const LOCAL_PLACEHOLDER_PASSWORD_RE =
  /^(?:<[^<>]{1,64}>|\[[^[\]]{1,64}\]|\{\{[^{}]{1,64}\}\}|x{3,}|\*{3,}|\.{3,}|(?:your|my|the|db|database)[-_]?(?:db[-_]?)?(?:password|pass|pwd|passwd)|(?:password|pass|pwd)[-_]?here|(?:pass(?:word)?|pwd|secret|test|dev|admin|root|user)\d{1,6}|\d{1,6})$/i;

/**
 * Connection strings in a command line ("psql postgresql://postgres:postgres@127.0.0.1:54322/x"),
 * at most 16. Each is "scheme://user:password@host…" up to a blank or quote.
 */
const COMMAND_CONNECTION_RE =
  /\b[a-z][a-z0-9+.-]{0,31}:\/\/[^\s:/@"'`]{1,256}:[^\s/@"'`]{1,512}@[^\s"'`;|&<>)]{1,512}/gi;

/**
 * True when a command's credential formats are only connection-string passwords, and every
 * connection string in it is to a local test database (localTestDbPassword): the Supabase CLI's
 * local "postgres:postgres@127.0.0.1:54322", "mysql://root:pw@localhost/app_test" (round 7).
 */
function localTestConnectionsOnly(text: string, formats: string[]): boolean {
  if (!formats.every((f) => CONNECTION_FORMATS.has(f))) return false;
  const found = [...text.matchAll(COMMAND_CONNECTION_RE)].slice(0, 16).map((m) => m[0]);
  return found.length > 0 && found.every((c) => localTestDbPassword(c));
}
const CONNECTION_FORMATS = new Set([
  "Supabase/Postgres connection string password",
  "Connection string password",
  "URL credentials",
]);

/** An npm package name, scoped, with an optional version or range. */
const NPM_SPEC_RE =
  /^@[a-z0-9][a-z0-9._-]*\/[a-z0-9][a-z0-9._-]*(?:@[A-Za-z0-9.^~<>=*|+ -]{1,40})?$/;

/** FNV-1a 64-bit (hex) of a string, as in @nivoryn/shared: browser-safe, no Node crypto. */
function fnv1a64(text: string): string {
  let h = 0xcbf29ce484222325n;
  for (const byte of new TextEncoder().encode(text)) {
    h ^= BigInt(byte);
    h = (h * 0x100000001b3n) & 0xffffffffffffffffn;
  }
  return h.toString(16).padStart(16, "0");
}

/**
 * Hashes (fnv1a64 of the lowercase hex, no 0x) of the private keys of Hardhat's and Anvil's default
 * accounts #0-#9, derived from the published "test test … junk" mnemonic (addresses 0xf39F…2266 to
 * 0xa0Ee…9720). Stored hashed so the file does not hold key-shaped text.
 */
const PUBLIC_TEST_KEY_HASHES = new Set([
  "0b89d8abb8cbff84",
  "95cb4c522e3654a8",
  "425a29c9b5b28b29",
  "f89ff8e1b0bb8f64",
  "682e6668f8d27ba0",
  "4adc00563d3583f6",
  "5ecb5bb4b9e7d1cb",
  "c1b6bc2de8bcdf1d",
  "0671ee9381eafd13",
  "d10c8eda077448cf",
]);

/** True for the private key of a Hardhat/Anvil default account (with or without 0x). */
export function isPublicTestKey(value: string): boolean {
  const m = /^(?:0x)?([0-9a-fA-F]{64})$/.exec(value.trim().replace(/^["']|["']$/g, ""));
  return m !== null && PUBLIC_TEST_KEY_HASHES.has(fnv1a64(m[1]!.toLowerCase()));
}

/** A Supabase publishable key, alone or after "Bearer ". */
const SUPABASE_PUBLISHABLE_RE = /^(?:bearer\s+)?sb_publishable_[A-Za-z0-9_-]{8,}$/i;

/**
 * Filler after a vendor prefix: what is left after up to three prefix words ("ghp_", "sk_live_",
 * "github_pat_") is a run of one or two characters ("000000…", "xXxX…"), the test isPlaceholderSecret
 * applies to a whole value. A prefix made the whole value look varied enough to pass it.
 */
function fillerToken(token: string): boolean {
  const body = token.replace(/^(?:[A-Za-z0-9]{1,10}[_-]){1,3}/, "");
  return body.length >= 8 && new Set(body).size <= 2;
}

/**
 * True when every known-format match in the value is a placeholder: a value isPlaceholderSecret
 * marks, or low-entropy filler after the vendor prefix. Only one-word token matches are judged: a
 * private key block or a password with blanks always counts.
 */
function knownFormatPlaceholder(v: string): boolean {
  const parts = secretMatches(v);
  return (
    parts.length > 0 &&
    parts.every(
      (p) =>
        p.length <= 512 &&
        /^[A-Za-z0-9_.~+/=:-]+$/.test(p) &&
        (isPlaceholderSecret(p) || fillerToken(p)),
    )
  );
}

/** Classify a literal value found under a key. Returns undefined if it is not a likely secret. */
export function classifySecret(key: string, value: unknown): Classified | undefined {
  if (typeof value !== "string") return undefined;
  const v = value.trim();
  if (!v || isVariableReference(v) || PLACEHOLDER_RE.test(v)) return undefined;
  // A public blockchain address (an ERC-20 contract, a wallet), not a key.
  if (/^0x[0-9a-fA-F]{40}$/.test(v)) return undefined;
  // Round 5: an npm package name ("@scope/token-provider", "@scope/name@1.2.3") under a
  // secret-looking name says which package to load, not a credential.
  if (NPM_SPEC_RE.test(v)) return undefined;
  // Round 5: one of the Hardhat/Anvil default accounts. Their keys are derived from a published
  // mnemonic and printed by every local node; they guard no real funds.
  if (isPublicTestKey(v))
    return {
      severity: "INFO",
      confidence: "high",
      method: "manual_review",
      reason:
        "a public test key: the private key of a Hardhat/Anvil default development account, published with those tools. Never send real funds to it or use it on a public network",
    };
  // Round 5: a short password of a database on this machine ("postgres://postgres:postgres@
  // localhost:5432/app_test"), as test setups and tutorials write it.
  if (localTestDbPassword(v))
    return {
      severity: "INFO",
      confidence: "medium",
      method: "manual_review",
      reason:
        "a short password in a connection string to a database on this machine (a local or test setup); use a real secret before the database is reachable from elsewhere",
    };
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
  // Round 8: a Supabase publishable key is designed to be public (it ships in web pages); what it can
  // reach depends on Row Level Security. Secret keys (sb_secret_) and service-role JWTs are known
  // formats below and stay HIGH.
  if (SUPABASE_PUBLISHABLE_RE.test(v))
    return {
      severity: "INFO",
      confidence: "high",
      method: "manual_review",
      reason:
        "a Supabase publishable key (sb_publishable_), which is designed to be public; what it can access depends on Row Level Security policies, so check that every exposed table has RLS enabled",
    };
  const formats = detectSecretFormats(v);
  // Round 8: a known format used to skip the placeholder check that every other value gets, so
  // "ghp_" followed by filler ("ghp_000000…", "ghp_1234567890…") was reported HIGH.
  if (formats.length && knownFormatPlaceholder(v)) return undefined;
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
/**
 * A password typed after a password option in a command line ("--password S3cret", "--password=S3cret",
 * "sshpass -p S3cret"). Variables, placeholders and files that hold the password do not count.
 */
const PASSWORD_OPTION_RE =
  /(?:^|[\s(])(?:--(?:password|passwd|pass)(?:=|\s+)|sshpass\s+-p\s*)(["']?)([^\s"'`)|;&]{4,256})\1/gi;

function passwordOptionValues(text: string): string[] {
  const out: string[] = [];
  for (const m of text.slice(0, 20000).matchAll(PASSWORD_OPTION_RE)) {
    const v = m[2]!;
    if (v.startsWith("-") || isVariableReference(v) || PLACEHOLDER_RE.test(v)) continue;
    if (/^(\.{0,2}\/|~\/|[A-Za-z]:\\)|\.(txt|key|pem|json|env)$/i.test(v)) continue;
    if (/^(stdin|prompt|ask)$/i.test(v)) continue;
    out.push(v);
  }
  return out;
}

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
    // A public test key (round 5) is not reported as a credential here.
    const c = classifySecret(safeDecode(pair.slice(0, eq)), v);
    if (c && c.severity !== "INFO") out.push(v, raw);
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

/**
 * "Bearer github_pat", "Bearer my-token", "Token apiToken": a scheme followed by a short name made
 * of letters only (words joined by "_" or "-", no digits). Generated tokens mix in digits; this is
 * the name of the credential that belongs there, left in an example header.
 */
export function wordBearer(value: string): boolean {
  const m = /^(?:bearer|token|basic)\s+([A-Za-z]+(?:[_-][A-Za-z]+)*)$/i.exec(value.trim());
  return m !== null && m[1]!.length <= 24;
}

/**
 * Default passwords that products ship with for a fresh local install (Nuxeo and Liferay
 * "Administrator", Neo4j "neo4j", MinIO "minioadmin", Elasticsearch "changeme", SQL Server "sa").
 */
const VENDOR_DEFAULT_PASSWORD_RE =
  /^(?:administrator|admin|admin123|password|passw0rd|root|toor|guest|changeme|changeit|neo4j|minioadmin|elastic|rabbitmq|postgres|mysql|sa|test|default|secret)$/i;

/**
 * True when every URL a server is given (its env values, arguments and url) is on this machine, and
 * there is at least one: the password then signs in to a local development install.
 */
function onlyLocalUrls(s: McpServer): boolean {
  const texts = [
    ...Object.values(s.env).filter((v): v is string => typeof v === "string"),
    ...s.args,
    ...(s.url ? [s.url] : []),
  ];
  let urls = 0;
  for (const t of texts) {
    for (const m of t.matchAll(/\b[a-z][a-z0-9+.-]*:\/\/[^\s"'`]+/gi)) {
      let host: string;
      try {
        host = new URL(m[0]).hostname;
      } catch {
        return false;
      }
      if (!isLocalHost(host)) return false;
      urls++;
    }
  }
  return urls > 0;
}

/**
 * A password key whose value is a product's default password, or the same as the user name next to
 * it ("Administrator" / "Administrator"), for a server whose URLs are all on this machine (round 4).
 */
function localDefaultPassword(s: McpServer, key: string, value: unknown): boolean {
  if (typeof value !== "string" || !isPasswordKey(key)) return false;
  const v = value.trim();
  const sameAsUser = Object.entries(s.env).some(
    ([k, u]) => k !== key && /user(name)?$|login$/i.test(k) && typeof u === "string" && u === v,
  );
  return (VENDOR_DEFAULT_PASSWORD_RE.test(v) || sameAsUser) && onlyLocalUrls(s);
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
        const local = localDefaultPassword(s, key, value);
        out.push({
          title: `Literal credential in MCP server "${s.name}" environment (${key})`,
          severity: local ? "INFO" : c.severity,
          confidence: c.confidence,
          method: local ? "manual_review" : c.method,
          server: s.name,
          detail: local
            ? `Value not shown: ${c.reason}. It is the product's default password for a local install, and every URL the server is given is on this machine; change it before the instance is reachable from elsewhere.`
            : `Value not shown: ${c.reason}.`,
          secretValues: secretParts(textOf(value)),
          evidence: [
            evidenceAt(s.doc, serverPath(s, ["env", key]), `${s.name} env.${key} = ${REDACTED}`),
          ],
        });
      }
    }
    for (const [key, value] of Object.entries(s.headers)) {
      if (typeof value === "string" && wordBearer(value)) continue;
      const c =
        classifySecret(key, value) ??
        (/^(authorization|x-api-key|api-key|cookie)$/i.test(key) || isCredentialHeaderName(key)
          ? classifySecret("token", value)
          : undefined);
      if (c) {
        out.push({
          title: `Literal credential in MCP server "${s.name}" headers (${key})`,
          severity: c.severity === "INFO" ? "INFO" : "HIGH",
          confidence: c.confidence,
          method: c.method,
          server: s.name,
          detail: `Value not shown: ${c.reason}.`,
          secretValues: secretParts(textOf(value)),
          evidence: [
            evidenceAt(
              s.doc,
              serverPath(s, [s.headersKey, key]),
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
                serverPath(s, ["args", i]),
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
            evidenceAt(s.doc, serverPath(s, ["args", i]), `${s.name} args[${i}] = ${REDACTED}`),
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
          const passwords = formats.length ? [] : passwordOptionValues(rule);
          if (passwords.length) formats.push("Command-line password option");
          if (!formats.length) return;
          const localTest = localTestConnectionsOnly(rule, formats);
          out.push({
            title: `Credential embedded in a permission rule (${formats.join(", ")})`,
            severity: localTest ? "INFO" : "HIGH",
            confidence: localTest ? "medium" : "high",
            method: localTest ? "manual_review" : "static",
            detail: localTest
              ? "Value not shown: a short, default or placeholder password in a connection string to a database on this machine (a local or test setup, such as the Supabase CLI's local database). Use a real secret before the database is reachable from elsewhere."
              : "Value not shown. A credential written into a permission rule is stored in plain text in the settings file and is visible to the agent and anyone who can read the repository.",
            secretValues: [...secretMatches(rule), ...passwords],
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
            const localTest = localTestConnectionsOnly(h.command, formats);
            out.push({
              title: `Credential embedded in a ${event} hook command (${formats.join(", ")})`,
              severity: localTest ? "INFO" : "HIGH",
              confidence: localTest ? "medium" : "high",
              method: localTest ? "manual_review" : "static",
              detail: localTest
                ? "Value not shown: a short, default or placeholder password in a connection string to a database on this machine (a local or test setup). Use a real secret before the database is reachable from elsewhere."
                : "Value not shown. A credential written into a hook command is stored in plain text in the settings file and is visible to the agent and anyone who can read the repository.",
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

  // Agent definitions (Markdown): known formats only, anywhere in the file. Documentation
  // placeholders ("sk-your-key…", "Bearer xxxx…", "user:password@") are skipped as everywhere else.
  for (const doc of docs) {
    if (doc.source.kind !== "claude-code-agent") continue;
    for (const { name, index, match } of detectSecretMatches(doc.text)) {
      out.push({
        title: `Credential found in agent definition (${name})`,
        severity: "HIGH",
        confidence: "high",
        method: "static",
        secretValues: secretMatches(match),
        evidence: [
          {
            file: doc.source.displayPath,
            line: lineAt(doc.text, index),
            snippet: `${name}: ${REDACTED}`,
          },
        ],
      });
    }
  }
  return out;
}
