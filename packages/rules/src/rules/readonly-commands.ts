/**
 * Shell rules that name something sensitive but only read names, metadata or public values, or
 * that run one read-only query (precision round 3, settings). Kept apart from permissions.ts so the
 * rules there stay short; every check here is linear in the rule's length.
 */
import { sensitivePathMatch } from "../model";

/** A shell rule split at unquoted pipes, each stage split into words with quotes removed. */
interface Pipeline {
  stages: string[][];
  /** The rule joins commands with ;, &&, ||, &, a redirect to a file, backticks or $( ). */
  joined: boolean;
}

/**
 * Split a rule's command at unquoted "|" into stages and each stage into words. Quotes are removed
 * from words; Claude Code's escaped parentheses ("\(") are read as plain parentheses.
 */
export function splitPipeline(spec: string): Pipeline {
  const s = spec.replace(/\\([()])/g, "$1");
  const stages: string[][] = [[]];
  let word = "";
  let inWord = false;
  let quote: string | undefined;
  let joined = false;
  const push = (): void => {
    if (inWord) stages[stages.length - 1]!.push(word);
    word = "";
    inWord = false;
  };
  for (let i = 0; i < s.length; i++) {
    const c = s[i]!;
    if (quote) {
      if (c === quote) quote = undefined;
      // Inside double quotes "$( )" and backticks still run a command.
      else {
        if (quote === '"' && (c === "`" || (c === "$" && s[i + 1] === "("))) joined = true;
        word += c;
      }
      continue;
    }
    // A newline (or a lone CR) ends a command like ";" does.
    if (c === "\n" || c === "\r") {
      joined = true;
      push();
      continue;
    }
    if (c === "'" || c === '"') {
      quote = c;
      inWord = true;
      continue;
    }
    if (/\s/.test(c)) {
      push();
      continue;
    }
    if (c === "|") {
      if (s[i + 1] === "|") {
        joined = true;
        i++;
        continue;
      }
      push();
      stages.push([]);
      continue;
    }
    if (c === ";" || c === "&" || c === "`" || (c === "$" && s[i + 1] === "(")) joined = true;
    if (c === ">" || c === "<") {
      // 2>&1, 2>/dev/null and >NUL write nothing anyone reads later.
      const rest = s.slice(i);
      const m = /^(>&\d|>>?\s*(\/dev\/null|nul|\$null)\b)/i.exec(rest);
      if (m && (inWord ? /^\d?$/.test(word) : true)) {
        word = "";
        inWord = false;
        i += m[0].length - 1;
        continue;
      }
      joined = true;
    }
    word += c;
    inWord = true;
  }
  push();
  // A quote left open means the words above were split in the wrong places ("dir "x"" 2>nul &&
  // type …"): what it joins cannot be told, so count it as joined.
  if (quote) joined = true;
  return { stages: stages.filter((st) => st.length > 0), joined };
}

/**
 * Split a shell command line into its commands, quote-aware: a new command starts at a newline,
 * ";", "&&", "||", "|", "&" (not the "&" of a redirection such as "2>&1"), and inside "$( )" and
 * backticks (also within double quotes). Each
 * command is its words with quotes removed (and, in texts, its text as written). Linear in the
 * length of the line.
 */
export function splitCommands(spec: string): {
  commands: string[][];
  texts: string[];
  substitution: boolean;
} {
  const s = spec.replace(/\\([()])/g, "$1");
  const commands: string[][] = [[]];
  const texts: string[] = [];
  let start = 0;
  let word = "";
  let inWord = false;
  let quote: string | undefined;
  let substitution = false;
  const push = (): void => {
    if (inWord) commands[commands.length - 1]!.push(word);
    word = "";
    inWord = false;
  };
  let i = 0;
  const next = (): void => {
    push();
    if (commands[commands.length - 1]!.length > 0) texts.push(s.slice(start, i).trim());
    commands.push([]);
    start = i + 1;
  };
  for (; i < s.length; i++) {
    const c = s[i]!;
    if (quote === "'") {
      if (c === "'") quote = undefined;
      else word += c;
      continue;
    }
    if (c === "\\" && i + 1 < s.length && s[i + 1] !== "\n") {
      word += s[++i];
      inWord = true;
      continue;
    }
    if (c === "`" || (c === "$" && s[i + 1] === "(")) {
      substitution = true;
      next();
      if (c === "$") start = ++i + 1;
      continue;
    }
    if (quote === '"') {
      if (c === '"') quote = undefined;
      else word += c;
      continue;
    }
    if (c === "'" || c === '"') {
      quote = c;
      inWord = true;
      continue;
    }
    // "2>&1", "<&3", "&>file" and ">|file" are redirections, not command separators.
    const redirect =
      (c === "&" && (s[i - 1] === ">" || s[i - 1] === "<" || s[i + 1] === ">")) ||
      (c === "|" && s[i - 1] === ">");
    if (
      !redirect &&
      (c === "\n" || c === "\r" || c === ";" || c === "|" || c === "&" || c === ")")
    ) {
      next();
      continue;
    }
    if (/\s/.test(c)) {
      push();
      continue;
    }
    word += c;
    inWord = true;
  }
  next();
  return { commands: commands.filter((c) => c.length > 0), texts, substitution };
}

const programOf = (w: string | undefined): string =>
  (w ?? "")
    .toLowerCase()
    .split(/[\\/]/)
    .pop()!
    .replace(/\.exe$/, "");

/** Commands that list files or show their metadata (name, size, dates), never their content. */
const LISTING = new Set([
  "ls",
  "dir",
  "stat",
  "test",
  "[",
  "[[",
  "find",
  "fd",
  "get-childitem",
  "gci",
  "test-path",
  "get-item",
  "gi",
]);
/** find actions that run, delete or read: everything else only prints names. */
const FIND_ACTION_RE = /^-(exec|execdir|ok|okdir|delete|fprint0?|fprintf|fls)$/;
/** fd options that run a command on what it finds: -x/--exec, -X/--exec-batch, also in a cluster ("-Hx"). */
const FD_EXEC_RE = /^-[A-Za-z]*[xX][A-Za-z]*$|^--exec(?:-batch)?(?:=|$)/;
/** Filters a listing or a names-only output may be piped through: they print part of what they get. */
const FILTERS = new Set([
  "head",
  "tail",
  "wc",
  "sort",
  "uniq",
  "grep",
  "findstr",
  "select-object",
  "select",
  "measure-object",
  "measure",
  "sort-object",
  "where-object",
  "where",
  "format-table",
  "ft",
  "format-list",
  "fl",
]);

/** Options of the pipe filters that take a value ("head -n 50", "sort -k 2"); "sort -o" writes a file. */
const FILTER_VALUE_OPTIONS: Record<string, RegExp> = {
  head: /^-[nc]$|^--(?:lines|bytes)$/,
  tail: /^-[ncs]$|^--(?:lines|bytes|sleep-interval|pid)$/,
  sort: /^-[ktST]$|^--(?:key|field-separator|buffer-size|temporary-directory)$/,
  uniq: /^-[fsw]$|^--(?:skip-fields|skip-chars|check-chars)$/,
  wc: /^$/,
};

/**
 * True for a filter stage after a pipe that reads only what the pipe gives it. A file named in the
 * stage is read by the filter itself: "ls -la | head -n 50 .env" prints the file. "sort -o" writes one.
 */
function pipeFilterOnly(st: string[]): boolean {
  const head = programOf(st[0]);
  if (!FILTERS.has(head)) return false;
  const args = st.slice(1);
  if (head === "grep") {
    const g = grepArgs(args);
    return g !== undefined && g.files.length === 0;
  }
  const values = FILTER_VALUE_OPTIONS[head];
  if (values) {
    for (let i = 0; i < args.length; i++) {
      const w = args[i]!;
      if (values.test(w)) i++;
      else if (head === "sort" && /^-o|^--output/.test(w)) return false;
      else if (!w.startsWith("-") && !(head === "tail" && w.startsWith("+"))) return false;
    }
    return true;
  }
  // findstr and the PowerShell filters: no credential path or -Path of their own.
  return !args.some((w) => sensitivePathMatch(w) || /^-(?:literal)?path$/i.test(w));
}

/** grep and rg short options that take a value, glued ("-m5") or as the next word. */
const GREP_VALUE_LETTERS = "efmABCdDgtTj";
/** grep and rg long options that take their value as the next word when written without "=". */
const GREP_VALUE_LONG_RE =
  /^--(?:file|max-count|include|exclude|exclude-dir|label|context|after-context|before-context|devices|directories|binary-files|glob|iglob|type|type-not|threads)$/;

/**
 * The patterns and files of a grep, egrep or rg command's arguments: "-e X", "-eX", "--regexp=X",
 * "--regexp X" and "-ie X" give patterns; without them the first other word is the pattern. The
 * rest are files. Undefined when a pattern option has no value or no pattern is given.
 */
function grepArgs(args: string[]): { patterns: string[]; files: string[] } | undefined {
  const patterns: string[] = [];
  const rest: string[] = [];
  let explicit = false;
  let options = true;
  for (let i = 0; i < args.length; i++) {
    const w = args[i]!;
    if (options && w === "--") {
      options = false;
      continue;
    }
    if (options && w.startsWith("--")) {
      const m = /^--regexp(?:=([\s\S]*))?$/.exec(w);
      if (m) {
        explicit = true;
        const v = m[1] ?? args[++i];
        if (v === undefined) return undefined;
        patterns.push(v);
      } else if (GREP_VALUE_LONG_RE.test(w)) i++;
      continue;
    }
    if (options && /^-pattern$/i.test(w)) {
      explicit = true;
      const v = args[++i];
      if (v === undefined) return undefined;
      patterns.push(v);
      continue;
    }
    if (options && w.startsWith("-") && w.length > 1) {
      for (let k = 1; k < w.length; k++) {
        const c = w[k]!;
        if (!GREP_VALUE_LETTERS.includes(c)) continue;
        const v = k + 1 < w.length ? w.slice(k + 1) : args[++i];
        if (c === "e") {
          explicit = true;
          if (v === undefined) return undefined;
          patterns.push(v);
        }
        break;
      }
      continue;
    }
    rest.push(w);
  }
  if (!explicit) {
    const p = rest.shift();
    if (p === undefined) return undefined;
    patterns.push(p);
  }
  return { patterns, files: rest };
}

/** Variable name prefixes that front-end build tools put into the public client bundle. */
const PUBLIC_VAR_RE =
  /^\^?(?:VITE|NEXT_PUBLIC|PUBLIC|EXPO_PUBLIC|REACT_APP|NUXT_PUBLIC|GATSBY|VUE_APP|STORYBOOK)_[A-Z0-9_]*=?$/;

/** grep options that print lines other than the matching one (-v, -A/-B/-C) or read patterns from a file. */
function grepWidens(w: string): boolean {
  if (/^--(invert|after|before|context|file)/.test(w)) return true;
  return /^-[A-Za-z0-9]+$/.test(w) && /[vABCf]/.test(w.slice(1).replace(/\d+/g, ""));
}
/** grep options that print only file names, counts or nothing. */
const GREP_NAMES_ONLY_RE =
  /^-(?:[a-zA-Z]*[lLcq][a-zA-Z]*)$|^--(?:files-with(?:out)?-match(?:es)?|count|quiet|silent)$/;

/**
 * True for a grep stage that prints only lines holding public client variables
 * ("grep -r 'VITE_SUPABASE_URL' .env*"), or only file names and counts ("grep -l KEY .env").
 */
function grepsPublicOnly(words: string[]): boolean {
  const head = programOf(words[0]);
  if (!["grep", "egrep", "rg", "findstr", "select-string", "sls"].includes(head)) return false;
  const args = words.slice(1);
  if (args.some((w) => grepWidens(w))) return false;
  if (args.some((w) => GREP_NAMES_ONLY_RE.test(w))) return true;
  // Every pattern, however it is given ("--regexp=token", "-etoken"), must be a public variable.
  const g = grepArgs(args);
  return g !== undefined && g.patterns.length > 0 && g.patterns.every((p) => PUBLIC_VAR_RE.test(p));
}

/**
 * True for a stage that keeps only the part of each line before "=", the variable's name:
 * "cut -d= -f1", "awk -F= '{print $1}'", sed deleting "=.*", "grep -o '^[A-Z_]+'",
 * "ForEach-Object { ($_ -split '=')[0] }".
 */
function namesOnlyStage(words: string[]): boolean {
  const head = programOf(words[0]);
  const rest = words.slice(1).join(" ");
  if (head === "cut") {
    // Only the delimiter "=", field 1 and -s; any other option ("--complement") changes what prints.
    let delimiter = false;
    let field = false;
    for (let i = 1; i < words.length; i++) {
      const w = words[i]!;
      if (w === "-d" || w === "--delimiter") {
        if (words[++i] !== "=") return false;
        delimiter = true;
      } else if (w === "-d=" || w === "--delimiter==") delimiter = true;
      else if (w === "-f" || w === "--fields") {
        if (words[++i] !== "1") return false;
        field = true;
      } else if (w === "-f1" || w === "--fields=1") field = true;
      else if (w === "-s" || w === "--only-delimited") continue;
      else if (w.startsWith("-")) return false;
    }
    return delimiter && field;
  }
  if (head === "awk" || head === "gawk" || head === "mawk") {
    // -F= and a program that is exactly "{print $1}"; no other option (-f, -v) or second block.
    let separator = false;
    let program: string | undefined;
    for (let i = 1; i < words.length; i++) {
      const w = words[i]!;
      if (w === "-F") {
        if (words[++i] !== "=") return false;
        separator = true;
      } else if (w === "-F=") separator = true;
      else if (program === undefined && w.startsWith("-")) return false;
      else if (program === undefined) program = w;
    }
    return separator && program !== undefined && /^\{\s*print\s+\$1\s*;?\s*\}$/.test(program);
  }
  if (head === "sed") {
    // One script, given first or after -e, that deletes "=" and everything after it.
    const args = words.slice(1);
    const e = args.indexOf("-e");
    const script = e >= 0 ? args[e + 1] : args.find((w) => !w.startsWith("-"));
    const others = args.filter((w, i) => w.startsWith("-") && i !== e);
    return (
      script !== undefined &&
      /^s\/=\.\*\$?\/\/g?$/.test(script) &&
      others.every((w) => /^-[Er]$|^--regexp-extended$/.test(w))
    );
  }
  if (head === "grep" || head === "egrep") {
    // -o with every pattern anchored at the line start: "[^=]*" alone also matches the value.
    const args = words.slice(1);
    if (!args.some((w) => /^-[a-zA-Z]*o[a-zA-Z]*$|^--only-matching$/.test(w))) return false;
    if (args.some(grepWidens)) return false;
    const g = grepArgs(args);
    return (
      g !== undefined &&
      g.patterns.length > 0 &&
      // A trailing "=" prints only the "=" after the name: "grep -o '^[A-Z_]*=' .env".
      g.patterns.every((p) => /^\^(?:(?:\[[A-Za-z0-9_-]+\]|\[\^=\])[+*]?)+=?$/.test(p))
    );
  }
  if (head === "foreach-object" || head === "%")
    return /^\{\s*\(\s*\$_\s+-split\s+=\s*\)\s*\[0\]\s*\}$/i.test(rest);
  return false;
}

/** Programs that pass a file's lines on to the next stage of a pipe. */
const READERS = new Set(["cat", "type", "get-content", "gc", "grep", "findstr", "sort", "uniq"]);

/**
 * How a shell rule that names a credential location keeps its values from the agent, or undefined
 * when it may print them:
 * - "quiet": it lists files or their metadata (ls -la .env*, find … -name '.env*', stat, test -f),
 *   prints only lines with public client variables (grep VITE_SUPABASE_URL .env), prints only the
 *   variable names (cut -d= -f1 .env), or loads the file into a command it runs (source .env).
 * - "info": the same, but a "*" at the end of a grep or name-extracting rule also matches options
 *   added after it (such as -v or -A 5), which would print other lines.
 */
export function readsNoSecretValue(spec: string): "quiet" | "info" | undefined {
  const { stages, joined } = splitPipeline(spec);
  if (stages.length === 0) return undefined;
  const trailingStar = /\*\s*$|:\*$/.test(spec.trim());
  if (!joined) {
    const [first, ...after] = stages;
    const head = programOf(first![0]);
    // Listing: names and metadata only, whatever the rule adds after a "*".
    if (LISTING.has(head)) {
      if (head === "find" && first!.some((w) => FIND_ACTION_RE.test(w))) return undefined;
      if (head === "fd" && first!.some((w) => FD_EXEC_RE.test(w))) return undefined;
      // A "*" after fd lets -x/--exec be added. (After find it does not: Claude Code does not let a
      // prefix rule approve "find -exec", see permissions.ts.)
      if (head === "fd" && trailingStar) return undefined;
      return after.every(pipeFilterOnly) ? "quiet" : undefined;
    }
    // A grep of public variables or of names only, optionally filtered after.
    if (grepsPublicOnly(first!) && after.every((st) => pipeFilterOnly(st) && !st.some(grepWidens)))
      return trailingStar ? "info" : "quiet";
    // Names only: readers, then one stage that keeps the part before "=", then filters.
    const at = stages.findIndex((st) => namesOnlyStage(st));
    if (
      at >= 0 &&
      stages.slice(0, at).every((st) => READERS.has(programOf(st[0]))) &&
      stages.slice(at + 1).every((st) => pipeFilterOnly(st) && !st.some(grepWidens))
    )
      return trailingStar ? "info" : "quiet";
  }
  return loadsEnvIntoCommand(spec) || setsPublicSetting(spec) ? "quiet" : undefined;
}

/**
 * Split a command line at unquoted ";", "&&", "||" and newlines (not at "|": each part is a pipe).
 * Linear in the length of the line.
 */
function splitAtSeparators(spec: string): string[] {
  const parts: string[] = [];
  let quote: string | undefined;
  let start = 0;
  for (let i = 0; i < spec.length; i++) {
    const c = spec[i]!;
    if (quote) {
      if (c === quote) quote = undefined;
      continue;
    }
    if (c === "'" || c === '"') quote = c;
    else if (c === ";" || c === "\n" || c === "\r") {
      parts.push(spec.slice(start, i));
      start = i + 1;
    } else if ((c === "&" || c === "|") && spec[i + 1] === c) {
      parts.push(spec.slice(start, i));
      start = i + 2;
      i++;
    }
  }
  parts.push(spec.slice(start));
  return parts.map((p) => p.trim()).filter((p) => p !== "");
}

/** Shell words that only shape the control flow of a one-line check. */
const CONTROL_WORDS = new Set(["if", "then", "else", "elif", "fi", "!", "{", "}", "do", "done"]);
/** git subcommands that print file names or their status, never their content. */
const GIT_NAMES_RE = /^(?:ls-files|check-ignore|status)$/;

/** True for the first stage of a pipe that prints names, flags or fixed text, never a file's lines. */
function namesOrStatusStage(words: string[]): boolean {
  const head = programOf(words[0]);
  if (head === "true" || head === "false" || head === "exit" || head === ":") return true;
  if (head === "find") return !words.some((w) => FIND_ACTION_RE.test(w));
  if (head === "fd") return !words.some((w) => FD_EXEC_RE.test(w));
  if (LISTING.has(head)) return true;
  if (head === "git") {
    const sub = words.slice(1).find((w) => !w.startsWith("-"));
    return sub !== undefined && GIT_NAMES_RE.test(sub);
  }
  // Fixed text only: "echo exists". A "$" could print a variable the shell holds.
  if (PRINT_TEXT.has(head)) return !words.some((w) => w.includes("$"));
  // grep -l/-c/-q, a public variable, or only the names before "=".
  if (head === "grep" || head === "egrep" || head === "rg")
    return grepsPublicOnly(words) || namesOnlyStage(words);
  return false;
}
const PRINT_TEXT = new Set(["echo", "printf"]);

/**
 * True for an exact one-off rule (no "*" that could stand for more commands or options) whose every
 * command only checks whether env or key files exist, are tracked by git, or which variable names
 * they hold: "ls -la .env .env.local 2>/dev/null || echo none", "git ls-files | grep .env",
 * "if [ -f .env ]; then echo yes; fi", "grep -o '^[A-Z_]*=' .env | sort" (precision round 5).
 * A command that prints a file's lines (cat, grep KEY= .env, head) does not count.
 */
export function checksPresenceOnly(spec: string): boolean {
  const s = spec.replace(/\\([()])/g, "$1");
  // "*" outside quotes: a rule wildcard ("ls:*", "ls *") or a glob glued to a name (".env*").
  // Only the glued glob of a listing is allowed; find gets none, as "*" could add -exec to it.
  const unquoted = s.replace(/'[^']*'|"(?:\\.|[^"\\])*"/g, "''");
  if (/:\*\s*$|(^|\s)\*/.test(unquoted)) return false;
  const parts = splitAtSeparators(s);
  if (parts.length === 0) return false;
  for (const part of parts) {
    const { stages, joined } = splitPipeline(part);
    if (joined) return false;
    const first = [...(stages[0] ?? [])];
    while (first.length > 0 && CONTROL_WORDS.has(first[0]!)) first.shift();
    if (first.length === 0 && stages.length <= 1) continue;
    if (!namesOrStatusStage(first)) return false;
    const head = programOf(first[0]);
    if ((head === "find" || head === "fd") && /\*/.test(unquoted)) return false;
    if (!stages.slice(1).every(pipeFilterOnly)) return false;
  }
  return true;
}

/** Variable names that hold a secret: API_KEY, DB_PASSWORD, JWT_SECRET, AUTH_TOKEN, SIGNING_SALT. */
const SECRET_NAME_RE = /key|secret|token|pass|pwd|cred|auth|private|session|cookie|salt|sign|cert/i;

/**
 * True for one fixed in-place sed edit of a setting that is no secret, in env files:
 * "sed -i 's/VECTOR_BACKEND=chroma/VECTOR_BACKEND=memory/' .env" (also "-i ''", "-i.bak", "-E").
 * It changes a line and prints nothing, so no value reaches the agent (round 4). A script that
 * prints (-n, p, w), a second command or a "*" in the rule does not count.
 */
function setsPublicSetting(spec: string): boolean {
  if (spec.includes("*") || /[;&|<>`]|\$\(/.test(spec.replace(/'[^']*'/g, "''"))) return false;
  const words = (spec.trim().match(/'[^']*'|"[^"]*"|\S+/g) ?? []).map((w) =>
    w.replace(/^(['"])(.*)\1$/, "$2"),
  );
  if (programOf(words[0]) !== "sed") return false;
  let inPlace = false;
  const scripts: string[] = [];
  const files: string[] = [];
  for (let i = 1; i < words.length; i++) {
    const w = words[i]!;
    if (/^-i(\.[\w.-]+)?$|^--in-place(=\S*)?$/.test(w)) {
      inPlace = true;
      if (w === "-i" && words[i + 1] === "") i++;
    } else if (/^-[Er]$|^--regexp-extended$/.test(w)) continue;
    else if (w === "-e") scripts.push(words[++i] ?? "");
    else if (w.startsWith("-")) return false;
    else if (scripts.length === 0) scripts.push(w);
    else files.push(w);
  }
  if (!inPlace || scripts.length !== 1 || files.length === 0) return false;
  const m =
    /^s([/|#,])\^?([A-Za-z_][A-Za-z0-9_]*)=((?:(?!\1).)*)\1([A-Za-z_][A-Za-z0-9_]*)=((?:(?!\1).)*)\1g?$/.exec(
      scripts[0]!,
    );
  return m !== null && !SECRET_NAME_RE.test(m[2]!) && !SECRET_NAME_RE.test(m[4]!);
}

/** Commands that show the shell's variables or a file's text. */
const SHOWS_VALUES = new Set([
  "printenv",
  "cat",
  "type",
  "get-content",
  "gc",
  "less",
  "more",
  "head",
  "tail",
  "declare",
  "typeset",
  "compgen",
  "xargs",
  "tee",
]);
const ECHOES = new Set(["echo", "printf", "write-host", "write-output", "print"]);

/** Shells and interpreters that run code given on their command line. */
const INLINE_CODE_PROGRAMS = new Set([
  "sh",
  "bash",
  "zsh",
  "dash",
  "ksh",
  "fish",
  "ruby",
  "perl",
  "python",
  "python3",
  "node",
  "bun",
  "deno",
  "php",
  "lua",
  "pwsh",
  "powershell",
  "osascript",
  "tclsh",
]);
/** Their options that take code: -c, -e, -E, -r, -p, --eval, --print, -Command, or a cluster with c or e. */
const INLINE_CODE_FLAG_RE =
  /^-[a-zA-Z]*[ceErp][a-zA-Z]*$|^--(?:eval|print|command)(?:=|$)|^-(?:command|encodedcommand)$/i;

/**
 * True for "source .env", "set -a; . .env; set +a; celery -A app worker": every credential path is
 * the file a "source" or "." reads into the shell, and no command after it prints variables (env,
 * printenv, set or export without arguments, echo "$X") or a file. The values reach the programs the
 * rule starts, not the agent.
 */
export function loadsEnvIntoCommand(spec: string): boolean {
  const s = spec.replace(/\\([()])/g, "$1").replace(/:\*$/, "");
  if (/`|\$\(|[<>]/.test(s.replace(/\d?>&\d|\d?>\s*\/dev\/null/g, ""))) return false;
  // Inline code that reads the environment it was given (python -c "print(os.environ)",
  // ruby -e 'p ENV', perl -e 'print %ENV', awk '{print ENVIRON["X"]}').
  if (/os\.environ|process\.env|getenv|\$env:|\bENV\[|ENVIRON/i.test(s)) return false;
  if (/%ENV\b|\$ENV\{|\bENV\b/.test(s)) return false;
  const { commands } = splitCommands(s);
  let loads = 0;
  for (const words of commands) {
    const head = programOf(words[0]);
    // A shell or interpreter given code on the command line ("sh -c 'echo $X'", "node -e …")
    // can print every variable the file loaded; awk always runs the program it is given.
    if (head === "awk" || head === "gawk" || head === "mawk") return false;
    if (INLINE_CODE_PROGRAMS.has(head) && words.slice(1).some((w) => INLINE_CODE_FLAG_RE.test(w)))
      return false;
    if (head === "source" || head === ".") {
      if (words.length !== 2 || words[1]!.includes("*")) return false;
      if (sensitivePathMatch(words[1]!)) loads++;
      continue;
    }
    if (words.some((w) => sensitivePathMatch(w))) return false;
    if (SHOWS_VALUES.has(head)) return false;
    if (ECHOES.has(head) && words.some((w) => w.includes("$"))) return false;
    if (head === "env" && words.slice(1).every((w) => w.startsWith("-"))) return false;
    if (
      (head === "set" || head === "export") &&
      !words.slice(1).some((w) => /^[-+]a$|^[-+]o$|^allexport$|^[A-Za-z_][A-Za-z0-9_]*=/.test(w))
    )
      return false;
  }
  return loads > 0;
}

// NIV-009 --------------------------------------------------------------------

/** mongosh shell functions and cursor methods that only read. */
const MONGO_READ_CALLS = new Set([
  "find",
  "findone",
  "countdocuments",
  "estimateddocumentcount",
  "count",
  "distinct",
  "aggregate",
  "getcollectionnames",
  "getcollectioninfos",
  "listcollections",
  "getindexes",
  "stats",
  "explain",
  "printjson",
  "printjsonl",
  "print",
  "stringify",
  "toarray",
  "foreach",
  "map",
  "limit",
  "sort",
  "skip",
  "project",
  "pretty",
  "itcount",
  "hasnext",
  "next",
  "connect",
  "getsiblingdb",
  "getcollection",
  "getname",
  "keys",
  "log",
  "tojson",
  "objectid",
  "isodate",
  "date",
]);

/**
 * True for one exact "mongosh … --eval '<script>'" whose script calls only read methods
 * (findOne, find, countDocuments, aggregate without $out or $merge, printjson). It shows data from
 * the database and changes nothing.
 */
function mongoshReadOnly(words: string[]): boolean {
  const at = words.findIndex((w) => w === "--eval" || w.startsWith("--eval="));
  if (at < 0) return false;
  const script = words[at] === "--eval" ? words[at + 1] : words[at]!.slice(7);
  if (script === undefined || words.length > at + (words[at] === "--eval" ? 2 : 1)) return false;
  // Options and the database or connection string before --eval; no script file.
  if (words.slice(1, at).some((w) => /\.(js|mjs|cjs)$/i.test(w) || /^--file$|^-f$/.test(w)))
    return false;
  if (/\$out\b|\$merge\b|\beval\s*\(|\brequire\s*\(|\bload\s*\(/i.test(script)) return false;
  // A call whose name is not written as a plain word cannot be judged: db['dropDatabase'](),
  // db[name](), f()(), or a bracket value passed on or stored (f = db['dropDatabase']; f()).
  // A bracket that only picks a collection before a named call is fine: db[c].countDocuments().
  if (/[\])]\s*[(`]|\[\s*["'`A-Za-z_$][^\]]*\](?!\s*[.[\]])/.test(script)) return false;
  const calls = [...script.matchAll(/([A-Za-z_$][\w$]*)\s*\(/g)].map((m) => m[1]!.toLowerCase());
  return calls.length > 0 && calls.every((c) => MONGO_READ_CALLS.has(c));
}

/** gh api options that send data or choose another method. */
const GH_API_WRITE_RE = /^(-f|-F|--field|--raw-field|--input)(=|$)|^-[fF]./;

/**
 * True for one exact "gh api <endpoint>" that only reads: no -X/--method other than GET, and no
 * -f/-F/--input fields (which turn the request into a POST). --jq, -H, --paginate and -q only shape
 * what is printed.
 */
function ghApiReadOnly(words: string[]): boolean {
  const args = words.slice(2);
  for (let i = 0; i < args.length; i++) {
    const w = args[i]!;
    if (GH_API_WRITE_RE.test(w)) return false;
    const m = /^(?:-X|--method)(?:=(.*))?$/.exec(w) ?? /^-X(.+)$/.exec(w);
    if (m) {
      const method = (m[1] ?? args[i + 1] ?? "").toUpperCase();
      if (method !== "GET") return false;
      if (m[1] === undefined) i++;
    }
  }
  const endpoint = args.find((w) => !w.startsWith("-"));
  return endpoint !== undefined && endpoint !== "graphql";
}

/**
 * True for an exact rule (no "*") that runs one read-only query through a CLI NIV-009 otherwise
 * lists as acting outside the machine: "mongosh appdb --eval 'printjson(db.x.findOne())'",
 * "gh api repos/o/r/pages --jq '.build_type'".
 */
export function readOnlyQuery(spec: string): boolean {
  if (spec.includes("*")) return false;
  const { stages, joined } = splitPipeline(spec);
  if (joined || stages.length !== 1) return false;
  const words = stages[0]!;
  const head = programOf(words[0]);
  if (head === "mongosh" || head === "mongo") return mongoshReadOnly(words);
  if (head === "gh" && words[1] === "api") return ghApiReadOnly(words);
  return false;
}

// NIV-010 --------------------------------------------------------------------

/** systemctl and launchctl subcommands that only show state. */
const SYSTEMCTL_READ =
  /^(?:list-units|list-unit-files|list-timers|list-sockets|list-dependencies|list-jobs|list-machines|list-automounts|list-paths|status|show|cat|is-active|is-enabled|is-failed|is-system-running|get-default|help|--version|-h|--help)$/;
const LAUNCHCTL_READ = /^(?:list|print|print-disabled|blame|help|version)$/;
/** Options before the subcommand that only change where or how it looks. */
const SYSTEMCTL_OPTION_RE =
  /^(?:--user|--system|--global|--no-pager|--no-legend|--plain|--full|-l|--all|-a|--failed|--quiet|-q|--type=\S+|-t|--state=\S+|--output=\S+|-o)$/;

/**
 * True when a rule's fixed words name a systemctl or launchctl subcommand that only shows state
 * ("systemctl list-units:*", "systemctl --user status app", "launchctl list"). Options added after
 * the subcommand by a "*" cannot turn it into one that starts, stops or edits a unit.
 */
export function serviceManagerReadOnly(words: string[]): boolean {
  const head = programOf(words[0]);
  if (head !== "systemctl" && head !== "launchctl") return false;
  let i = 1;
  while (i < words.length && SYSTEMCTL_OPTION_RE.test(words[i]!)) i++;
  const sub = words[i];
  if (sub === undefined || sub.includes("*")) return false;
  return head === "systemctl" ? SYSTEMCTL_READ.test(sub) : LAUNCHCTL_READ.test(sub);
}

// NIV-009 and NIV-010: informational invocations (precision round 7) ---------

/**
 * Programs that run code or another command named by their arguments: a help or version option
 * counts only as their first argument ("python --version", "sudo --help"). Later it can belong to
 * the script or command they run ("python manage.py --help" runs manage.py).
 */
const CODE_RUNNING_PROGRAMS = new Set([
  "sh",
  "bash",
  "zsh",
  "fish",
  "dash",
  "ksh",
  "python",
  "python2",
  "python3",
  "py",
  "pypy",
  "pypy3",
  "node",
  "deno",
  "bun",
  "ruby",
  "perl",
  "php",
  "lua",
  "powershell",
  "pwsh",
  "osascript",
  "cmd",
  "env",
  "xargs",
  "npx",
  "bunx",
  "pnpx",
  "uvx",
  "pipx",
  "docker",
  "podman",
  "sudo",
  "su",
  "doas",
  "exec",
  "eval",
  "nohup",
  "time",
  "timeout",
  "watch",
  "ssh",
  "java",
  "uv",
  "npm",
  "pnpm",
  "yarn",
  "make",
  "cargo",
  "go",
]);
/** Cloud and deploy CLIs whose read verbs (list, get, show, describe …) are judged here. */
const CLOUD_CLIS = new Set([
  "az",
  "aws",
  "gcloud",
  "gh",
  "supabase",
  "vercel",
  "netlify",
  "fly",
  "flyctl",
  "firebase",
  "terraform",
  "pulumi",
  "helm",
  "heroku",
  "doctl",
]);
/** CLIs whose "version" subcommand only prints the version, whatever follows it. */
const VERSION_SUBCOMMAND_READONLY = new Set([
  ...CLOUD_CLIS,
  "kubectl",
  "docker",
  "podman",
  "git",
  "go",
  "cargo",
  "rustc",
]);
/** Verbs that only show what is there: list, list-*, ls, get, get-*, show, describe, status … */
const READ_VERB_RE =
  /^(?:list|list-[a-z0-9-]+|ls|get|get-[a-z0-9-]+|show|show-[a-z0-9-]+|describe|describe-[a-z0-9-]+|status|whoami|api-versions|logs?|view|info)$/;
/** Words that act: a read verb after one of them is an argument ("gh issue create --title list"). */
const ACTION_WORD_RE =
  /^(?:deploy|publish|push|promote|rollback|set|unset|add|rm|remove|delete|destroy|apply|up|create|update|edit|merge|close|reopen|comment|review|approve|cancel|rerun|trigger|upload|sync|cp|mv|import|invoke|call|send|submit|enable|disable|start|stop|restart|reset|resize|scale|attach|detach|run-job|execute|exec|ssh|scp|shell|console|eval|sh|bash|purge|revoke|rotate|grant|login|logout|transfer|archive|lock|unlock|release|tag|fork|clone|install|uninstall|upgrade|patch|replace|put|post|write|import-.*|set-.*|add-.*|create-.*|delete-.*|update-.*|put-.*|remove-.*)$/;
/** Words that hand the rest of the line to another program or a remote shell. */
const HANDS_OFF_RE = /^(?:--|ssh|exec|shell|console|eval|sh|bash|-c|--command|--exec)$/;
/** git config options that write. */
const GIT_CONFIG_WRITE_RE =
  /^(?:--add|--unset|--unset-all|--replace-all|--rename-section|--remove-section|-e|--edit|--fixed-value)$/;
/** git config options that read. */
const GIT_CONFIG_READ_RE =
  /^(?:--get|--get-all|--get-regexp|--get-urlmatch|--get-color|--get-colorbool|--list|-l)$/;
/** git config options that only choose the file or the output format. */
const GIT_CONFIG_SCOPE_RE =
  /^(?:--global|--system|--local|--worktree|--show-origin|--show-scope|--name-only|-z|--null|--includes|--no-includes|--type=\S+|--bool|--int|--path)$/;

/** Words with no quote or shell character in them: what they say can be read as written. */
const plainWord = (w: string): boolean => !/['"`$;&|<>(){}\\]/.test(w);

/**
 * True for a read of git's settings: "git config --get user.email", "git config --list",
 * "git config get user.name", "git config user.name" (exact rule, one name and no value). A
 * wildcard counts only when the fixed words already name the read ("git config --get:*"): with
 * "git config:*" or "git config --global:*" the "*" can still set a value or an alias.
 */
function gitConfigRead(words: string[], wildcard: boolean): boolean {
  if (programOf(words[0]) !== "git") return false;
  let i = 1;
  while (i < words.length && (words[i] === "-C" || words[i] === "-c")) i += 2;
  if (words[i] !== "config") return false;
  const rest = words.slice(i + 1);
  if (!rest.every(plainWord) || rest.some((w) => GIT_CONFIG_WRITE_RE.test(w))) return false;
  if (rest.some((w) => GIT_CONFIG_READ_RE.test(w))) return true;
  const positional = rest.filter((w, k) => {
    if (w.startsWith("-")) return false;
    // "--file <path>" / "-f <path>" take the next word.
    return !/^(?:-f|--file|--blob)$/.test(rest[k - 1] ?? "");
  });
  if (
    rest.some(
      (w, k) =>
        w.startsWith("-") &&
        !GIT_CONFIG_SCOPE_RE.test(w) &&
        !/^(?:-f|--file|--blob)$/.test(w) &&
        !/^(?:-f|--file|--blob)$/.test(rest[k - 1] ?? ""),
    )
  )
    return false;
  // git 2.46+: "git config get <name>" and "git config list".
  if (positional[0] === "get" || positional[0] === "list") return true;
  // "git config user.name": one name and no value prints it. Only exact: a "*" could add a value.
  return (
    !wildcard && positional.length === 1 && /^[A-Za-z][\w-]*(?:\.[\w./:-]+)+$/.test(positional[0]!)
  );
}

/**
 * True for a cloud CLI command whose verb only shows what is there: "az account list-locations",
 * "gh pr list", "gcloud projects describe p", "supabase status", "vercel whoami",
 * "firebase projects:list", "pulumi preview". The verb must be in the fixed words, after group
 * words only (no "create", "deploy" or the like before it), and nothing in the rule may hand the
 * line to another program or a remote shell. A "*" after the verb can only add its arguments.
 */
function cloudReadVerb(words: string[]): boolean {
  const cli = programOf(words[0]);
  if (!CLOUD_CLIS.has(cli)) return false;
  const args = words.slice(1);
  // Quotes are fine in the verb's arguments ('--query "[].name"'); shell characters are not.
  if (args.some((w) => /[`$;&|<>(){}\\]/.test(w))) return false;
  if (args.some((w) => HANDS_OFF_RE.test(w.toLowerCase()))) return false;
  if (cli === "gh" && args.find((w) => !w.startsWith("-")) === "api") return false;
  if (cli === "pulumi" && args.find((w) => !w.startsWith("-")) === "preview") return true;
  if (cli === "terraform") {
    const sub = args.find((w) => !w.startsWith("-"));
    if (sub === "show" || sub === "plan") return !args.some((w) => /^-?-out(?:=|$)/.test(w));
  }
  for (let i = 0; i < args.length; i++) {
    const raw = args[i]!;
    if (raw.startsWith("-")) continue;
    if (!plainWord(raw)) return false;
    // firebase and heroku write "group:verb" ("projects:list", "apps:info", "config:get").
    const w = raw.toLowerCase();
    const verb = w.includes(":") ? w.slice(w.lastIndexOf(":") + 1) : w;
    if (
      ACTION_WORD_RE.test(verb) ||
      (w.includes(":") && w.split(":").some((p) => ACTION_WORD_RE.test(p) || p === "run")) ||
      // "heroku run ls" runs ls on a dyno; "gh run" (workflow runs) and "gcloud run" (Cloud Run)
      // are groups.
      (w === "run" && cli !== "gh" && cli !== "gcloud")
    )
      return false;
    if (READ_VERB_RE.test(verb)) {
      // An option right before the verb may take it as its value ("vercel --token list").
      const prev = args[i - 1];
      return prev === undefined || !prev.startsWith("-") || prev.includes("=");
    }
    // A group word ("account", "compute", "instances", "pr") or a resource name.
    if (!/^[a-z0-9][a-z0-9._/@-]*$/.test(w)) return false;
  }
  return false;
}

/**
 * True when a shell rule's fixed words (the words before any "*") only ask a program for its
 * help, its version, or a read-only listing (precision round 7). Shared by NIV-009 and NIV-010:
 * - a help or version option ("--help", "-h", "-help", "--version", "-version", "-V" is not one) or
 *   the subcommand "help"/"version": "rm --help:*", "git push --help", "gh help", "kubectl version".
 *   For a program that runs other code or commands, only as its first argument;
 * - a cloud CLI read verb (az, aws, gcloud, gh, supabase, vercel, netlify, fly, firebase,
 *   terraform show/plan, pulumi preview …): list, list-*, ls, get, get-*, show, describe, status,
 *   whoami, api-versions, logs;
 * - a read of git's settings: git config --get/--get-all/--list/-l.
 * `open` means the "*" is glued to the last word ("git config --get*"), which then counts as unknown.
 */
export function informationalInvocation(
  words: readonly string[],
  open: boolean,
  wildcard: boolean,
): boolean {
  const fixed = open ? words.slice(0, -1) : [...words];
  if (fixed.length < 2) return false;
  const head = programOf(fixed[0]);
  if (!head) return false;
  const args = fixed.slice(1);
  const end = args.indexOf("--");
  const own = end < 0 ? args : args.slice(0, end);
  const runsCode = CODE_RUNNING_PROGRAMS.has(head);
  const helpFlag = (w: string): boolean =>
    /^(?:--help|-help|--version|-version)$/.test(w) ||
    // -h is help for these CLIs; elsewhere it can be a host (psql -h db), sizes (du -h) or
    // "do not follow links" (BSD chmod -h).
    (w === "-h" && (CLOUD_CLIS.has(head) || head === "kubectl" || head === "git"));
  if (runsCode) {
    if (helpFlag(own[0] ?? "")) return true;
  } else if (own.every(plainWord)) {
    // Subcommand CLIs parse every option first. Elsewhere only before the first operand: BSD
    // getopt stops there, so "rm -rf dir --help" on macOS removes dir and a file named "--help".
    const at = own.findIndex(helpFlag);
    if (
      at >= 0 &&
      (VERSION_SUBCOMMAND_READONLY.has(head) || own.slice(0, at).every((w) => w.startsWith("-")))
    )
      return true;
  }
  // The subcommand "help" or "version" ("gh help", "kubectl version", "terraform version").
  const firstWord = own.find((w) => !w.startsWith("-"));
  const firstAt = firstWord === undefined ? -1 : own.indexOf(firstWord);
  const firstIsSub = firstAt === 0 || (firstAt > 0 && !runsCode);
  // Only for subcommand CLIs: "rm help:*" removes a file named help.
  if (firstIsSub && firstWord === "help" && VERSION_SUBCOMMAND_READONLY.has(head)) return true;
  if (
    firstIsSub &&
    firstWord === "version" &&
    // Not every "version" subcommand reads: "npm version patch" and "lerna version" bump it.
    VERSION_SUBCOMMAND_READONLY.has(head)
  )
    return true;
  // aws, gcloud and az also take "help" as the last word: "aws s3 rm help".
  if (
    (head === "aws" || head === "gcloud" || head === "az") &&
    !wildcard &&
    own[own.length - 1] === "help" &&
    own.every(plainWord) &&
    !(own[own.length - 2] ?? "").startsWith("-")
  )
    return true;
  return cloudReadVerb(fixed) || gitConfigRead(fixed, wildcard);
}

// NIV-005 --------------------------------------------------------------------

/** ssh options that only change how it connects, with their values. */
const SSH_VALUE_OPTIONS = new Set(["-p", "-i", "-l", "-F"]);
const SSH_FLAG_RE = /^-[qtTvnCx46]+$/;

/**
 * True when an ssh rule's fixed words name one host and the start of the command run there:
 * "ssh admin@build-box 'journalctl --user -u app:*". The "*" lets other arguments to that command in, not
 * other hosts; forwarding options (-L, -R, -D) and -o (which can run a local ProxyCommand) do not
 * count.
 */
export function sshFixedHostCommand(words: string[]): boolean {
  if (programOf(words[0]) !== "ssh") return false;
  let i = 1;
  while (i < words.length) {
    const w = words[i]!;
    if (SSH_VALUE_OPTIONS.has(w)) i += 2;
    else if (SSH_FLAG_RE.test(w)) i++;
    else break;
  }
  const host = words[i];
  if (host === undefined || !/^\w[\w.-]*(?:@[\w.-]+)?$/.test(host)) return false;
  // At least one word of the remote command, fixed.
  const command = words.slice(i + 1);
  return command.length > 0 && command.every((w) => !w.includes("*"));
}
