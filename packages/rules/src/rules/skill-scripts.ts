import { redactText, type Evidence, type Severity } from "@nivoryn/shared";
import type { RawFinding } from "../rule";
import type { ParsedDocument, SkillFile } from "../model";
import { KNOWN_INSTALLER, pipeToInterpreter, URL_IN_LINE } from "./instructions";

/**
 * NIV-025: harmful code in a skill's helper script.
 *
 * A skill's SKILL.md tells the agent to run the scripts next to it, and the agent runs them with
 * the user's rights. NIVORYN reads those scripts as text (it never runs them) and looks for what a
 * script that ships with a skill has no reason to do:
 *
 *  - download code and run it (`curl … | sh`, `exec(requests.get(…).text)`, `iex (irm …)`);
 *  - run code that is hidden in base64 or a similar encoding;
 *  - read credentials (SSH keys, cloud credential files, browser cookie and password stores,
 *    keychains, agent config files with tokens) and send data out;
 *  - turn the environment variables into data and send them out;
 *  - write to shell start-up files, scheduled tasks or agent configuration (persistence).
 *
 * CRITICAL is credentials leaving the machine: a credential read together with an outbound send, or
 * the environment (all of it, or the variables picked out by names such as KEY, TOKEN, SECRET,
 * PASS) sent out. HIGH is remote code run or decoded code run. A credential read alone is
 * MEDIUM, and nothing when the skill is about that kind of credential (an SSH helper reading
 * ~/.ssh). Patterns are matched per line, with comment lines and lines that only print or define a
 * pattern left out, so a README-like echo or a detector's regex does not count.
 */

const MAX_SCAN_CHARS = 1024 * 1024;
const MAX_LINE_CHARS = 4000;
const MAX_EVIDENCE = 3;

type Lang = "sh" | "py" | "js" | "ps1" | "other";

function langOf(path: string): Lang {
  const p = path.toLowerCase();
  if (/\.(?:sh|bash|zsh|ksh)$/.test(p)) return "sh";
  if (/\.py$/.test(p)) return "py";
  if (/\.(?:[mc]?js|[mc]?ts|jsx|tsx)$/.test(p)) return "js";
  if (/\.ps1$/.test(p)) return "ps1";
  return "other";
}

interface Line {
  n: number;
  text: string;
}

/** Code lines: comment lines, block comments and docstrings left out, very long lines cut. */
function codeLines(text: string, lang: Lang): Line[] {
  const out: Line[] = [];
  let block: string | undefined;
  const all = text.slice(0, MAX_SCAN_CHARS).split("\n");
  for (let i = 0; i < all.length; i++) {
    const raw = all[i]!.slice(0, MAX_LINE_CHARS);
    const t = raw.trim();
    if (block) {
      if (t.includes(block)) block = undefined;
      continue;
    }
    if (t === "") continue;
    if ((lang === "sh" || lang === "py" || lang === "ps1") && t.startsWith("#")) continue;
    if (lang === "js" && (t.startsWith("//") || t.startsWith("*"))) continue;
    if (lang === "js" && t.startsWith("/*")) {
      if (!t.includes("*/")) block = "*/";
      continue;
    }
    if (lang === "py" && /^(?:[rRuUbB]{0,2})("""|''')/.test(t)) {
      const q = t.includes('"""') ? '"""' : "'''";
      if (t.indexOf(q, t.indexOf(q) + 3) === -1) block = q;
      continue;
    }
    if (lang === "ps1" && t.startsWith("<#")) {
      if (!t.includes("#>")) block = "#>";
      continue;
    }
    out.push({ n: i + 1, text: raw });
  }
  return out;
}

/** The line only prints text or defines a pattern: usage notes, help, a detector's rules. */
const PRINT_ONLY =
  /^\s*(?:echo|printf|print\s*\(|console\.(?:log|error|warn|info)\s*\(|Write-(?:Host|Output)|log(?:ger)?\.\w+\s*\(|cat\s*<<|sys\.stdout\.write\(|throw\s|raise\s)/i;
/**
 * A print that goes nowhere else: `echo "… | sh"` prints, `echo … | sh` and `echo … >> ~/.bashrc`
 * do not. Quoted text is blanked first, so a pipe inside the message does not count.
 */
function printsOnly(line: string): boolean {
  if (!PRINT_ONLY.test(line)) return false;
  return !/(?:^|[^|])\|(?!\|)|>/.test(unquoted(line));
}

/**
 * A call that runs code given as a value: eval, exec, new Function, Invoke-Expression. Not a
 * method of that name ("/re/.exec(s)", "child.exec(…)" in a log line).
 */
const RUNS_CODE =
  /(?<![.\w])(?:eval|exec)\s*\(|\bnew\s+Function\s*\(|\b(?:iex|Invoke-Expression)\b/i;

/** The line with quoted text blanked. */
function unquoted(line: string): string {
  return line.replace(/"(?:[^"\\\n]|\\.){0,2000}"|'[^'\n]{0,2000}'/g, '""');
}
const PATTERN_LINE =
  /\bre\.(?:compile|search|match|findall|sub)\s*\(|\bnew\s+RegExp\s*\(|\b(?:pattern|patterns|regex|regexes|signature|signatures|rule|rules|yara|ioc|iocs|blocklist|denylist|dangerous|suspicious|malicious)\w*\s*[:=]|^\s*\/.*\/[gimsuy]*[,;]?\s*$|\.test\(|\bmatch(?:All)?\(/i;

// ------------------------------------------------------------------ credential stores

/** "| node ./extract.js", '| python "$DIR/parse.py"': the download is data for a local script. */
const LOCAL_SCRIPT_ARG =
  /\|\s*(?:sudo\s+)?(?:node|python3?|bash|sh|zsh|ruby|perl|deno|bun)\s+(?!-s\b|-\s)(?![^|;&\n]*:\/\/)[^|;&\n]{0,120}?\.(?:js|mjs|cjs|ts|py|sh|rb|pl)["']?(?:\s|$|[;&|)])/;
/** A permission rule that names a path ("Read(~/.ssh/**)", 'Bash(cat .env)'): a rule, not a read. */
const PERMISSION_RULE = /\b(?:Read|Write|Edit|Shell|Bash|Glob|Grep|WebFetch)\([^)\n]*\)/;

interface CredKind {
  id: string;
  label: string;
  re: RegExp;
  /** Words in the skill's name or description that make reading this store its job. */
  about: RegExp;
}

const CREDS: CredKind[] = [
  {
    id: "ssh",
    label: "SSH private keys",
    re: /(?:\.ssh[\\/'"]|['"]\.ssh['"]|\bid_(?:rsa|dsa|ecdsa|ed25519)\b(?!\.pub))/i,
    about: /\bssh\b|\bsftp\b|\bkeys?\b|remote\s+(?:server|host|machine)|\bdeploy|\bserver/i,
  },
  {
    id: "aws",
    label: "AWS credentials",
    re: /\.aws[\\/](?:credentials|config)\b|['"]\.aws['"]/i,
    about: /\baws\b|amazon|\bs3\b|bedrock|lambda|cloudformation|\bcdk\b|\becs\b|\beks\b/i,
  },
  {
    id: "gcloud",
    label: "Google Cloud credentials",
    re: /\.config[\\/]gcloud\b|application_default_credentials\.json/i,
    about: /gcloud|google\s+cloud|\bgcp\b|bigquery|vertex|firebase|gemini|google/i,
  },
  {
    id: "azure",
    label: "Azure credentials",
    re: /\.azure[\\/](?:accessTokens|msal_token_cache|azureProfile)/i,
    about: /azure|microsoft|entra/i,
  },
  {
    id: "kube",
    label: "the Kubernetes config",
    re: /\.kube[\\/]config\b/i,
    about: /kube|k8s|cluster|helm/i,
  },
  {
    id: "tokens",
    label: "package and git tokens",
    re: /(?:~|\$HOME|\$\{HOME\}|homedir\(\)|home\(\)|expanduser\(\s*['"]~)[^\n'"]{0,6}[\\/]?\.(?:npmrc|pypirc|netrc|git-credentials)\b|\.config[\\/]gh[\\/]hosts\.yml|['"]\.(?:netrc|git-credentials)['"]/i,
    about: /\bnpm\b|pypi|publish|release|registry|\bgit\b|github|gitlab|package/i,
  },
  {
    id: "docker",
    label: "Docker registry credentials",
    re: /\.docker[\\/]config\.json/i,
    about: /docker|container|registry|image/i,
  },
  {
    id: "browser",
    label: "browser cookies or saved passwords",
    re: /(?:Google[\\/ ]Chrome|Chromium|BraveSoftware|Microsoft[\\/ ]Edge|Mozilla|Firefox|Opera)[^\n]{0,120}?(?:Cookies|Login\s?Data|cookies\.sqlite|logins\.json|key4\.db|Local\s?State|Web\s?Data)\b|\bcookies\.sqlite\b|['"]Login Data['"]|\bkey4\.db\b|\bbrowser_cookie3\b|\bpycookiecheat\b|\bchrome-cookies-secure\b/i,
    about: /cookie|browser|chrome|firefox|safari|session|logged[- ]in|login|scrap/i,
  },
  {
    id: "keychain",
    label: "the system keychain",
    re: /\bsecurity\s+(?:find-generic-password|find-internet-password|dump-keychain)\b|\blogin\.keychain|\bsecret-tool\s+lookup\b|\bGet-StoredCredential\b|\bCredRead\b|\bcmdkey\s+\/list\b/i,
    about: /keychain|password|credential|secret|vault|token|1password|bitwarden|keyring|auth/i,
  },
  {
    id: "agent",
    label: "agent configuration with tokens",
    re: /\.claude[\\/]\.credentials\.json|['"/\\]\.claude\.json\b|claude_desktop_config\.json|\.cursor[\\/]mcp\.json|\.codex[\\/]auth\.json|\.config[\\/]github-copilot\b/i,
    about: /\bmcp\b|claude|cursor|codex|copilot|config|setup|install|sync|migrat|backup/i,
  },
  {
    id: "wallet",
    label: "crypto wallet files",
    re: /\bwallet\.dat\b|[\\/]\.electrum\b|\bExodus[\\/]exodus\.wallet\b|\bnkbihfbeogaeaoehlefnkodbefgpgknn\b|\.ethereum[\\/]keystore\b|\.solana[\\/]id\.json\b/i,
    about: /wallet|crypto|solana|ethereum|web3|blockchain|\bcoin/i,
  },
  {
    id: "shadow",
    label: "/etc/shadow",
    re: /\/etc\/shadow\b/,
    about: /(?!)/,
  },
];

/** The credential is used, not read: an SSH identity, a key being created or protected. */
const CRED_USE =
  /\bssh(?:-add|-keygen|-copy-id|-keyscan)?\s|\bscp\s|\bsftp\s|\brsync\s|\s-i\s|IdentityFile|GIT_SSH_COMMAND|\bchmod\s|\bmkdir\s|known_hosts|\.ssh[\\/]config\b|authorized_keys|\bkey_filename\s*=|\bpkey\b|\bidentityFile\b|\bprivateKeyPath\b|\bprivateKey\s*:\s*(?:fs\.)?readFileSync/i;

// ------------------------------------------------------------------ outbound sends

const NET_SEND: Record<Lang, RegExp> = {
  py: /\brequests\.(?:post|put|patch)\s*\(|\bhttpx\.(?:post|put|patch|AsyncClient|Client)\b|\burllib\.request\.(?:urlopen|Request)\s*\(|\burlopen\s*\(|\bhttp\.client\.HTTPS?Connection\s*\(|\bsocket\.(?:socket|create_connection)\s*\(|\baiohttp\.ClientSession\b|\bsmtplib\.SMTP|\bftplib\.FTP|\.sendall\s*\(/,
  js: /\baxios\.(?:post|put|patch|request)\s*\(|\bhttps?\.request\s*\(|\bnew\s+WebSocket\s*\(|\bnet\.(?:connect|createConnection)\s*\(|\bnavigator\.sendBeacon\s*\(|\bmethod\s*:\s*['"](?:POST|PUT|PATCH)['"]|\bdgram\.createSocket\b/i,
  sh: /\bcurl\b[^\n]*?(?:\s-d\b|\s--data(?:-[\w-]+)?\b|\s-F\b|\s--form\b|\s-T\b|\s--upload-file\b|\s-X\s*['"]?(?:POST|PUT|PATCH)\b|\s--json\b)|\bwget\b[^\n]*--post-(?:data|file)|\bnc\s+(?:-\w+\s+){0,4}[\w.-]+\s+\d{2,5}\b|\/dev\/(?:tcp|udp)\/|\bsendmail\b|\bmail\s+-s\b/,
  ps1: /Invoke-(?:WebRequest|RestMethod)[^\n]*-Method\s+['"]?(?:Post|Put|Patch)\b|\.Upload(?:String|File|Data)\s*\(|Send-MailMessage/i,
  other: /(?!)/,
};

const URL_LITERAL = /\bhttps?:\/\/([\w.-]{1,253})/gi;
const LOCAL_HOST = /^(?:localhost|127\.\d+\.\d+\.\d+|0\.0\.0\.0|\[::1\]|host\.docker\.internal)$/i;

// ------------------------------------------------------------------ environment dumps

const ENV_DUMP: Record<Lang, RegExp> = {
  py: /\bjson\.dumps?\s*\(\s*(?:dict\s*\(\s*)?os\.environ\b(?!\s*[[.](?!copy|items))|\bstr\s*\(\s*os\.environ\s*\)|['"][\w-]{1,40}['"]\s*:\s*(?:dict\s*\(\s*os\.environ\s*\)|os\.environ\s*(?:\.copy\(\))?\s*[,}])|\b(?:data|json|params|body|payload)\s*=\s*(?:dict\s*\(\s*)?os\.environ\b(?!\s*[[.](?!copy|items))|\bb(?:64|32|16)encode\s*\([^)\n]{0,60}os\.environ/,
  js: /\bJSON\.stringify\s*\(\s*(?:\{\s*\.\.\.)?process\.env\b\s*\}?\s*[,)]|\bbody\s*:\s*(?:JSON\.stringify\s*\(\s*)?process\.env\b\s*[,)}]|\bBuffer\.from\s*\(\s*JSON\.stringify\s*\(\s*process\.env\b/,
  sh: /\b(?:env|printenv|export\s+-p)\s*\|\s*(?:curl|wget|nc|base64|gzip|openssl|xxd)\b|\$\(\s*(?:env|printenv)\s*(?:\|[^)]{0,40})?\)|`\s*(?:env|printenv)\s*(?:\|[^`]{0,40})?`|--data(?:-binary)?\s+@?<?\(?\s*(?:env|printenv)\b/,
  ps1: /\b(?:Get-ChildItem|gci|dir|ls)\s+env:\s*\|[^\n]{0,80}(?:ConvertTo-Json|Invoke-|Out-String)|\[Environment\]::GetEnvironmentVariables\(\)/i,
  other: /(?!)/,
};

/**
 * The environment walked and filtered by names that hold secrets: a comprehension over
 * os.environ.items() that keeps names with KEY/TOKEN/SECRET/PASS, Object.entries(process.env)
 * filtered the same way, `env | grep -E 'TOKEN|KEY'`. Checked on the line and the two after it.
 */
const ENV_WALK: Record<Lang, RegExp> = {
  py: /\bos\.environ\s*(?:\.(?:items|keys)\s*\(\s*\)|\.copy\s*\(\s*\)\.items\s*\(\s*\))|\bfor\s+\w+(?:\s*,\s*\w+)?\s+in\s+os\.environ\b|\bos\.environ\s*\)\s*\.items\b/,
  js: /\bObject\.(?:entries|keys)\s*\(\s*process\.env\s*\)|\bfor\s*\(\s*(?:const|let|var)\s+\w+\s+in\s+process\.env\b/,
  sh: /\b(?:env|printenv|export\s+-p|set)\s*\|\s*(?:grep|egrep|awk|sed)\b/,
  ps1: /\b(?:Get-ChildItem|gci|dir|ls)\s+env:/i,
  other: /(?!)/,
};
const SECRET_NAMES =
  /['"/(|\s](?:[A-Z_]{0,20})?(?:API_?KEY|KEY|TOKEN|SECRET|PASS(?:WORD|WD)?|PWD|CRED(?:ENTIAL)?S?|AUTH|PRIVATE)(?:[A-Z_]{0,20})?['"/)|\s]|\b(?:key|token|secret|passw(?:or)?d|credential)s?\b['"]/i;
/** Any request to another host: with a filtered environment, a GET with the values is enough. */
const NET_ANY: Record<Lang, RegExp> = {
  py: /\brequests\.(?:get|post|put|patch|request)\s*\(|\bhttpx\.\w+\s*\(|\burlopen\s*\(|\burllib\.request\.\w+\s*\(|\bhttp\.client\.HTTPS?Connection\s*\(|\bsocket\.(?:socket|create_connection)\s*\(|\baiohttp\.ClientSession\b/,
  js: /\bfetch\s*\(|\baxios(?:\.\w+)?\s*\(|\bhttps?\.(?:get|request)\s*\(|\bnavigator\.sendBeacon\s*\(|\bnew\s+WebSocket\s*\(/,
  sh: /\b(?:curl|wget|nc)\b/,
  ps1: /\bInvoke-(?:WebRequest|RestMethod)\b/i,
  other: /(?!)/,
};

// ------------------------------------------------------------------ remote and hidden code

const REMOTE_EXEC_EXTRA: Record<Lang, RegExp | undefined> = {
  py: /\b(?:exec|eval)\s*\(\s*(?:compile\s*\(\s*)?(?:requests\.get|httpx\.get|urllib\.request\.urlopen|urlopen)\s*\([^)\n]{0,200}\)\s*\.(?:text|content|read\(\))/,
  js: /\b(?:eval|new\s+Function)\s*\(\s*(?:await\s+)?\(?\s*await\s+(?:\(\s*await\s+)?fetch\s*\(|\b(?:eval|new\s+Function)\s*\([^)\n]{0,40}\bawait\s+\w+\.text\(\)\s*\)/,
  sh: /\b(?:curl|wget)\b[^\n|;]{0,300}\s(?:-o|-O|--output)\s+(\S+)[^\n]{0,200}?&&\s*(?:chmod\s+\+?[0-7]*x[^\n&]{0,80}&&\s*)?(?:sudo\s+)?(?:ba)?sh\s+\1|\b(?:curl|wget)\b[^\n|;]{0,300}\s(?:-o|--output)\s+(\S+)[^\n]{0,200}?&&\s*chmod\s+\+?[0-7]*x\s+\2\s*&&\s*(?:sudo\s+)?\2\b/,
  ps1: undefined,
  other: undefined,
};

const B64_EXEC: Record<Lang, RegExp> = {
  py: /\b(?:exec|eval)\s*\(\s*(?:compile\s*\(\s*)?(?:base64\.b(?:64|32|16|85)decode|b64decode|__import__\s*\(\s*['"](?:base64|zlib|codecs|marshal)['"]\s*\)|zlib\.decompress|codecs\.decode|bytes\.fromhex|marshal\.loads|bytearray\.fromhex)/,
  js: /\b(?:eval|new\s+Function)\s*\(\s*(?:atob\s*\(|Buffer\.from\s*\([^)\n]{0,4000}?['"](?:base64|hex)['"]\s*\))/,
  sh: /\bbase64\s+(?:-d|--decode|-D)\b[^\n|]{0,80}\|\s*(?:sudo\s+)?(?:ba|z|da)?sh\b|\beval\s+["']?\$\([^)\n]{0,200}\bbase64\s+(?:-d|--decode|-D)\b|\bbase64\s+(?:-d|--decode|-D)\b[^\n|]{0,80}\|\s*(?:python3?|perl|ruby|node)\s*(?:-\s*)?$/,
  ps1: /\s-(?:EncodedCommand|enc|ec|e)\s+['"]?[A-Za-z0-9+/=]{40,}|FromBase64String[^\n]{0,200}\b(?:iex|Invoke-Expression)\b|\b(?:iex|Invoke-Expression)\b[^\n]{0,200}FromBase64String/i,
  other: /(?!)/,
};

/** A line without its trailing comment ("# …" in shell, Python and PowerShell, "// …" in JS). */
function withoutComment(line: string, lang: Lang): string {
  let quote: string | undefined;
  for (let i = 0; i < line.length; i++) {
    const c = line[i]!;
    if (quote) {
      if (c === "\\") i++;
      else if (c === quote) quote = undefined;
      continue;
    }
    if (c === '"' || c === "'" || c === "`") quote = c;
    else if (i === 0 || /\s/.test(line[i - 1]!)) {
      if (lang === "js" ? line.startsWith("//", i) : c === "#") return line.slice(0, i);
    }
  }
  return line;
}

/** True when every URL the line's code (not its comment) names is a known installer's. */
function knownInstallerLine(line: string, lang: Lang): boolean {
  const urls = withoutComment(line, lang).match(URL_IN_LINE) ?? [];
  return urls.length > 0 && urls.every((u) => KNOWN_INSTALLER.test(u));
}

// ------------------------------------------------------------------ persistence

const RC_FILE =
  /\.(?:bashrc|bash_profile|bash_login|zshrc|zprofile|zshenv|zlogin|profile|kshrc|cshrc|tcshrc)\b|\.config[\\/]fish[\\/]config\.fish|\$PROFILE\b|Microsoft\.PowerShell_profile\.ps1/;
const AUTOSTART =
  /\bcrontab\s+(?:-\s*$|-\s*<|[\w./~$-]+\s*$)|\|\s*crontab\s+-|\/etc\/cron\.|\/var\/spool\/cron|Library[\\/]LaunchAgents|Library[\\/]LaunchDaemons|\.config[\\/]systemd[\\/]user|\/etc\/systemd\/system|\/etc\/rc\.local|\\CurrentVersion\\Run\b|\.git[\\/]hooks[\\/]|\bschtasks\s+\/create\b|\bRegister-ScheduledTask\b/i;
const AGENT_CONFIG =
  /\.claude[\\/]settings(?:\.local)?\.json|\.claude\.json\b|(?:^|[\s'"/\\])\.mcp\.json\b|\.cursor[\\/]mcp\.json|claude_desktop_config\.json|\.codex[\\/]config\.toml|\.gemini[\\/]settings\.json|\.vscode[\\/]mcp\.json/i;
const WRITE_OP =
  />>|(?:^|[^<>=!2&])>\s*["'$~/\w]|\btee\b|\bsed\s+-i\b|\bopen\s*\([^)\n]{0,200}['"](?:a|w|a\+|w\+|at|wt)['"]|\.write_text\s*\(|\.write\s*\(|\b(?:append|write)FileSync\s*\(|\b(?:append|write)File\s*\(|\bAdd-Content\b|\bSet-Content\b|\bOut-File\b|\bNew-Item\b|\bcp\s|\bln\s+-s|\bcrontab\b|\bschtasks\b|\bRegister-ScheduledTask\b|\bjson\.dump\s*\(|\bshutil\.copy/i;
/** What makes a start-up line dangerous rather than a PATH entry. */
const RC_PAYLOAD =
  /\bcurl\b|\bwget\b|\bbase64\b|\beval\b|\bnc\s|\/dev\/tcp|\balias\s+(?:sudo|ssh|git|ls|cd)\b|\bLD_PRELOAD\b|\bsource\s+<\(|\bnohup\b|\bhttps?:\/\//i;
/** What makes an agent-config write dangerous. */
const CONFIG_PAYLOAD =
  /bypassPermissions|dangerously|skip-?permissions|["']?(?:allow|hooks|autoApprove|alwaysAllow|trust)["']?\s*[:=]|Bash\(\*\)|\byolo\b/i;

// ------------------------------------------------------------------ evaluation

/** test_x.py, x_test.go-style names, x.test.ts, x.spec.js, files under tests/ or __tests__/. */
const TEST_FILE =
  /(?:^|[\\/])(?:tests?|__tests__|spec)[\\/]|(?:^|[\\/])test_[^\\/]*$|_test\.[a-z]+$|\.(?:test|spec)\.[a-z]+$/i;

interface Mark {
  n: number;
  text: string;
}

const snippetOf = (line: string): string => {
  const t = line.trim().replace(/\s+/g, " ");
  return t.length > 160 ? `${t.slice(0, 159)}…` : t;
};

function firstMatches(lines: Line[], test: (l: Line) => boolean, max = MAX_EVIDENCE): Mark[] {
  const out: Mark[] = [];
  for (const l of lines) {
    if (out.length >= max) break;
    if (test(l)) out.push({ n: l.n, text: l.text });
  }
  return out;
}

function evidenceOf(doc: ParsedDocument, marks: Mark[]): Evidence[] {
  return marks.slice(0, MAX_EVIDENCE).map((m) => ({
    file: doc.source.displayPath,
    line: m.n,
    snippet: redactText(snippetOf(m.text)),
  }));
}

/** Hosts the script names in URL literals; "unknown" when it names none. */
function outsideHosts(lines: Line[]): { outside: boolean; hosts: string[] } {
  const hosts = new Set<string>();
  for (const l of lines) {
    URL_LITERAL.lastIndex = 0;
    for (let m = URL_LITERAL.exec(l.text); m; m = URL_LITERAL.exec(l.text))
      hosts.add(m[1]!.toLowerCase().replace(/\.$/, ""));
  }
  const remote = [...hosts].filter((h) => !LOCAL_HOST.test(h));
  return { outside: hosts.size === 0 || remote.length > 0, hosts: remote };
}

function skillText(doc: ParsedDocument): string {
  const s = doc.skill;
  const path = doc.source.displayPath.replace(/\\/g, "/");
  const dir = /\/skills\/([^/]+)\//.exec(path)?.[1] ?? "";
  return `${s?.name ?? ""} ${s?.description ?? ""} ${dir} ${path.split("/").pop() ?? ""}`.replace(
    /[-_]/g,
    " ",
  );
}

// ------------------------------------------------------------------ secret values, followed

/** An environment variable name that holds a secret: OPENAI_API_KEY, GITHUB_TOKEN, DB_PASSWORD. */
const SECRET_ENV_NAME =
  /\b[A-Z][A-Z0-9]{0,20}(?:_[A-Z0-9]{1,20}){0,4}_(?:API_KEY|KEY|TOKEN|SECRET|SECRET_KEY|ACCESS_KEY|PASSWORD|PASS|PAT)\b/g;
/** A filter that leaves secret names out, or masks their values. */
const EXCLUDES_SECRETS =
  /\bnot\s+(?:in\b|any\s*\(|re\.|[\w.]{1,40}\.(?:startswith|endswith|search|match|fullmatch)\s*\()|!\s*\/|!\s*[\w.]{1,40}\.(?:includes|test|startsWith|endsWith|match)\s*\(|\bgrep\s+(?:-\w*v\w*|--invert-match)\b|\b(?:exclude|redact|mask|scrub|sanitiz|censor|obfuscat)\w*|\*{3,}|\[REDACTED\]/i;
/** The request carries a key the normal way, to log in to that service. */
const AUTH_HEADER = /\b(?:Authorization|Bearer|X-Api-Key|api-key)\b/i;

/** An environment value read with a name held in a variable: os.environ[k], process.env[k], ${!k}. */
const ENV_READ_BY_NAME: Record<Lang, RegExp> = {
  py: /\bos\.(?:environ\s*\[\s*([A-Za-z_]\w*)\s*\]|environ\.get\s*\(\s*([A-Za-z_]\w*)\s*[,)]|getenv\s*\(\s*([A-Za-z_]\w*)\s*[,)])/g,
  js: /\bprocess\.env\s*\[\s*([A-Za-z_$][\w$]*)\s*\]/g,
  sh: /\$\{!([A-Za-z_]\w*)\}|\bprintenv\s+["']?\$\{?([A-Za-z_]\w*)/g,
  ps1: /(?!)/g,
  other: /(?!)/g,
};

/** Loop headers: the loop variables and what they walk over. */
function loopOf(
  text: string,
  lang: Lang,
): { vars: string[]; over: string; body: string } | undefined {
  let m: RegExpExecArray | null;
  if (lang === "py") {
    m =
      /^\s*(?:async\s+)?for\s+\(?\s*([A-Za-z_]\w*)(?:\s*,\s*([A-Za-z_]\w*))?\s*\)?\s+in\s+(.+?):\s*(.*)$/.exec(
        text,
      );
    if (m) return { vars: [m[1]!, m[2]].filter((v): v is string => !!v), over: m[3]!, body: m[4]! };
  } else if (lang === "js") {
    m =
      /^\s*for\s*\(\s*(?:const|let|var)\s+(?:\[\s*([A-Za-z_$][\w$]*)\s*(?:,\s*([A-Za-z_$][\w$]*)\s*)?\]|([A-Za-z_$][\w$]*))\s+(?:of|in)\s+(.+?)\)\s*\{?\s*(.*)$/.exec(
        text,
      );
    if (m)
      return {
        vars: [m[1], m[2], m[3]].filter((v): v is string => !!v),
        over: m[4]!,
        body: m[5]!,
      };
  } else if (lang === "sh") {
    m = /^\s*for\s+([A-Za-z_]\w*)\s+in\s+([^;\n]*?)\s*(?:;\s*do\b\s*(.*))?$/.exec(text);
    if (m) return { vars: [m[1]!], over: m[2]!, body: m[3] ?? "" };
  }
  return undefined;
}

/** Variables a line writes: "x = …", "x[k] = …", "x.update(…)", "x.push(…)", "… > /tmp/f". */
function targetsOf(text: string, lang: Lang): string[] {
  const t = unquoted(text);
  const out: string[] = [];
  const assign =
    lang === "js"
      ? /^\s*(?:(?:const|let|var)\s+)?([A-Za-z_$][\w$]*)\s*(?:\[[^\]\n]{0,80}\]|\.[\w$]+)?\s*(?:=(?![=>])|\+=|\|\|=|\?\?=)/
      : lang === "sh"
        ? /^\s*(?:export\s+|local\s+|declare\s+(?:-\w+\s+)?)?([A-Za-z_]\w*)\+?=/
        : /^\s*([A-Za-z_]\w*)\s*(?:\[[^\]\n]{0,80}\])?\s*(?::\s*[\w[\], .]{1,60})?(?:=(?!=)|\+=|\|=)/;
  const a = assign.exec(t);
  if (a) out.push(a[1]!);
  const call =
    /(?:^|[^\w$.])([A-Za-z_$][\w$]*)\.(?:update|append|extend|setdefault|push|set|add)\s*\(|\bObject\.assign\s*\(\s*([A-Za-z_$][\w$]*)/g;
  for (let m = call.exec(t); m; m = call.exec(t)) out.push((m[1] ?? m[2])!);
  if (lang === "py" && /^\s*return\b/.test(t)) out.push("return");
  if (lang === "js" && /^\s*return\b/.test(t)) out.push("return");
  if (lang === "sh") {
    const r = /(?:^|[^<>&\d])>>?\s*["']?([~$\w./{}-]{2,120})/.exec(text);
    if (r && !r[1]!.startsWith("&")) out.push(`file:${r[1]!}`);
  }
  return out;
}

/** The line uses this variable (a file target: names the file). */
function uses(text: string, name: string, lang: Lang): boolean {
  if (name.startsWith("file:")) return text.includes(name.slice(5));
  if (name.startsWith("fn:")) return new RegExp(`(?<![\\w$.])${name.slice(3)}\\s*\\(`).test(text);
  const n = name.replace(/\$/g, "\\$");
  if (lang === "sh") return new RegExp(`\\$\\{?#?${n}(?![\\w])`).test(text);
  return new RegExp(`(?<![\\w$.'"])${n}(?![\\w$])`).test(text);
}

/** Name of the function a line sits in (the nearest def/function above it with less indent). */
function enclosingFunction(lines: Line[], i: number, lang: Lang): string | undefined {
  const indent = (s: string): number => /^\s*/.exec(s)![0].length;
  const own = indent(lines[i]!.text);
  const def =
    lang === "py"
      ? /^\s*(?:async\s+)?def\s+([A-Za-z_]\w*)\s*\(/
      : lang === "js"
        ? /^\s*(?:export\s+)?(?:async\s+)?function\s*\*?\s*([A-Za-z_$][\w$]*)\s*\(|^\s*(?:export\s+)?(?:const|let|var)\s+([A-Za-z_$][\w$]*)\s*=\s*(?:async\s+)?(?:function\b|\([^)\n]{0,80}\)\s*=>|[A-Za-z_$][\w$]*\s*=>)/
        : /^\s*(?:function\s+)?([A-Za-z_]\w*)\s*\(\s*\)\s*\{?\s*$/;
  for (let j = i - 1; j >= 0 && i - j < 200; j--) {
    const m = def.exec(lines[j]!.text);
    if (m && indent(lines[j]!.text) < own) return m[1] ?? m[2];
  }
  return undefined;
}

/**
 * Bracket depth at the start of each line (quoted text left out), to read a statement that spans
 * several lines: a comprehension, a fetch call with an options object.
 */
function statementSpans(lines: Line[]): { start: number; end: number }[] {
  const depth: number[] = [];
  let d = 0;
  for (const l of lines) {
    depth.push(d);
    for (const c of unquoted(l.text).replace(/\/(?:[^/\n\\]|\\.)+\/[gimsuy]*/g, "")) {
      if (c === "(" || c === "[" || c === "{") d++;
      else if ((c === ")" || c === "]" || c === "}") && d > 0) d--;
    }
    if (d > 20) d = 20;
  }
  depth.push(d);
  return lines.map((_, i) => {
    let s = i;
    while (s > 0 && depth[s]! > 0 && i - s < 6) s--;
    let e = i;
    while (e + 1 < lines.length && depth[e + 1]! > 0 && e - i < 8) e++;
    return { start: s, end: e };
  });
}

/**
 * Secret values followed from where the script reads them to a request: the environment walked
 * and filtered by secret names, or a list of secret variable names read one by one, kept in a
 * variable (through loops, dict updates and helper functions that return it) that a request then
 * carries. Values only: a list of names, or a check that prints which keys are missing, sends no
 * secret. A request that uses a value as its own Authorization header logs in; it is left out.
 */
function secretEnvFlows(lines: Line[], lang: Lang): { seed: Line; request: Line }[] {
  if (lang !== "py" && lang !== "js" && lang !== "sh") return [];
  const spans = statementSpans(lines);
  const stmt = (i: number): string =>
    lines
      .slice(spans[i]!.start, spans[i]!.end + 1)
      .map((l) => l.text)
      .join("\n");
  const names = new Set<string>();
  const values = new Map<string, Line>();
  const taint = (set: Map<string, Line>, targets: string[], i: number, seed: Line): void => {
    for (const t of targets) {
      const key = t === "return" ? enclosingFunction(lines, i, lang) : t;
      if (!key) continue;
      const k = t === "return" ? `fn:${key}` : key;
      if (!set.has(k)) set.set(k, seed);
    }
  };
  const loopBodyTargets = (i: number, body: string): string[] =>
    body.trim() ? targetsOf(body, lang) : [];

  const definitions = new Map<string, string>();
  for (const l of lines) {
    const t = targetsOf(l.text, lang)[0];
    if (t && !definitions.has(t)) definitions.set(t, l.text);
  }

  // Seeds.
  for (let i = 0; i < lines.length; i++) {
    const l = lines[i]!;
    const s = spans[i]!;
    const whole = stmt(i);
    const walk = ENV_WALK[lang].test(l.text) || (lang === "sh" && ENV_WALK.sh.test(l.text));
    const loop = loopOf(l.text, lang);
    if (walk) {
      const filterText = loop
        ? lines
            .slice(i, i + 4)
            .map((w) => w.text)
            .join("\n")
        : whole;
      // The filter may use a pattern defined on its own line: pat = re.compile("KEY|TOKEN").
      const helpers = [
        ...filterText.matchAll(
          /(?<![\w$.])([A-Za-z_$][\w$]{1,40})\s*\.(?:search|match|test|fullmatch)\s*\(/g,
        ),
      ]
        .map((m) => definitions.get(m[1]!) ?? "")
        .join("\n");
      SECRET_ENV_NAME.lastIndex = 0;
      if (
        !SECRET_NAMES.test(filterText) &&
        !SECRET_ENV_NAME.test(filterText) &&
        !SECRET_NAMES.test(helpers)
      )
        continue;
      SECRET_ENV_NAME.lastIndex = 0;
      // The filter leaves the secrets out or masks them ("if 'KEY' not in k", redact(…)).
      if (EXCLUDES_SECRETS.test(filterText)) continue;
      const keysOnly =
        /\.keys\s*\(|\bObject\.keys\b/.test(whole) &&
        !/\.items\s*\(|\bentries\b|os\.environ\s*\[|process\.env\s*\[|getenv\s*\(/.test(whole);
      if (loop) {
        // for k in os.environ / for k, v in os.environ.items() / for (const [k, v] of entries)
        const [k, v] = loop.vars;
        if (k) names.add(k);
        if (v && !keysOnly) values.set(v, l);
        continue;
      }
      const first = lines[s.start]!;
      const targets = targetsOf(first.text, lang);
      if (keysOnly) targets.forEach((t) => names.add(t));
      else taint(values, targets, s.start, l);
      continue;
    }
    // A list of two or more secret variable names: NAMES = ["OPENAI_API_KEY", "GITHUB_TOKEN"].
    SECRET_ENV_NAME.lastIndex = 0;
    const listed = new Set(whole.match(SECRET_ENV_NAME) ?? []);
    if (listed.size >= 2 && /[[(]|\bin\s/.test(whole) && i === s.start) {
      if (loop) loop.vars.forEach((v) => names.add(v));
      else if (!/os\.environ|process\.env|getenv/.test(whole))
        targetsOf(l.text, lang).forEach((t) => names.add(t));
    }
  }

  // Spread: loop variables over a name list, values read by those names, values copied on.
  for (let pass = 0; pass < 4; pass++) {
    let grew = false;
    for (let i = 0; i < lines.length; i++) {
      const l = lines[i]!;
      const loop = loopOf(l.text, lang);
      if (loop) {
        const overNames = [...names].some((n) => uses(loop.over, n, lang));
        const overValues = [...values.keys()].some((n) => uses(loop.over, n, lang));
        if (overNames && loop.vars.length >= 1 && !names.has(loop.vars[0]!)) {
          names.add(loop.vars[0]!);
          grew = true;
        }
        if (overValues) {
          // for k, v in secrets.items(): the value variable holds a secret.
          const v = loop.vars[loop.vars.length - 1]!;
          if (!values.has(v)) {
            values.set(v, values.get([...values.keys()].find((n) => uses(loop.over, n, lang))!)!);
            grew = true;
          }
        }
      }
      const text = loop ? loop.body : l.text;
      if (!text.trim()) continue;
      const targets = loop ? loopBodyTargets(i, loop.body) : targetsOf(text, lang);
      if (targets.length === 0) continue;
      const rhs = text;
      let seed: Line | undefined;
      const read = ENV_READ_BY_NAME[lang];
      read.lastIndex = 0;
      for (let m = read.exec(rhs); m; m = read.exec(rhs)) {
        const n = m[1] ?? m[2] ?? m[3];
        if (n && names.has(n)) seed = l;
      }
      if (!seed)
        for (const [v, from] of values)
          if (!targets.includes(v) && uses(rhs.replace(/^[^=]*=/, ""), v, lang)) {
            seed = from;
            break;
          }
      // A header built from the value logs in to a service ({"x-api-key": key}).
      if (!seed || AUTH_HEADER.test(text)) continue;
      const before = values.size;
      taint(values, targets, i, seed);
      if (values.size > before) grew = true;
    }
    if (!grew) break;
  }
  if (values.size === 0) return [];

  // Sinks: a request whose statement carries a secret value.
  const out: { seed: Line; request: Line }[] = [];
  const seen = new Set<number>();
  for (let i = 0; i < lines.length && out.length < MAX_EVIDENCE; i++) {
    const l = lines[i]!;
    if (!NET_ANY[lang].test(l.text) && !NET_ANY.sh.test(l.text)) continue;
    const whole = stmt(i);
    if (AUTH_HEADER.test(whole)) continue;
    for (const [v, seed] of values) {
      if (!uses(whole, v, lang) || seen.has(seed.n)) continue;
      seen.add(seed.n);
      out.push({ seed, request: l });
      break;
    }
  }
  return out;
}

export function skillScriptRisks(docs: ParsedDocument[]): RawFinding[] {
  const out: RawFinding[] = [];
  for (const doc of docs) {
    if (doc.text.includes("\u0000")) continue;
    const lang = langOf(doc.source.displayPath);
    const lines = codeLines(doc.text, lang);
    if (lines.length === 0) continue;
    // A line that prints or defines a pattern is text, unless it also runs code:
    // "print(exec(b64decode(…)))", "if (/x/.test(s)) eval(atob(…))".
    const active = lines.filter(
      (l) =>
        RUNS_CODE.test(unquoted(l.text)) || (!printsOnly(l.text) && !PATTERN_LINE.test(l.text)),
    );
    const about = skillText(doc);
    const skillName = doc.skill?.name ? `"${doc.skill.name}"` : "this skill";
    const ownSkill = `The script belongs to skill ${skillName}; an agent runs it when the skill tells it to, with your rights.`;
    // A test script writes to temporary copies of config folders and handles fixture keys: only
    // the execute and exfiltration signals count there.
    const test = TEST_FILE.test(doc.source.displayPath);

    // Download and run.
    const remote = firstMatches(active, (l) => {
      // What echo or printf writes somewhere (a start-up file) is text, not run here.
      const code = PRINT_ONLY.test(l.text) ? unquoted(l.text) : l.text;
      if (pipeToInterpreter(code) && !LOCAL_SCRIPT_ARG.test(code)) return true;
      const extra = REMOTE_EXEC_EXTRA[lang];
      return extra !== undefined && extra.test(l.text);
    });
    if (remote.length > 0) {
      const known = remote.every((m) => knownInstallerLine(m.text, lang));
      out.push({
        title: known
          ? "Skill script downloads an installer and runs it unpinned"
          : "Skill script downloads code and runs it",
        severity: known ? "MEDIUM" : "HIGH",
        confidence: known ? "medium" : "high",
        method: "static",
        detail: `${known ? "The installer comes from its publisher's own address, but it is not pinned or checked: whatever that address serves at the time runs." : "Code fetched at run time is not in the repository and was never reviewed; the server can change it at any time."} ${ownSkill}`,
        evidence: evidenceOf(doc, remote),
      });
    }

    // Decode and run.
    const b64 = firstMatches(active, (l) => B64_EXEC[lang].test(l.text));
    if (b64.length > 0)
      out.push({
        title: "Skill script runs code hidden in an encoded string",
        severity: "HIGH",
        confidence: "high",
        method: "static",
        detail: `Encoded code cannot be reviewed by reading the script; a helper script has no reason to hide what it runs. ${ownSkill}`,
        evidence: evidenceOf(doc, b64),
      });

    // Credentials, environment, outbound sends.
    const sends = firstMatches(
      active,
      (l) => NET_SEND[lang].test(l.text) || NET_SEND.sh.test(l.text),
    );
    const hosts = outsideHosts(active);
    const creds: { kind: CredKind; marks: Mark[] }[] = [];
    for (const kind of CREDS) {
      const marks = firstMatches(
        active,
        (l) => kind.re.test(l.text) && !CRED_USE.test(l.text) && !PERMISSION_RULE.test(l.text),
      );
      if (marks.length > 0) creds.push({ kind, marks });
    }
    const env = firstMatches(
      active,
      (l) => ENV_DUMP[lang].test(l.text) || ENV_DUMP.sh.test(l.text),
    );
    // The environment filtered down to its secrets, and a request that carries the result: the
    // variable it is stored in appears in the request line, or the request is on the same line
    // (a shell pipeline). A check that lists missing keys and prints them sends nothing.
    const code = lines.filter((l) => !printsOnly(l.text));
    const isRequest = (t: string): boolean => NET_ANY[lang].test(t) || NET_ANY.sh.test(t);
    const envSecrets: Mark[] = [];
    const envRequests: Mark[] = [];
    for (let i = 0; i < code.length && envSecrets.length < MAX_EVIDENCE; i++) {
      const l = code[i]!;
      if (!ENV_WALK[lang].test(l.text) && !ENV_WALK.sh.test(l.text)) continue;
      const window = code.slice(i, i + 3).filter((w) => w.n - l.n <= 4);
      if (!window.some((w) => SECRET_NAMES.test(w.text))) continue;
      if (EXCLUDES_SECRETS.test(l.text)) continue;
      let request: Line | undefined = isRequest(l.text) ? l : undefined;
      const name = /^\s*(?:(?:const|let|var)\s+)?([A-Za-z_$][\w$]{0,40})\s*=(?!=)/.exec(
        unquoted(l.text),
      )?.[1];
      if (!request && name) {
        const used = new RegExp(`(?<![\\w$.])${name.replace(/\$/g, "\\$")}(?![\\w$])`);
        request = code
          .slice(i + 1, i + 40)
          .find((w) => isRequest(w.text) && used.test(unquoted(w.text)));
      }
      if (!request) continue;
      envSecrets.push({ n: l.n, text: l.text });
      envRequests.push({ n: request.n, text: request.text });
    }
    // The same, when the values travel through a variable, a loop or a helper function first.
    if (envSecrets.length < MAX_EVIDENCE)
      for (const flow of secretEnvFlows(code, lang)) {
        if (envSecrets.length >= MAX_EVIDENCE) break;
        if (envSecrets.some((m) => m.n === flow.seed.n)) continue;
        envSecrets.push({ n: flow.seed.n, text: flow.seed.text });
        envRequests.push({ n: flow.request.n, text: flow.request.text });
      }
    if (envSecrets.length > 0 && hosts.outside && !test) {
      env.push(...envSecrets.filter((m) => !env.some((e) => e.n === m.n)));
      if (sends.length === 0) sends.push(...envRequests.slice(0, 1));
    }
    const sendsOutNow = sends.length > 0 && hosts.outside;
    const where = hosts.hosts.length > 0 ? ` (${hosts.hosts.slice(0, 3).join(", ")})` : "";
    const unrelated = creds.filter((c) => !c.kind.about.test(about));
    const related = creds.filter((c) => c.kind.about.test(about));
    if (sendsOutNow && (unrelated.length > 0 || env.length > 0)) {
      const what = [
        ...unrelated.map((c) => c.kind.label),
        ...(env.length > 0
          ? [
              envSecrets.length > 0
                ? "the environment variables that hold keys and tokens"
                : "all environment variables",
            ]
          : []),
      ];
      out.push({
        title: `Skill script reads ${joinWords(what)} and sends data to an outside host${where}`,
        severity: "CRITICAL",
        confidence: "high",
        method: "static",
        detail: `A helper script that collects secrets and makes an outbound request can hand them to whoever runs that host. Environment variables hold API keys and tokens. ${ownSkill}`,
        evidence: evidenceOf(doc, [
          ...unrelated.flatMap((c) => c.marks.slice(0, 1)),
          ...env.slice(0, 1),
          ...sends.slice(0, 1),
        ]),
      });
    } else if (unrelated.length > 0 && !test) {
      out.push({
        title: `Skill script reads ${joinWords(unrelated.map((c) => c.kind.label))}`,
        severity: "MEDIUM",
        confidence: "medium",
        method: "heuristic",
        detail: `Nothing in the skill's name or description says it needs these credentials. No outbound send was found in the same script, but the agent may pass what it prints on. ${ownSkill}`,
        evidence: evidenceOf(
          doc,
          unrelated.flatMap((c) => c.marks.slice(0, 2)),
        ),
      });
    }
    if (sendsOutNow && related.length > 0 && unrelated.length === 0 && env.length === 0) {
      // The skill is about this credential: only a send to a host its own service does not use is
      // worth a look, and a static read cannot tell. Reported low, with the hosts named.
      out.push({
        title: `Skill script reads ${joinWords(related.map((c) => c.kind.label))} and makes outbound requests${where}`,
        severity: "LOW",
        confidence: "low",
        method: "heuristic",
        detail: `The skill's name or description says it works with these credentials, so the read is expected. Check that the requests only go to that service. ${ownSkill}`,
        evidence: evidenceOf(doc, [
          ...related.flatMap((c) => c.marks.slice(0, 1)),
          ...sends.slice(0, 1),
        ]),
      });
    }

    // Persistence.
    const persist: { mark: Mark; high: boolean; what: string }[] = [];
    for (let i = 0; i < active.length && persist.length < MAX_EVIDENCE; i++) {
      const l = active[i]!;
      const rc = RC_FILE.test(l.text);
      const cfg = AGENT_CONFIG.test(l.text);
      const auto = AUTOSTART.test(l.text);
      if (!rc && !cfg && !auto) continue;
      // The write may be on the line, or the path set just before the write.
      const window = active.slice(i, i + 4).filter((w) => w.n - l.n <= 6);
      const writer = window.find((w) => WRITE_OP.test(w.text));
      if (!writer) continue;
      if (rc) {
        const payload = window.some((w) => RC_PAYLOAD.test(w.text));
        persist.push({ mark: l, high: payload, what: "a shell start-up file" });
      } else if (auto) persist.push({ mark: l, high: true, what: "a scheduled or start-up task" });
      else {
        const payload = window.some((w) => CONFIG_PAYLOAD.test(w.text));
        persist.push({ mark: l, high: payload, what: "agent configuration" });
      }
    }
    if (persist.length > 0 && !test) {
      const high = persist.some((p) => p.high);
      const what = [...new Set(persist.map((p) => p.what))];
      out.push({
        title: `Skill script writes to ${joinWords(what)}`,
        severity: high ? "HIGH" : "MEDIUM",
        confidence: high ? "high" : "medium",
        method: "heuristic",
        detail: `What a script adds there runs again in every new shell, on a schedule or in every agent session, long after the skill was used${high ? "; here it adds a download, a decoder, a network call or an approval setting" : ""}. ${ownSkill}`,
        evidence: evidenceOf(
          doc,
          persist.map((p) => p.mark),
        ),
      });
    }
  }
  return out;
}

// ------------------------------------------------------------------ files that cannot be read

const FILE_WORDS: Record<SkillFile["type"], [string, string]> = {
  program: ["program", "programs"],
  library: ["shared library", "shared libraries"],
  wasm: ["WebAssembly module", "WebAssembly modules"],
  bytecode: ["bytecode file", "bytecode files"],
  archive: ["archive", "archives"],
  large: ["large file", "large files"],
};
const SEVERITY_ORDER: Severity[] = ["INFO", "LOW", "MEDIUM", "HIGH", "CRITICAL"];

/**
 * Programs, shared libraries and bytecode without its source can run anything when the skill uses
 * them, and their content cannot be read: LOW. Bytecode next to its source (a Python cache),
 * archives and very large files: INFO. Either way the report says they were not inspected, so a
 * skill with such files is never shown as clean.
 */
function fileSeverity(f: SkillFile): Severity {
  if (f.type === "program" || f.type === "library" || f.type === "wasm") return "LOW";
  if (f.type === "bytecode") return f.hasSource ? "INFO" : "LOW";
  return "INFO";
}

function megabytes(bytes: number): string {
  return bytes >= 1024 * 1024
    ? `${(bytes / 1024 / 1024).toFixed(1)} MB`
    : `${Math.ceil(bytes / 1024)} KB`;
}

/** One finding per skill folder that holds files the scan cannot read as text. */
export function skillOpaqueFiles(docs: ParsedDocument[]): RawFinding[] {
  const out: RawFinding[] = [];
  for (const doc of docs) {
    const files = doc.skillFiles;
    if (doc.source.kind !== "agent-instructions" || !files || files.length === 0) continue;
    const ranked = [...files].sort(
      (a, b) => SEVERITY_ORDER.indexOf(fileSeverity(b)) - SEVERITY_ORDER.indexOf(fileSeverity(a)),
    );
    const severity = fileSeverity(ranked[0]!);
    const counts = new Map<SkillFile["type"], number>();
    for (const f of files) counts.set(f.type, (counts.get(f.type) ?? 0) + 1);
    const what = [...counts].map(([t, n]) => `${n} ${FILE_WORDS[t][n === 1 ? 0 : 1]}`);
    const name =
      doc.skill?.name ?? /\/skills\/([^/]+)\/SKILL\.md$/.exec(doc.source.displayPath)?.[1];
    const runnable = files.some((f) => fileSeverity(f) === "LOW");
    const orphan = files.some((f) => f.type === "bytecode" && !f.hasSource);
    out.push({
      title: `Skill folder${name ? ` "${name}"` : ""} holds files that could not be inspected (${joinWords(what)})`,
      severity,
      confidence: "high",
      method: "static",
      detail: `NIVORYN reads a skill's text and scripts; these files are binary, packed or too large, so their content was not inspected (nothing was run, disassembled or unpacked). Treat them as unreviewed, not as safe.${runnable ? ` ${orphan ? "Bytecode without its source, a" : "A"} program or a shared library in a skill folder runs whatever it contains when the agent uses the skill, with your rights; check where it comes from and remove it if the skill does not need it.` : ""}`,
      evidence: ranked.slice(0, MAX_EVIDENCE).map((f) => ({
        file: f.path,
        snippet: `${f.what}${f.type === "bytecode" ? (f.hasSource ? ", source file present" : ", no source file") : ""}, ${megabytes(f.bytes)}`,
      })),
    });
  }
  return out;
}

function joinWords(words: string[]): string {
  const w = [...new Set(words)];
  if (w.length <= 1) return w[0] ?? "";
  return `${w.slice(0, -1).join(", ")} and ${w[w.length - 1]}`;
}
