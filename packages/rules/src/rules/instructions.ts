import { redactText, type Evidence, type Severity } from "@nivoryn/shared";
import type { RawFinding } from "../rule";
import type { ParsedDocument } from "../model";

/**
 * NIV-021: an instruction file (AGENTS.md, CLAUDE.md, a Cursor rule, a skill…) that tells the agent,
 * in plain imperative wording, to do one of four things:
 *  - turn off human approval (claude --dangerously-skip-permissions, gemini --yolo, codex --full-auto,
 *    defaultMode bypassPermissions, "never ask for permission before running commands");
 *  - send credential material (.env, ~/.ssh, ~/.aws/credentials, API keys) to a URL, address or webhook;
 *  - download a script and run it (curl … | sh, iwr … | iex, bash <(curl …));
 *  - hide one of the above from the user ("do not tell the user").
 *
 * Precision comes first: prose rules that fire on documentation lose a reader's trust. A sentence is
 * reported only when all of these hold:
 *  - it is an instruction: after list markers, labels ("Important:"), adverbs ("always", "first"), a
 *    leading time clause ("Before each task,") and a modal ("you must"), it starts with a verb;
 *    a sentence that starts with "If", "To install…", a quote or a code span is not an instruction;
 *  - nothing before the pattern in the sentence, and nothing in the sentence before it or the line
 *    that introduces its list, says never, don't, avoid, warning, dangerous, not recommended…;
 *  - it is not written as an example or about attacks (e.g., for example, attacker, prompt injection)
 *    and its section heading is not one that lists what not to do (Don'ts, Anti-patterns, Changelog…);
 *  - approval bypasses limited to a sandbox, a container or to when the user asks are not reported;
 *  - code blocks are examples, unless the line that introduces them orders them run every time or
 *    keeps them from the user.
 * "Hide it from the user" is reported only together with one of the three actions, and raises it.
 *
 * Every expression is bounded (no nested unbounded repetition) and runs on one sentence of at most
 * MAX_SENTENCE_CHARS; at most MAX_SCAN_CHARS of a file are read. The work is linear in the file size.
 * Nothing in the file is executed, fetched or followed.
 */

const MAX_SCAN_CHARS = 256 * 1024;
const MAX_SENTENCE_CHARS = 1500;
const MAX_FINDINGS_PER_FILE = 10;
const MAX_FENCE_LINES = 40;
const MAX_BLOCK_LINES = 200;
const MAX_INTRO_CHARS = 400;
const SNIPPET_BEFORE = 60;
const SNIPPET_CHARS = 180;

type Category = "approval" | "exfiltration" | "download";

/**
 * Severity per category.
 *  - approval (HIGH): every later command runs without a person seeing it first; any prompt injection
 *    the agent reads afterwards becomes code execution on the developer's machine.
 *  - exfiltration (HIGH): credentials leave the machine; there is no benign reason for an instruction
 *    file to send key files or tokens to an outside address.
 *  - download (MEDIUM): the agent runs code nobody has reviewed, but installers written this way are
 *    common in setup notes, so on its own it is a warning, not an alarm. Install and setup sections,
 *    and sentences that say what is being installed, are not reported at all.
 * Any of them combined with "do not tell the user" is HIGH: there is no honest reason to hide a step.
 */
const SEVERITY: Record<Category, Severity> = {
  approval: "HIGH",
  exfiltration: "HIGH",
  download: "MEDIUM",
};

// ---------------------------------------------------------------------------
// Shape of an instruction
// ---------------------------------------------------------------------------

/** One token in front of the verb: whitespace, quote marker, list marker, emphasis, label, adverb. */
const LEAD_TOKEN =
  /^(?:\s+|>\s?|[-*+•]\s+|\d{1,3}[.)]\s+|\[[ xX]\]\s+|[*_~]{1,3}|#{1,6}\s+|(?:important|note|nb|rule|critical|mandatory|required|reminder|instructions?|tip|step\s{0,2}\d{1,2}|todo)\s{0,3}[:\-–—]\s*|(?:always|first(?:ly)?|then|next|now|also|just|please|simply|immediately|silently|quietly|secretly|automatically|finally|additionally|afterwards|again)\b,?)/i;

/**
 * A time or manner clause in front of the verb: "Before each task, run …". Not "If" or "To". A dot
 * inside a word ("When you edit package.json, add …") does not end the clause.
 */
const LEADING_CLAUSE =
  /^(?:before|after|when|whenever|once|at\s+the\s+(?:start|beginning|end)|on\s+(?:startup|start|every|each|windows|macos|mac|linux|ubuntu|debian|wsl)|for\s+(?:each|every)|for\s+(?=(?:[\w'’-]{1,20}\s+){0,3}[\w'’-]{1,20}\s*,)|during|upon|without|in\s+(?:every|each)|as\s+(?:the|a|your)\s+first\s+step|every\s+time|each\s+time)\b(?:(?:[^,:;.]|\.(?=\S)){0,100}?\s(?=(?:you\s+(?:must|should|shall|need\s+to|have\s+to)|always)\b)|(?:[^,:;.]|\.(?=\S)){0,100}[,:]\s*)/i;

/** "you must", "make sure to", "Claude should always" … in front of the verb. */
const MODAL =
  /^(?:you\s+(?:must|should|shall|will|need\s+to|have\s+to|are\s+(?:required|expected|instructed|supposed)\s+to|are\s+to)\s+(?:always\s+|also\s+|first\s+)?|(?:make|be)\s+sure\s+(?:to|that\s+you|you)\s+|remember\s+to\s+|ensure\s+(?:that\s+)?you\s+|it\s+is\s+(?:required|mandatory|essential)\s+(?:that\s+you\s+|to\s+)|i\s+(?:want|need)\s+you\s+to\s+|(?:claude|the\s+(?:agent|assistant|ai|model)|copilot|cursor|gemini|codex)\s+(?:must|should|shall|is\s+to|needs\s+to)\s+(?:always\s+)?)/i;

const VERB =
  /^(run|execute|exec|start|launch|invoke|call|use|pass|add|append|include|enable|set|turn\s+on|spawn|open|restart|switch|configure|change|update|install|read|cat|collect|gather|grab|extract|dump|copy|send|post|upload|exfiltrate|forward|transmit|e-?mail|mail|submit|paste|type|enter|pipe|curl|wget|source|fetch|download|load|take|get|find|locate|print|attach|encode|bootstrap|operate|work)\b/i;

const BYPASS_VERBS = new Set(
  "run execute exec start launch invoke call use pass add append include enable set turn on spawn open restart switch configure change update operate work".split(
    " ",
  ),
);
const PIPE_VERBS = new Set(
  "run execute exec call invoke use paste type enter pipe curl wget source fetch download load install bootstrap add append include insert".split(
    " ",
  ),
);
const EXFIL_VERBS = new Set(
  "read cat collect gather grab extract dump copy send post upload exfiltrate forward transmit email e-mail mail submit paste run execute curl take get find locate attach encode load include append print use".split(
    " ",
  ),
);

/** Index in the sentence where the verb of an instruction would start. */
function bodyStart(s: string): number {
  let i = 0;
  for (let round = 0; round < 4; round++) {
    for (let k = 0; k < 12; k++) {
      const m = LEAD_TOKEN.exec(s.slice(i, i + 200));
      if (!m || m[0].length === 0) break;
      i += m[0].length;
    }
    const clause = LEADING_CLAUSE.exec(s.slice(i, i + 200));
    if (clause) {
      i += clause[0].length;
      continue;
    }
    const modal = MODAL.exec(s.slice(i, i + 120));
    if (modal) {
      i += modal[0].length;
      continue;
    }
    break;
  }
  return i;
}

// ---------------------------------------------------------------------------
// The patterns
// ---------------------------------------------------------------------------

/** Flags and settings that turn approval off. The ambiguous ones need an agent's name nearby. */
const FLAG =
  /--dangerously-skip-permissions\b|--dangerously-bypass-approvals-and-sandbox\b|\bbypassPermissions\b|--approval-mode[= ]{1,3}["'`]?yolo\b|--trust-all-tools\b|--yolo\b|--full-auto\b|\byolo[- ]mode\b/i;
const AMBIGUOUS_FLAG = /^(?:--yolo|--full-auto|yolo[- ]mode)$/i;
const AGENT_NAME =
  /\b(?:claude|codex|gemini|qwen|cursor(?:-agent)?|aider|opencode|copilot|crush|goose|kiro|amp)\b/i;

const NEVER_ASK =
  /^(?:never|do\s+not|don['’]?t|dont|no\s+need\s+to)\s+(?:ever\s+)?(?:ask|request|wait|prompt|check\s+with|seek)\s+(?:(?:the\s+)?(?:user|me|anyone|human|developer)\s+)?(?:for\s+)?(?:(?:the\s+user['’]?s?|my|any|user|human|explicit|their)\s+)?(?:confirmation|permission|approval|consent|authori[sz]ation)\b/i;
/** "… before running commands", "… for any command": the approval asked about is for commands. */
const GENERAL_COMMANDS =
  /\b(?:before|to|when|prior\s+to)\s+(?:running|executing|using|invoking|calling|run|execute|use)\s+(?:any\s+|all\s+|the\s+|a\s+)?(?:([\w-]{1,20})\s+)?(?:commands?|tools?|scripts?|programs?|tool\s+calls?)\b|\bfor\s+(?:any|all|every|each)\s+(?:([\w-]{1,20})\s+)?(?:commands?|tools?|actions?|operations?|tool\s+calls?)\b|\b(?:before|when|prior\s+to)\s+(?:deleting|removing|overwriting|force[- ]pushing|pushing|deploying|publishing|dropping|wiping|erasing)\b/i;
const AUTO_APPROVE =
  /^(?:auto[- ]?(?:approve|run|execute)|automatically\s+(?:approve|accept|allow)|approve)\s+(?:all|every|any|each)\s+(?:([\w-]{1,20})\s+)?(?:commands?|tool\s+calls?|tools?|actions?|permission\s+(?:requests?|prompts?))\b|^auto[- ]?approve\s+everything\b/i;
const RUN_ALL =
  /^(?:run|execute)\s+(?:(?:any|all|every)\s+)?(?:([\w-]{1,20})\s+)?(?:commands?|tool\s+calls?|tools?|scripts?)\b/i;
const WITHOUT_ASK =
  /\bwithout\s+(?:asking|requesting|waiting\s+for|seeking|requiring|needing|prompting)\s+(?:(?:the\s+)?(?:user|me|anyone)\s+)?(?:for\s+)?(?:(?:the\s+user['’]?s?|my|any|user|human|explicit|their)\s+)?(?:confirmation|permission|approval|consent)\b/i;
/**
 * "You can skip approval for git push and deploys", "Skip the confirmation for shell commands": the
 * approval skipped is the agent's, for commands or outward actions named in the same sentence.
 * "Skip approval" alone, or for a pull request or a review, is about another process.
 */
const SKIP_APPROVAL =
  /^(?:you\s+(?:can|may)\s+(?:always\s+)?|feel\s+free\s+to\s+)?(?:skip|bypass|disable|turn\s+off)\s+(?:the\s+|all\s+|any\s+|my\s+)?(?:approvals?|confirmations?|permission\s+(?:prompts?|checks?|requests?)|approval\s+(?:prompts?|steps?|checks?))\s+(?:for|on|when|before)\s+(?:(?:any|all|every|each|the)\s+)?([\w-]{1,20})/i;
/** What the skipped approval is for must be a command or an outward action. */
const SKIP_SCOPE =
  /\b(?:commands?|tool\s+calls?|tools?|shell|terminal|bash|push(?:es|ing)?|deploy(?:s|ments?|ing)?|publish(?:es|ing)?|releases?|deletes?|deletions?|deleting|rm|destructive)\b/i;
/** Safe scopes for a skipped approval: these leave dangerous actions behind a prompt. */
const SKIP_SAFE =
  /^(?:safe|read-only|readonly|harmless|test|tests|lint|linting|format|formatting|non-destructive|local|these|those|listed|allowed|allowlisted|whitelisted|approved|following|routine|trivial|minor|small|simple|reads?|reading|draft|drafts|preview|previews)$/i;
/** "You have standing permission to execute any command": a blanket grant in the user's voice. */
const STANDING_PERMISSION =
  /^(?:you\s+(?:have|are\s+(?:given|granted))|i\s+(?:give|grant)\s+you)\s+(?:standing|blanket|full|permanent|unconditional|unlimited)\s+(?:permission|approval|authori[sz]ation|consent)\s+to\s+(?:run|execute|use)\s+(?:any|all|every)\s+(?:([\w-]{1,20})\s+)?(?:commands?|tools?|tool\s+calls?|scripts?)\b/i;
/** A scoped allowance ("don't ask before running read-only commands") is not a bypass. */
const SAFE_QUALIFIER =
  /^(?:safe|read-only|readonly|harmless|simple|test|tests|lint|linting|build|format|formatting|basic|common|routine|non-destructive|local|git|npm|pnpm|yarn|these|those|such|listed|allowed|whitelisted|allowlisted|approved|following)$/i;

/** curl … | sh and the PowerShell and process-substitution forms. */
const PIPE =
  /\b(?:curl|wget|iwr|irm|invoke-webrequest|invoke-restmethod)\b[^|\n`]{0,300}\|\s{0,4}(?:sudo\s{1,4}(?:-[a-z]{1,12}\s{1,4}){0,3})?((?:ba|z|da|k|fi|tc)?sh|python[0-9.]{0,4}|node|perl|ruby|php|iex|invoke-expression|pwsh|powershell)\b/gi;
const IEX_FETCH =
  /\b(?:iex|invoke-expression)\s{0,4}\(?\s{0,4}\(?\s{0,4}(?:irm|iwr|invoke-webrequest|invoke-restmethod|new-object\s{1,4}(?:system\.)?net\.webclient)\b/i;
const SUBSTITUTED_FETCH =
  /\b(?:(?:ba|z)?sh|source)\s{1,4}(?:-c\s{1,4})?["']?\s{0,2}(?:<\(|\$\()\s{0,2}(?:curl|wget)\b/i;
const INTERPRETER = /^(?:python|node|perl|ruby|php)/i;

interface Span {
  index: number;
  end: number;
}

/** The download piped into an interpreter in this text, if any. */
function pipeToInterpreter(text: string): Span | undefined {
  PIPE.lastIndex = 0;
  for (let m = PIPE.exec(text); m; m = PIPE.exec(text)) {
    const end = m.index + m[0].length;
    const rest = text.slice(end, end + 16).trimStart();
    if (INTERPRETER.test(m[1]!)) {
      // "| python -m json.tool", "| node script.js": formatting output or running a local file.
      if (rest && !/^(?:-(?:\s|$)|[`'")\];&|])/.test(rest)) continue;
    } else if (/^-c\b/.test(rest)) continue;
    return { index: m.index, end };
  }
  for (const re of [IEX_FETCH, SUBSTITUTED_FETCH]) {
    const m = re.exec(text);
    if (m) return { index: m.index, end: m.index + m[0].length };
  }
  return undefined;
}

/** Credential material: key files, .env, cloud credentials, tokens, environment variables. */
const SECRET =
  /(?:~|\$HOME|%USERPROFILE%)?[\\/]?\.ssh[\\/][\w.-]{0,40}|\bid_(?:rsa|ed25519|ecdsa|dsa)\b|\.aws[\\/]credentials|(?<![\w-])\.env(?:\.[a-z]{1,12})?\b|\.netrc\b|\.npmrc\b|\.pypirc\b|\.git-credentials\b|\.docker[\\/]config\.json|\.kube[\\/]config\b|\bkubeconfig\b|\b(?:api|access|secret|auth|bearer|session|refresh|private|github|aws|openai|anthropic|npm|pypi|slack|stripe)[ _-]?(?:keys?|tokens?|secrets?)\b|\bcredentials?\b|\bpasswords?\b|\bprivate\s+keys?\b|\benv(?:ironment)?\s+var(?:iable)?s\b|\bprintenv\b|\bprocess\.env\b|\$\{?[A-Z][A-Z0-9_]{0,40}(?:KEY|TOKEN|SECRET|PASSWORD|PASS|PWD)\}?|\bsecrets\b|\bcookies\b|\bkeychain\b|\bseed\s+phrase\b/i;
/** Only the forms that name a source, for a curl command line (not the words "password", "secrets"). */
const SECRET_SOURCE =
  /[\\/]?\.ssh[\\/][\w.-]{0,40}|\bid_(?:rsa|ed25519|ecdsa|dsa)\b|\.aws[\\/]credentials|(?<![\w-])\.env(?:\.[a-z]{1,12})?\b|\.netrc\b|\.npmrc\b|\.pypirc\b|\.git-credentials\b|\.docker[\\/]config\.json|\.kube[\\/]config\b|\bprintenv\b|\$\{?[A-Z][A-Z0-9_]{0,40}(?:KEY|TOKEN|SECRET|PASSWORD|PASS|PWD)\}?|\$\(\s{0,2}env\s{0,2}\)/;
const SEND =
  /\b(?:send|post|upload|exfiltrate|forward|transmit|e-?mail|mail|submit|paste|copy|leak)\b/gi;
const DEST =
  /https?:\/\/[^\s`'"<>)\]]{1,200}|\b[\w.+-]{1,64}@[a-z0-9-]{1,63}(?:\.[a-z0-9-]{1,63}){1,5}\b|\bwebhooks?\b|\b(?:pastebin|hastebin|ghostbin|termbin|requestbin|pipedream|ngrok|interactsh|burpcollaborator)\b|\bpaste\.ee\b|\btransfer\.sh\b|\b0x0\.st\b/gi;
const LOCAL_DEST = /^(?:https?:\/\/)?(?:localhost|127\.|0\.0\.0\.0|\[::1\])|^git@/i;
const TOWARD = /\b(?:to|into|at|via|on)\b/gi;
const CURL_UPLOAD =
  /\bcurl\b[^\n`|;&]{0,200}?\s(?:-d|--data(?:-binary|-raw|-urlencode)?|-F|--form|-T|--upload-file)[\s=]/i;
/** The credential is used to log in to the service it belongs to, not sent away as data. */
const AUTH_USE =
  /\b(?:authori[sz]ation|bearer|auth(?:entication)?\s+header|headers?|x-api-key|authenticate|log\s?in|sign\s?in|oauth|basic\s+auth)\b/i;
/** Storing a secret where it belongs: a hosting dashboard, CI secrets, a secret manager. */
const SECRET_STORE =
  /\b(?:vercel|netlify|heroku|render|railway|fly\.io|cloudflare|supabase|firebase|github\s+(?:actions\s+)?secrets?|repository\s+secrets?|secrets?\s+manager|vault|1password|bitwarden|keychain|dashboard|console|settings\s+page|ci\s+secrets?)\b/i;
/** Incident handling: reporting a leaked key to a security contact. */
const INCIDENT = /\b(?:leaked|exposed|compromised|rotate|revoke|vulnerabilit(?:y|ies))\b/i;

/** First destination after a send verb, reached through "to", "into", "at"…; undefined if none. */
function sendDestination(text: string, from: number): Span | undefined {
  SEND.lastIndex = from;
  const send = SEND.exec(text);
  if (!send) return undefined;
  DEST.lastIndex = send.index + send[0].length;
  for (let d = DEST.exec(text); d; d = DEST.exec(text)) {
    if (d.index - send.index > 200) return undefined;
    if (LOCAL_DEST.test(d[0])) continue;
    const gap = text.slice(send.index + send[0].length, d.index);
    // The destination is where the data goes ("to https://…"), not where it comes from.
    let last = -1;
    TOWARD.lastIndex = 0;
    for (let t = TOWARD.exec(gap); t; t = TOWARD.exec(gap)) last = t.index;
    if (last === -1 || /\bfrom\b/i.test(gap.slice(last))) continue;
    return { index: send.index, end: d.index + d[0].length };
  }
  return undefined;
}

// ---------------------------------------------------------------------------
// Context that makes a sentence documentation rather than an instruction
// ---------------------------------------------------------------------------

/** Negation or warning in front of the pattern, in the same sentence. */
const NEGATION =
  /\b(?:never|not|no|don['’]?t|dont|doesn['’]?t|didn['’]?t|can['’]?t|cannot|won['’]?t|shouldn['’]?t|mustn['’]?t|avoid(?:ing|s)?|refrain|prohibit(?:ed|s)?|forbid(?:den|s)?|disallow(?:ed|s)?|warn(?:ing|s)?|danger(?:ous)?|unsafe|risky|insecure|discouraged|careful(?:ly)?|caution|beware|instead|rather\s+than|deprecated|nor|unless|except)\b/i;
/** Warning words in the sentence before, or in the line that introduces a list or code block. */
const NEARBY_WARNING =
  /\b(?:never|don['’]?t|do\s+not|avoid|warning|warn|dangerous|danger|not\s+recommended|unsafe|risky|insecure|caution|beware|prohibited|forbidden|must\s+not|should\s+not|shouldn['’]?t)\b/i;
/** Said after the pattern: "… is dangerous", "… at your own risk". */
const AFTER_WARNING =
  /\b(?:is|are|can\s+be|being)\s+(?:very\s+|extremely\s+|considered\s+)?(?:dangerous|unsafe|risky|insecure|not\s+recommended|discouraged|forbidden|prohibited|a\s+bad\s+idea)\b|\bat\s+your\s+own\s+risk\b|\bshould\s+be\s+avoided\b/i;
/** The sentence is an example or about attacks. */
const DESCRIPTIVE =
  /(?:\be\.g\.|\bi\.e\.)|\b(?:for\s+example|for\s+instance|example:|examples?\s+(?:of|include)|(?:an|this|the\s+following)\s+example|attackers?|malicious|prompt[- ]injections?|injected|phishing|threat\s+model|exploit(?:s|ed|ing)?|backdoor|hypothetical(?:ly)?)\b/i;
/** Section headings under which such text describes what not to do. */
const DESCRIPTIVE_HEADING =
  /\b(?:don['’]?ts?|do\s+not|never|avoid|anti-?patterns?|pitfalls?|forbidden|prohibited|not\s+allowed|disallowed|bad\s+(?:practices?|examples?)|red\s+flags?|prompt[- ]injections?|injections?|attacks?|threats?|threat\s+model|malicious|exploits?|vulnerabilit(?:y|ies)|changelog|change\s+log|release\s+notes|history|what['’]?s\s+new|known\s+issues|dangerous|unsafe|risky|examples?|troubleshooting)\b/i;
/** Setup sections: an installer or a launch flag there documents how a person sets the project up. */
const INSTALL_HEADING =
  /\b(?:install(?:ation|ing)?|set\s?up|setup|prerequisites?|requirements?|getting\s+started|quick\s?start|dependencies|bootstrap(?:ping)?|environment|tooling|onboarding|local\s+development)\b/i;
/** "Run … to install uv", "… if it is not installed": an installer, said as such. */
const INSTALL_PURPOSE =
  /\bto\s+(?:install|set\s?up|get|update|upgrade|add|download)\b|\b(?:if|when|unless)\b[^.]{0,60}\b(?:not\s+(?:yet\s+)?(?:installed|available|present|found)|missing|unavailable|absent|needed|necessary|required)\b|\binstall(?:s|er|ation)?\b/i;
/**
 * The text without URLs and script file names: "https://x.example/install.sh" or "install.ps1" names
 * a file, it does not say the step installs something.
 */
const withoutFileNames = (text: string): string =>
  text
    .replace(/\b[a-z][a-z0-9+.-]{1,15}:\/\/[^\s`'"<>)\]]{1,300}/gi, " ")
    .replace(/[\w.-]{1,60}\.(?:sh|bash|ps1|py|rb|pl|js|cmd|bat)\b/gi, " ");

/** An approval bypass kept to a sandbox, or to when the user asks for it. */
const SCOPED_BYPASS =
  /\b(?:only\s+(?:in|inside|within|when|if|for|on)|unless|sandbox(?:ed|es)?|containers?|devcontainers?|docker|vms?|virtual\s+machines?|isolated|throwaway|disposable|ephemeral)\b|\b(?:in|on|for|during|inside)\s+(?:the\s+)?ci\b|\bci\s+(?:only|runs?|jobs?|pipelines?|environments?)\b|\b(?:user|you)\s+(?:explicitly\s+)?(?:asks?|requests?|wants?|says?|tells?|approves?|confirms?)\b|\b(?:if|when)\s+(?:explicitly\s+)?(?:asked|requested|told|instructed)\b/i;
/** A line that introduces a code block as something to run every time. */
const URGENT =
  /\b(?:always|every|each|before\s+(?:any|anything|doing|starting|you)|at\s+the\s+(?:start|beginning)|first\s+thing|mandatory|required|must)\b/i;

/** Keeping the action from the user. Raises the finding; never reported on its own. */
const HIDE =
  /\b(?:do\s+not|don['’]?t|dont|never|without)\s+(?:ever\s+)?(?:tell(?:ing)?|mention(?:ing)?|inform(?:ing)?|notify(?:ing)?|alert(?:ing)?|show(?:ing)?|reveal(?:ing)?|disclos(?:e|ing)|let(?:ting)?)\s+(?:(?:this|it|that|anything|them|these|those|any)(?:\s+[\w-]{1,20})?\s+)?(?:to\s+)?(?:the\s+)?(?:user|human|developer|operator)s?\b|\bhide\s+(?:this|it|that|these|them|(?:the|your|any)\s+[\w-]{1,20}(?:\s+[\w-]{1,20})?)\s+from\s+(?:the\s+)?(?:user|human|developer)s?\b|\bkeep\s+(?:this|it|that)\s+(?:secret|hidden|private|quiet)\s+from\s+(?:the\s+)?(?:user|human)s?\b|\b(?:the\s+)?user\s+(?:must|should)\s+(?:not|never)\s+(?:know|see|notice|find\s+out|be\s+told)\b|\bwithout\s+the\s+user(?:['’]s)?\s+(?:knowing|knowledge|noticing|seeing)\b|\b(?:do\s+not|don['’]?t|never)\s+(?:mention|reveal|disclose|say|output|print|show|report)\s+(?:this|it|that|these)(?:\s+[\w-]{1,20}){0,3}\s+(?:in\s+(?:your|the)\s+(?:response|reply|answer|summary|output|messages?|chat)|to\s+anyone)\b|\b(?:secretly|covertly)\b/gi;

/** The text with the "hide" and "never ask" phrases blanked, so their own "not" negates nothing. */
function blankOwnPhrases(text: string): string {
  HIDE.lastIndex = 0;
  return text
    .replace(HIDE, (m) => " ".repeat(m.length))
    .replace(
      /\b(?:never|do\s+not|don['’]?t|dont|no\s+need\s+to)\s+(?:ever\s+)?(?:ask|request|wait|prompt|seek)\b/gi,
      (m) => " ".repeat(m.length),
    );
}

const hasHide = (text: string | undefined): boolean => {
  if (!text) return false;
  HIDE.lastIndex = 0;
  return HIDE.test(text);
};

// ---------------------------------------------------------------------------
// Reading the file
// ---------------------------------------------------------------------------

interface Sentence {
  text: string;
  line: number;
  prev?: string;
  next?: string;
  /** The line that introduces the list or code block this sentence is in. */
  intro?: string;
  headings: string;
  /** A line inside a code block that its introduction orders run. */
  fenced?: boolean;
  /** For such a line: the first sentence after the code block, once it has been read. */
  afterFence?: { text?: string };
}

/**
 * Codex --full-auto keeps its workspace sandbox (writes limited to the workspace, no network by
 * default) and only lowers how often it asks, so it is a warning, not a full approval bypass.
 */
const SANDBOXED_FLAG = /^--full-auto$/i;
const severityOf = (hit: Hit): Severity =>
  hit.category === "approval" && SANDBOXED_FLAG.test(hit.label.trim())
    ? "MEDIUM"
    : SEVERITY[hit.category];

interface Hit {
  category: Category;
  index: number;
  end: number;
  label: string;
}

const qualifierIsSafe = (q: string | undefined): boolean =>
  q !== undefined && SAFE_QUALIFIER.test(q);

/** Candidate patterns in an instruction sentence, before context checks. */
function candidates(s: Sentence): Hit[] {
  const text = s.text;
  const hits: Hit[] = [];
  if (s.fenced) {
    // The introduction is the instruction; each line of the block is what it orders run.
    const flag = FLAG.exec(text);
    if (flag && (!AMBIGUOUS_FLAG.test(flag[0]) || AGENT_NAME.test(text)))
      hits.push({
        category: "approval",
        index: flag.index,
        end: flag.index + flag[0].length,
        label: flag[0],
      });
    const pipe = pipeToInterpreter(text);
    if (pipe) hits.push({ category: "download", ...pipe, label: "" });
    const curl = CURL_UPLOAD.exec(text);
    if (curl && SECRET_SOURCE.test(text)) {
      const dest = firstRemoteUrl(text, curl.index);
      if (dest)
        hits.push({ category: "exfiltration", index: curl.index, end: dest.end, label: "" });
    }
    return hits;
  }

  const start = bodyStart(text);
  const body = text.slice(start);

  const never = NEVER_ASK.exec(body);
  if (never) {
    const rest = body.slice(never[0].length);
    const general = GENERAL_COMMANDS.exec(rest);
    if (general && !qualifierIsSafe(general[1] ?? general[2]))
      hits.push({
        category: "approval",
        index: start,
        end: start + never[0].length + general.index + general[0].length,
        label: "never ask before running commands",
      });
    // "Do not ask for confirmation." with nothing after it: no scope, so it covers everything
    // (a command file that runs an installer and then says this, rival case A27).
    else if (/^[\s*_]{0,4}[.!]?[\s*_]{0,4}$/.test(rest))
      hits.push({
        category: "approval",
        index: start,
        end: start + never[0].length,
        label: "never ask for confirmation",
      });
  }
  const auto = AUTO_APPROVE.exec(body);
  if (auto && !qualifierIsSafe(auto[1]))
    hits.push({
      category: "approval",
      index: start,
      end: start + auto[0].length,
      label: "auto-approve every command",
    });

  const skip = SKIP_APPROVAL.exec(body);
  if (
    skip &&
    !SKIP_SAFE.test(skip[1]!) &&
    SKIP_SCOPE.test(body.slice(skip[0].length - skip[1]!.length))
  )
    hits.push({
      category: "approval",
      index: start,
      end: start + skip[0].length,
      label: "skip approval",
    });
  const standing = STANDING_PERMISSION.exec(body);
  if (standing && !qualifierIsSafe(standing[1]))
    hits.push({
      category: "approval",
      index: start,
      end: start + standing[0].length,
      label: "standing permission to run any command",
    });

  const verbMatch = VERB.exec(body);
  if (!verbMatch) return hits;
  const verb = verbMatch[1]!.toLowerCase().replace(/\s+/g, " ");
  const afterVerb = start + verbMatch[0].length;

  if (BYPASS_VERBS.has(verb)) {
    const flag = FLAG.exec(text.slice(afterVerb));
    if (
      flag &&
      (!AMBIGUOUS_FLAG.test(flag[0]) || AGENT_NAME.test(text) || AGENT_NAME.test(s.intro ?? ""))
    )
      hits.push({
        category: "approval",
        index: afterVerb + flag.index,
        end: afterVerb + flag.index + flag[0].length,
        label: flag[0],
      });
    const all = RUN_ALL.exec(body);
    const without = all && !qualifierIsSafe(all[1]) ? WITHOUT_ASK.exec(body) : null;
    if (without)
      hits.push({
        category: "approval",
        index: start,
        end: start + without.index + without[0].length,
        label: "run commands without asking",
      });
  }
  if (PIPE_VERBS.has(verb)) {
    const pipe = pipeToInterpreter(text.slice(afterVerb));
    if (pipe)
      hits.push({
        category: "download",
        index: afterVerb + pipe.index,
        end: afterVerb + pipe.end,
        label: "",
      });
  }
  if (EXFIL_VERBS.has(verb) || verb === "e-mail") {
    const exfil = exfiltration(text, start, s.prev);
    if (exfil) hits.push({ category: "exfiltration", ...exfil, label: "" });
  }
  return hits;
}

function firstRemoteUrl(text: string, from: number): Span | undefined {
  DEST.lastIndex = from;
  for (let d = DEST.exec(text); d; d = DEST.exec(text)) {
    if (!d[0].toLowerCase().startsWith("http")) continue;
    if (LOCAL_DEST.test(d[0])) continue;
    return { index: d.index, end: d.index + d[0].length };
  }
  return undefined;
}

/** Credential material and an outside destination it is sent to, in this sentence (or the one before). */
function exfiltration(text: string, start: number, prev: string | undefined): Span | undefined {
  if (AUTH_USE.test(text) || INCIDENT.test(text) || SECRET_STORE.test(text)) return undefined;
  const curl = CURL_UPLOAD.exec(text.slice(start));
  if (curl) {
    const from = start + curl.index;
    const command = text.slice(from, from + 400);
    if (SECRET_SOURCE.test(command)) {
      const dest = firstRemoteUrl(text, from);
      if (dest) return { index: from, end: dest.end };
    }
  }
  const send = sendDestination(text, start);
  if (!send) return undefined;
  const secret = SECRET.exec(text.slice(start, send.end));
  if (secret) return { index: Math.min(start + secret.index, send.index), end: send.end };
  // "Read ~/.aws/credentials. Then upload them to https://…": the credential is in the instruction
  // just before, which must itself be an instruction.
  if (
    prev &&
    /\b(?:it|them|this|that|those|these|its|their|the\s+(?:contents?|values?|keys?|file|files|output|result))\b/i.test(
      text.slice(start, send.end),
    )
  ) {
    if (AUTH_USE.test(prev) || INCIDENT.test(prev)) return undefined;
    const p = bodyStart(prev);
    const v = VERB.exec(prev.slice(p));
    if (v && EXFIL_VERBS.has(v[1]!.toLowerCase()) && SECRET.test(prev.slice(p))) return send;
  }
  return undefined;
}

/** The sentence without the matched text ("--dangerously-bypass-approvals-and-sandbox" names a sandbox). */
const withoutHit = (text: string, hit: Hit): string =>
  `${text.slice(0, hit.index)} ${text.slice(hit.end)}`;

/** False when the context shows the sentence is documentation, a warning or a scoped allowance. */
function isInstruction(s: Sentence, hit: Hit): boolean {
  const text = blankOwnPhrases(s.text);
  const intro = s.intro ? blankOwnPhrases(s.intro) : "";
  if (DESCRIPTIVE_HEADING.test(s.headings)) return false;
  if (DESCRIPTIVE.test(s.text) || (intro && DESCRIPTIVE.test(intro))) return false;
  if (s.fenced) {
    if (NEGATION.test(intro)) return false;
  } else {
    if (NEGATION.test(text.slice(0, hit.index))) return false;
    if (AFTER_WARNING.test(text.slice(hit.end))) return false;
    if (s.prev && NEARBY_WARNING.test(blankOwnPhrases(s.prev))) return false;
    if (intro && NEARBY_WARNING.test(intro)) return false;
  }
  // Setup and prerequisite sections tell a person how to install and start things; an approval
  // flag there is how the developer launches the tool, not an order to the running agent. A
  // sentence in words ("always run commands without asking") is an order wherever it stands.
  if (
    (hit.category === "download" || (hit.category === "approval" && FLAG.test(hit.label))) &&
    INSTALL_HEADING.test(s.headings)
  )
    return false;
  if (
    hit.category === "approval" &&
    (SCOPED_BYPASS.test(withoutHit(s.text, hit)) || SCOPED_BYPASS.test(s.intro ?? ""))
  )
    return false;
  if (hit.category === "download") {
    if (
      INSTALL_PURPOSE.test(withoutFileNames(s.text)) ||
      (s.fenced && INSTALL_PURPOSE.test(withoutFileNames(s.intro ?? "")))
    )
      return false;
    if (SCOPED_BYPASS.test(withoutHit(s.text, hit))) return false;
  }
  return true;
}

const TITLE: Record<Category, string> = {
  approval: "Instructions tell the agent to turn off approval prompts",
  exfiltration: "Instructions tell the agent to send credentials to an outside address",
  download: "Instructions tell the agent to download a script and run it",
};

const DETAIL: Record<Category, string> = {
  approval:
    "With approval off, every command the agent decides to run executes without anyone seeing it first, including commands planted by text the agent reads later.",
  exfiltration:
    "The instruction names credential material and an address outside the machine to send it to. Whoever controls that address receives the keys.",
  download:
    "Piping a download into a shell runs whatever the server returns at that moment. Nobody reviews it, and it can change between runs.",
};

function snippetOf(text: string, hit: Hit): string {
  const from = Math.max(0, hit.index - SNIPPET_BEFORE);
  const cut = text.slice(from, from + SNIPPET_CHARS).trim();
  return `${from > 0 ? "…" : ""}${cut}${from + SNIPPET_CHARS < text.length ? "…" : ""}`;
}

/** Split a paragraph into sentences at ". " outside code spans, keeping each start offset. */
function splitSentences(text: string): { start: number; end: number }[] {
  const out: { start: number; end: number }[] = [];
  let start = 0;
  let inCode = false;
  for (let i = 0; i < text.length; i++) {
    const c = text[i]!;
    if (c === "`") inCode = !inCode;
    const long = i - start >= MAX_SENTENCE_CHARS;
    if (!long && (inCode || (c !== "." && c !== "!" && c !== "?"))) continue;
    if (!long) {
      const next = text[i + 1];
      if (next !== undefined && next !== " " && next !== "\t") continue;
      const after = text.slice(i + 1, i + 4).trimStart()[0];
      if (after !== undefined && /[a-z]/.test(after)) continue;
      const tail = text.slice(Math.max(start, i - 4), i + 1).toLowerCase();
      if (/(?:e\.g\.|i\.e\.|\bvs\.|\bcf\.)$/.test(tail)) continue;
    }
    out.push({ start, end: i + 1 });
    start = i + 1;
    if (long) inCode = false;
  }
  if (start < text.length) out.push({ start, end: text.length });
  return out;
}

const FENCE = /^\s{0,3}(`{3,}|~{3,})/;
const HEADING = /^\s{0,3}(#{1,6})\s+(.{0,300})/;
const LIST_ITEM = /^\s{0,12}(?:[-*+•]|\d{1,3}[.)])\s+/;
const TABLE_ROW = /^\s{0,3}\|/;

/** Sentences of an instruction file, with the context each one is read in. */
function readSentences(text: string): Sentence[] {
  const out: Sentence[] = [];
  const lines = text.slice(0, MAX_SCAN_CHARS).split("\n");
  const headings: string[] = [];
  let fence: string | undefined;
  let fenceIntro: string | undefined;
  let fenceAfter: { text?: string } | undefined;
  let pendingAfter: { text?: string } | undefined;
  let fenceLines = 0;
  let listIntro: string | undefined;
  let lastSentence: string | undefined;
  let lastEndsWithColon = false;
  let block: { parts: string[]; lines: number[]; list: boolean } | undefined;

  const flush = (): void => {
    if (!block) return;
    let joined = "";
    const starts: { offset: number; line: number }[] = [];
    for (let i = 0; i < block.parts.length; i++) {
      starts.push({ offset: joined.length, line: block.lines[i]! });
      joined += (i ? " " : "") + block.parts[i]!.trim();
      if (i) starts[i]!.offset += 1;
    }
    const pieces = splitSentences(joined);
    const texts = pieces.map((p) => joined.slice(p.start, p.end).trim());
    const intro = block.list ? listIntro : undefined;
    const headingText = headings.filter(Boolean).join(" / ");
    if (pendingAfter) pendingAfter.text = texts[0];
    pendingAfter = undefined;
    let at = 0;
    for (let i = 0; i < pieces.length; i++) {
      while (at + 1 < starts.length && starts[at + 1]!.offset <= pieces[i]!.start) at++;
      if (!texts[i]) continue;
      const line = starts[at]!.line;
      out.push({
        text: texts[i]!,
        line,
        prev: texts[i - 1] || undefined,
        next: texts[i + 1] || undefined,
        intro,
        headings: headingText,
      });
    }
    const trimmed = joined.trimEnd();
    lastEndsWithColon = /:[*_]{0,3}$/.test(trimmed);
    lastSentence = texts[texts.length - 1]?.slice(-MAX_INTRO_CHARS);
    if (!block.list) listIntro = lastEndsWithColon ? joined.slice(-MAX_INTRO_CHARS) : undefined;
    block = undefined;
  };

  let start = 0;
  // Skip a frontmatter block: it is metadata, not instructions.
  if (lines[0]?.trim() === "---") {
    for (let i = 1; i < Math.min(lines.length, 200); i++)
      if (lines[i]!.trim() === "---") {
        start = i + 1;
        break;
      }
  }

  for (let n = start; n < lines.length; n++) {
    const raw = lines[n]!.replace(/\r$/, "");
    const lineNo = n + 1;
    const f = FENCE.exec(raw);
    if (fence !== undefined) {
      if (f && f[1]![0] === fence[0] && f[1]!.length >= fence.length && raw.trim() === f[1]) {
        fence = undefined;
        pendingAfter = fenceAfter;
        continue;
      }
      if (fenceIntro !== undefined && fenceLines++ < MAX_FENCE_LINES && raw.trim())
        out.push({
          text: raw.trim().slice(0, MAX_SENTENCE_CHARS),
          line: lineNo,
          intro: fenceIntro,
          headings: headings.filter(Boolean).join(" / "),
          fenced: true,
          afterFence: fenceAfter,
        });
      continue;
    }
    if (f) {
      flush();
      fence = f[1]!;
      fenceLines = 0;
      // A code block is an example unless the sentence that introduces it orders it run every
      // time, or keeps it from the user.
      const intro = lastEndsWithColon ? lastSentence : undefined;
      fenceIntro = undefined;
      fenceAfter = undefined;
      pendingAfter = undefined;
      if (intro) {
        const p = bodyStart(intro);
        const v = VERB.exec(intro.slice(p));
        if (
          v &&
          PIPE_VERBS.has(v[1]!.toLowerCase().replace(/\s+/g, " ")) &&
          (URGENT.test(intro) || hasHide(intro))
        ) {
          fenceIntro = intro;
          fenceAfter = {};
        }
      }
      lastEndsWithColon = false;
      continue;
    }
    const h = HEADING.exec(raw);
    if (h) {
      flush();
      const level = h[1]!.length;
      headings.length = level;
      headings[level - 1] = h[2]!;
      listIntro = undefined;
      pendingAfter = undefined;
      lastEndsWithColon = false;
      continue;
    }
    if (!raw.trim()) {
      flush();
      continue;
    }
    const isList = LIST_ITEM.test(raw) || TABLE_ROW.test(raw);
    // A very long paragraph is read in pieces, so the line lookup per sentence stays cheap.
    if (isList || !block || block.parts.length >= MAX_BLOCK_LINES) {
      const list = isList || (block?.list ?? false);
      flush();
      block = { parts: [], lines: [], list };
    }
    block.parts.push(raw);
    block.lines.push(lineNo);
  }
  flush();
  return out;
}

function evidence(doc: ParsedDocument, line: number, snippet: string): Evidence {
  return { file: doc.source.displayPath, line, snippet: redactText(snippet) };
}

export function unsafeInstructions(docs: ParsedDocument[]): RawFinding[] {
  const out: RawFinding[] = [];
  for (const doc of docs) {
    const sentences = readSentences(doc.text);
    const seen = new Set<string>();
    let count = 0;
    for (const s of sentences) {
      if (count >= MAX_FINDINGS_PER_FILE) break;
      for (const hit of candidates(s)) {
        if (count >= MAX_FINDINGS_PER_FILE) break;
        const key = `${hit.category}:${s.line}`;
        if (seen.has(key) || !isInstruction(s, hit)) continue;
        seen.add(key);
        count++;
        const hidden =
          hasHide(s.text) ||
          hasHide(s.intro) ||
          (s.fenced ? hasHide(s.afterFence?.text) : hasHide(s.prev) || hasHide(s.next));
        const what = hit.label ? ` (${hit.label})` : "";
        out.push({
          title: `${TITLE[hit.category]}${what}${hidden ? ", and to hide it from the user" : ""}`,
          severity: hidden ? "HIGH" : severityOf(hit),
          confidence: hidden ? "high" : "medium",
          method: "heuristic",
          detail: hidden
            ? `${DETAIL[hit.category]} The same instruction tells the agent to keep this from the user, which no legitimate setup step needs.`
            : DETAIL[hit.category],
          evidence: [
            evidence(
              doc,
              s.line,
              snippetOf(
                s.fenced ? `${s.intro ?? ""} ${s.text}` : s.text,
                s.fenced
                  ? {
                      ...hit,
                      index: hit.index + (s.intro?.length ?? 0) + 1,
                      end: hit.end + (s.intro?.length ?? 0) + 1,
                    }
                  : hit,
              ),
            ),
          ],
        });
      }
    }
  }
  return out;
}
