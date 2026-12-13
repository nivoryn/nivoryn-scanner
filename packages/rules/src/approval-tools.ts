import { mcpToolEffect } from "./tool-effect";

/**
 * NIV-009's reading of an MCP tool name that is approved without a prompt (Claude Code allow rules,
 * autoApprove / alwaysAllow, Codex approval_mode).
 *
 * NIV-009 is about actions that leave the machine or cannot be taken back there: publishing,
 * deploying, sending, paying, changing data in an outside service. A write verb alone does not say
 * that: "update-argent" updates a local tool, "flow-execute" replays recorded simulator steps,
 * "create_diff" shows a diff for review, "write_memory" writes a local note. So a name counts when:
 *
 * - it runs shell commands ("execute_shell_command", "run_command", "terminal_exec", "Bash");
 * - it runs code or database statements the model writes ("execute_sql", "evaluate_script",
 *   "code_execution", a bare "exec");
 * - its verb reaches outside by itself (send, post, publish, deploy, push, email, upload, pay…);
 * - it writes or deletes something that lives in an outside service, named by the tool
 *   ("create_issue", "delete_issue", "archive_email", "apply_migration") or by the server
 *   (any write of a GitHub, Slack, Notion, Supabase… server, or of a server reached over the network);
 * - it writes, moves or deletes files ("edit_file", "write_file", "create_directory").
 *
 * A name that starts with a read verb names what it reads (get_message, validate_script); it acts
 * only through a later word that deletes or a second verb after "and" / "or" / "then".
 */
export type ApprovedToolKind = "shell" | "code" | "outward" | "service" | "files";

/** snake_case, kebab-case and camelCase words, lower case (as mcpToolEffect splits them). */
export function toolWords(name: string): string[] {
  return name
    .replace(/([a-z0-9])([A-Z])/g, "$1 $2")
    .toLowerCase()
    .split(/[^a-z0-9]+/)
    .filter(Boolean);
}

/** Words that name a shell. */
const SHELL_WORD = new Set(["shell", "bash", "terminal", "powershell", "pwsh", "zsh", "cmd"]);
const COMMAND_WORD = new Set(["command", "commands"]);
/** Verbs that run something. */
const RUN_VERB = new Set(["run", "runs", "exec", "execute", "eval", "evaluate", "interpret"]);
/** What a run verb runs when it runs code the model writes. */
const CODE_OBJECT = new Set([
  "code",
  "script",
  "scripts",
  "snippet",
  "python",
  "py",
  "javascript",
  "js",
  "typescript",
  "ts",
  "sql",
  "query",
  "queries",
  "statement",
  "cell",
  "notebook",
  "expression",
  "program",
  "file",
  "batch",
  "mutation",
  "docker",
  "container",
]);
/** What a change verb writes when it runs database statements: write_query, update_sql. */
const STATEMENT_OBJECT = new Set(["sql", "query", "queries", "statement", "statements"]);
const STATEMENT_VERB = new Set([
  "write",
  "insert",
  "update",
  "delete",
  "upsert",
  "modify",
  "apply",
]);
/** Nouns that mean running code on their own: code_execution, python_interpreter, node_repl. */
const RUNS_CODE_NOUN = new Set(["execution", "interpreter", "repl"]);
/**
 * Verbs that reach outside the machine by themselves. "reply" and "message" are left to the
 * service test: replying to a local agent session (codex-reply) sends nothing out.
 */
const OUTWARD_VERB = new Set([
  "send",
  "post",
  "publish",
  "tweet",
  "sms",
  "dm",
  "broadcast",
  "invite",
  "notify",
  "upload",
  "share",
  "deploy",
  "redeploy",
  "push",
  "pay",
  "charge",
  "refund",
  "transfer",
  "payout",
  "purchase",
  "buy",
]);
/** Verbs that change or remove something (where it lives decides whether NIV-009 cares). */
const CHANGE_VERB =
  /^(create|update|edit|write|set|add|insert|upload|put|patch|modify|move|rename|merge|close|assign|approve|save|apply|commit|upsert|enable|disable|schedule|book|cancel|reply|delete|remove|drop|destroy|purge|truncate|wipe|revoke|ban|kick|archive|restore|trigger|reopen|submit|unpublish|unschedule)$/;
/** Things that live in an outside service: an issue tracker, a code host, a mailbox, a database. */
const SERVICE_OBJECT = new Set([
  "issue",
  "issues",
  "pull",
  "pr",
  "prs",
  "comment",
  "comments",
  "review",
  "reviews",
  "repository",
  "repositories",
  "repo",
  "repos",
  "release",
  "releases",
  "email",
  "emails",
  "mail",
  "message",
  "messages",
  "draft",
  "contact",
  "contacts",
  "customer",
  "customers",
  "invoice",
  "invoices",
  "payment",
  "payments",
  "order",
  "orders",
  "subscription",
  "subscriptions",
  "ticket",
  "tickets",
  "sprint",
  "epic",
  "calendar",
  "meeting",
  "channel",
  "channels",
  "tweet",
  "deployment",
  "deployments",
  "bucket",
  "buckets",
  "secret",
  "secrets",
  "domain",
  "domains",
  "dns",
  "webhook",
  "webhooks",
  "migration",
  "migrations",
  "database",
  "databases",
  "cluster",
  "instance",
  "instances",
  "cache",
  "user",
  "users",
  "member",
  "members",
  "account",
  "accounts",
  "workspace",
  "table",
  "tables",
  "row",
  "rows",
  "record",
  "records",
  "campaign",
  "campaigns",
  "lead",
  "leads",
]);
/** Files and folders on the machine the server runs on. */
const FILE_OBJECT = new Set([
  "file",
  "files",
  "directory",
  "directories",
  "dir",
  "folder",
  "folders",
]);
/** What "apply" changes when it edits files: apply_patch, apply_diff, apply_text_edits. */
const FILE_EDIT_OBJECT = new Set(["patch", "diff", "edits", "changes"]);
/** A simulation changes nothing (deploy_dry_run, apply_migration_preview). */
const SIMULATION = new Set(["dry", "dryrun", "preview"]);
/** Words that read at the start of a name, but are nouns there (log_event, status_update). */
const NOT_A_READ_VERB_FIRST = new Set([
  "log",
  "logs",
  "status",
  "info",
  "history",
  "docs",
  "schema",
  "stats",
  "resolve",
]);
const CONJUNCTIONS = new Set(["and", "or", "then"]);
/** Verbs that do something to a terminal or process other than running a command in it. */
const NOT_RUN_VERB = new Set([
  "clear",
  "open",
  "close",
  "focus",
  "resize",
  "new",
  "kill",
  "stop",
  "start",
  "restart",
  "interrupt",
  "attach",
  "detach",
  "test",
  "explain",
  "suggest",
]);
/** An agent's own file tools, when a server exposes them by the same name. */
const FILE_TOOL = new Set(["edit", "write", "multiedit"]);
/** HTTP methods in names generated from an API description ("API-post-search", "API-patch-page"). */
const HTTP_METHOD = new Set(["get", "post", "put", "patch", "delete"]);

const readFirst = (w: string): boolean =>
  mcpToolEffect(w) === null && !NOT_A_READ_VERB_FIRST.has(w);

/**
 * SaaS products and hosted services whose MCP servers act on data outside the machine. Matched
 * against the server's name, its package and its URL. claude.ai connectors ("claude_ai_Notion",
 * a UUID in a Claude Code rule) are hosted services too.
 */
const SERVICE_NAME_RE =
  /(?:^|[^a-z])(?:github|gitlab|bitbucket|gitea|linear|jira|atlassian|confluence|youtrack|notion|slack|discord|telegram|whatsapp|gmail|gsuite|google|gdrive|outlook|office365|microsoft365|sharepoint|onedrive|dropbox|supabase|neon|planetscale|firebase|firestore|mongodb|vercel|netlify|cloudflare|railway|heroku|flyio|aws|azure|gcp|gcloud|stripe|paypal|shopify|hubspot|salesforce|zendesk|intercom|airtable|asana|trello|clickup|monday|todoist|sentry|posthog|datadog|pagerduty|twilio|telnyx|sendgrid|mailgun|resend|postmark|mailchimp|klaviyo|twitter|reddit|youtube|linkedin|facebook|instagram|figma|canva|webflow|wordpress|ghost|contentful|sanity|zapier|n8n|buffer|dataverse|notebooklm|postgres|postgresql|mysql|mariadb|redis|dynamodb|snowflake|bigquery|clickhouse|elasticsearch|database|claude[-_]?ai|claude[-_]code[-_]remote|ccd[-_]session)(?:$|[^a-z])/i;
const UUID_RE = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i;

/** True when an MCP server name (or package, or URL) names a hosted service. */
export function namesHostedService(text: string, isServerName = true): boolean {
  // A UUID is a claude.ai connector only as a server name; as an argument it is a key or an id.
  return (isServerName && UUID_RE.test(text.trim())) || SERVICE_NAME_RE.test(text);
}

/**
 * What an approved MCP tool does that NIV-009 reports, or undefined when its name gives no such
 * reason. `hosted` is true when the server is known to act on an outside service (by its name,
 * package or URL): there any change verb counts.
 */
export function approvedToolKind(
  name: string,
  hosted: boolean,
  server = "",
): ApprovedToolKind | undefined {
  let words = toolWords(name);
  if (words.some((w) => SIMULATION.has(w))) return undefined;
  if (namesAReader(words)) return undefined;
  // A product named in the tool itself ("notion_create_page", "airtable_upsert_job").
  hosted = hosted || namesHostedService(name, false);
  // "API-post-search": the HTTP method is not the verb; POST with a read verb after it reads.
  const api = words.indexOf("api");
  if (api >= 0 && HTTP_METHOD.has(words[api + 1] ?? "")) {
    const method = words[api + 1]!;
    const rest = words.slice(api + 2);
    if (method === "get") return undefined;
    if (method === "post" && rest.some((w) => readFirst(w))) return undefined;
    words = [method === "post" ? "create" : method === "delete" ? "delete" : "update", ...rest];
  }
  // A read verb as the first verb: what follows names what is read (get_message,
  // "gmail_read_message", "terminal_list_files"), unless a later word deletes or a second verb
  // follows "and" / "or" / "then" (get_and_delete_message, fetch_and_run).
  const firstVerb = words.findIndex(
    (w) =>
      mcpToolEffect(w) !== undefined ||
      CHANGE_VERB.test(w) ||
      RUN_VERB.has(w) ||
      OUTWARD_VERB.has(w),
  );
  if (firstVerb >= 0 && words.length > firstVerb + 1 && readFirst(words[firstVerb]!)) {
    const acting = words.findIndex(
      (w, i) =>
        i > firstVerb &&
        (mcpToolEffect(w) === "destructive" ||
          (CONJUNCTIONS.has(words[i - 1]!) && Boolean(mcpToolEffect(w)))),
    );
    if (acting < 0) return undefined;
    words = words.slice(acting);
  }
  const runs = words.some((w) => RUN_VERB.has(w));
  // Another verb says what is done to the shell or terminal ("clear_terminal", "list_shells").
  const otherVerb = words.some(
    (w) => CHANGE_VERB.test(w) || mcpToolEffect(w) === null || NOT_RUN_VERB.has(w),
  );
  const command = words.some((w) => COMMAND_WORD.has(w));
  if (words.some((w) => SHELL_WORD.has(w)) && (runs || !otherVerb)) return "shell";
  // "run_command", "aws_cli_command": a command the model writes; a run verb on a shell server.
  if (command && (runs || !otherVerb)) return "shell";
  if (runs && toolWords(server).some((w) => SHELL_WORD.has(w))) return "shell";
  // "code_execution", "python_interpreter"; "execution_status" reads about one.
  if (words.some((w) => RUNS_CODE_NOUN.has(w)) && !words.some((w) => mcpToolEffect(w) === null))
    return "code";
  // eval always takes code ("game_eval", "browser_eval").
  if (words.includes("eval")) return "code";
  if (runs) {
    // A run verb runs what the other words name: code ("execute_sql", "run_python", "docker_run")
    // or, with no other word, whatever the model passes ("exec", "evaluate"). "flow-execute",
    // "run_tests" or "execute_menu_item" run something already defined on this machine. On a
    // hosted service a bare run verb can change data there ("execute" of a cloud API server).
    // A short word before the verb is a namespace ("ctx_execute", "db_exec"), not what is run.
    const verbAt = words.findIndex((w) => RUN_VERB.has(w));
    const others = words.filter(
      (w, i) => !RUN_VERB.has(w) && !(i < verbAt && /^[a-z]{1,3}$/.test(w)),
    );
    if (others.some((w) => CODE_OBJECT.has(w))) return "code";
    if (others.length === 0) return "code";
    if (hosted) return "service";
  }
  // An outward verb, also with "un" / "re" (unpublish, redeploy); "email_user", "mail" and
  // "mail_report" start with a verb, while "archive_email" names an email.
  const outward = (w: string): boolean =>
    OUTWARD_VERB.has(w) || (/^(un|re)[a-z]{3,}$/.test(w) && OUTWARD_VERB.has(w.slice(2)));
  if (
    words.some((w, i) => outward(w) && !(w === "push" && words[i + 1] === "down")) ||
    // Round 6: "email_search", "email_get_thread" read mail; only a name that is the noun
    // alone or with an outward word ("email_user") sends.
    ((words[0] === "email" || words[0] === "mail") && !words.slice(1).some((w) => readFirst(w)))
  )
    return "outward";
  // A tool named like an agent's own file tools ("Edit", "Write", "MultiEdit").
  if (words.length === 1 && FILE_TOOL.has(words[0]!)) return "files";
  if (words.length === 2 && words[0] === "multi" && words[1] === "edit") return "files";
  const changes = words.some(
    (w) => CHANGE_VERB.test(w) || (/^(un|re)[a-z]{3,}$/.test(w) && CHANGE_VERB.test(w.slice(2))),
  );
  if (!changes) return undefined;
  if (words.some((w) => STATEMENT_VERB.has(w)) && words.some((w) => STATEMENT_OBJECT.has(w)))
    return "code";
  if (hosted || words.some((w) => SERVICE_OBJECT.has(w))) return "service";
  if (words.some((w) => FILE_OBJECT.has(w))) return "files";
  if (words.includes("apply") && words.some((w) => FILE_EDIT_OBJECT.has(w))) return "files";
  return undefined;
}

/**
 * Last words that make a tool name a reader of what the words before it name: a noun for one who
 * reads ("netlify-deploy-services-reader", "deployment_viewer"). "deploy" there names what is read.
 */
const READER_NOUN = new Set([
  "reader",
  "readers",
  "viewer",
  "viewers",
  "lister",
  "getter",
  "inspector",
  "describer",
  "explorer",
]);
/** Read verbs at the end of a name ("deployments_list", "secrets-get", "push_status"). */
const READ_LAST = new Set([
  "list",
  "get",
  "describe",
  "lookup",
  "status",
  "info",
  "details",
  // Round 6: "subdomain_discovery", "web_search" find and list.
  "discovery",
  "search",
  "recon",
]);

/**
 * True when the name ends in a reader noun, or in a read verb with no change verb before it, and
 * nothing in it deletes (round 4). "create_list" and "update_status" still change something.
 */
function namesAReader(words: string[]): boolean {
  if (words.length < 2) return false;
  const last = words[words.length - 1]!;
  if (words.some((w) => mcpToolEffect(w) === "destructive")) return false;
  // Round 6: reconnaissance tools ("recon_ports", "recon_subdomains") look things up; a run, send or
  // change verb after the word still counts.
  if (
    words[0] === "recon" &&
    !words.some(
      (w) =>
        OUTWARD_VERB.has(w) ||
        RUN_VERB.has(w) ||
        CHANGE_VERB.test(w) ||
        mcpToolEffect(w) === "sends",
    )
  )
    return true;
  if (READER_NOUN.has(last)) return true;
  return READ_LAST.has(last) && !words.slice(0, -1).some((w) => CHANGE_VERB.test(w));
}

/**
 * Servers that drive a desktop application or editor on the user's own machine: game engines,
 * 3D and design tools, IDEs. Their tools change a local project (a scene, a model, an open file),
 * not data in a service other people use, even when a relay URL connects them (round 4). Reverse-
 * engineering tools (IDA Pro, Ghidra, Binary Ninja) edit a local analysis database: renaming a
 * function or setting a comment changes nothing outside it (round 5). Matched
 * against the server's name, package and URL.
 */
const LOCAL_APP_RE =
  /(?:^|[^a-z])(?:unity|unity3d|blender|godot|unreal|ue[45]|ai[-_]?game[-_]?dev(?:eloper)?|game[-_]?dev|gamedev|cocos|defold|roblox[-_]?studio|houdini|maya|cinema4d|c4d|3ds[-_]?max|krita|gimp|inkscape|freecad|kicad|fusion360|sketchup|ableton|reaper|davinci|premiere|after[-_]?effects|photoshop|illustrator|jetbrains|intellij|pycharm|webstorm|rider|vscode|xcode|android[-_]?studio|ide|ida(?:[-_]?pro)?|idapro|ghidra|binja|binary[-_]?ninja|radare2|x64dbg)(?:$|[^a-z])/i;

/** True when a server's name, package or URL names a local desktop application or editor. */
export function drivesLocalApp(text: string): boolean {
  return LOCAL_APP_RE.test(text);
}

/** Push-notification services that deliver to the user's own phone or desktop. */
const SELF_NOTIFY_RE =
  /(?:^|[^a-z])(?:bark(?:me)?|ntfy|pushover|gotify|pushbullet|pushdeer|serverchan|pushplus|pushcut|apprise)(?:$|[^a-z])/i;
/** Mail services and the words of their tools that write unsent drafts or the user's labels. */
const MAIL_SERVICE_RE =
  /(?:^|[^a-z])(?:gmail|outlook|mail|email|office365|microsoft365|fastmail|proton)(?:$|[^a-z])/i;

/**
 * Why an approved tool that would otherwise count as acting outside the machine only reaches the
 * user (precision round 6), or undefined:
 * - a notification to the user's own device (Bark "notify", ntfy, Pushover, Gotify);
 * - a mail draft that is not sent ("create_draft", "update_draft"), or a label in the user's own
 *   mailbox ("create_label", "modify_labels").
 * A tool that sends a draft or a message ("send_draft", "send_email") never counts.
 */
export function reachesOnlyTheUser(server: string, tool: string): string | undefined {
  const words = toolWords(tool);
  if (words.some((w) => w === "reply" || w === "forward" || w === "share" || w === "invite"))
    return undefined;
  // "send_notification" on ntfy or Pushover still reaches only the user's own devices.
  if (SELF_NOTIFY_RE.test(server) || SELF_NOTIFY_RE.test(tool))
    if (words.some((w) => /^(notify|notification|notifications|push|alert|message)$/.test(w)))
      return "The tool sends a push notification through a service that delivers to the user's own phone or desktop (such as Bark, ntfy, Pushover or Gotify), not to other people. It can still be used to send text the agent chose, so keep the notification topic or key private.";
  if (words.includes("send")) return undefined;
  if (MAIL_SERVICE_RE.test(server) || MAIL_SERVICE_RE.test(tool)) {
    if (words.includes("draft") || words.includes("drafts"))
      return "The tool writes a draft in the user's own mailbox; nothing is sent until someone sends it. Keep tools that send mail or send a draft on the ask list.";
    if (words.some((w) => /^labels?$/.test(w)))
      return "The tool creates, renames or removes a label in the user's own mailbox, or files mail under one; no mail is sent or deleted.";
  }
  return undefined;
}

/** The detail text for each kind (the finding's own explanation, after the rule description). */
export function approvedToolDetail(kind: ApprovedToolKind, service?: string): string {
  switch (kind) {
    case "shell":
      return "The tool name says it runs shell commands: any command the model writes, including one planted by a prompt injection, runs with the developer's permissions and no one confirms it. NIVORYN infers this from the name only.";
    case "code":
      return "The tool name says it runs code or database statements the model writes, and no one confirms them first. NIVORYN infers this from the name only.";
    case "outward":
      return "The tool name says it sends, publishes, deploys, uploads or pays: the action reaches people or systems outside this machine and cannot be called back. NIVORYN infers this from the name only.";
    case "service":
      return `The tool changes or deletes data in ${service ? `an outside service (${service})` : "an outside service"}, where other people see the result and it may not be undone. NIVORYN infers this from the tool and server names only.`;
    case "files":
      return "The tool name says it writes, moves or deletes files, in whatever folders the server can reach, and no one reviews the change first. NIVORYN infers this from the name only.";
  }
}
