import { describe, expect, it } from "vitest";
import { runRules, type ParsedDocument } from "../src";
import type { SourceKind } from "@nivoryn/shared";
import { n8nCommandExecution, n8nTransport } from "../src/rules/n8n";
import { informationalInvocation } from "../src/rules/readonly-commands";
import { envValueIsPath, evalLoadsLocalEnvOnly } from "../src/rules/mcp";
import { n8nDoc } from "./audit-n8n-helpers";

/**
 * Precision round 7 (blind two-reviewer labels, 10 Dec 2026). Each false-alarm shape both reviewers
 * called false, written small with made-up values, next to the risky neighbour that must stay
 * reported at its old severity.
 */

function doc(displayPath: string, kind: SourceKind, data: unknown): ParsedDocument {
  return {
    source: { displayPath, kind, label: "t", scope: "project" },
    data,
    text: JSON.stringify(data, null, 2),
  };
}
const lines = (docs: ParsedDocument[], rule: string) =>
  runRules({ documents: docs, includeUserConfig: false })
    .findings.filter((f) => f.ruleId === rule)
    .map((f) => `${f.severity} ${f.title}`);
const sev = (l: string[]) => l.map((x) => x.split(" ")[0]);
const allow = (rule: string, ...rules: string[]) =>
  sev(
    lines(
      [
        doc(".claude/settings.local.json", "claude-code-settings", {
          permissions: { allow: rules },
        }),
      ],
      rule,
    ),
  );
const mcpLines = (servers: Record<string, unknown>, rule: string) =>
  lines([doc(".mcp.json", "claude-code-mcp", { mcpServers: servers })], rule);
const mcp = (servers: Record<string, unknown>, rule: string) => sev(mcpLines(servers, rule));
const codex = (servers: Record<string, unknown>, rule: string) =>
  sev(lines([doc(".codex/config.toml", "codex-config", { mcp_servers: servers })], rule));

type Node = {
  name: string;
  type: string;
  parameters?: Record<string, unknown>;
  credentials?: Record<string, unknown>;
};
/** "a>b" main edge, "t~a" ai_tool edge. */
function wf(nodes: Node[], edges: string[]) {
  const connections: Record<string, Record<string, { node: string }[][]>> = {};
  for (const e of edges) {
    const kind = e.includes("~") ? "ai_tool" : "main";
    const [from, to] = e.split(/[~>]/) as [string, string];
    const outputs = ((connections[from] ??= {})[kind] ??= []);
    if (!outputs.length) outputs.push([]);
    outputs[0]!.push({ node: to });
  }
  return n8nDoc(
    JSON.stringify({
      name: "w",
      nodes: nodes.map((n) => ({ parameters: {}, ...n })),
      connections,
    }),
  );
}
const manual: Node = { name: "Run", type: "n8n-nodes-base.manualTrigger" };
const hook: Node = { name: "Hook", type: "n8n-nodes-base.webhook", parameters: { path: "in" } };
const n8nSev = (f: (d: ParsedDocument[]) => { severity?: string }[], d: ParsedDocument) =>
  f([d]).map((x) => x.severity);

// ------------------------------------------------------------------------------ NIV-009 / NIV-010

describe("NIV-009 / NIV-010 (1): informational invocations are not changes", () => {
  it.each([
    "Bash(az account list-locations:*)",
    'Bash(az account list-locations --query "[].name" -o tsv)',
    "Bash(az provider list:*)",
    "Bash(az monitor activity-log list:*)",
    "Bash(gh --version)",
    "Bash(gh help)",
    "Bash(gh pr list:*)",
    "Bash(gh release view v1.2.0)",
    "Bash(supabase --help)",
    "Bash(supabase db push --help)",
    "Bash(supabase status)",
    "Bash(vercel whoami)",
    "Bash(vercel env ls:*)",
    "Bash(firebase projects:list)",
    "Bash(gcloud projects describe my-proj)",
    "Bash(gcloud run services list:*)",
    "Bash(aws s3 rm help)",
    "Bash(fly logs -a app)",
    "Bash(terraform show)",
    "Bash(pulumi preview:*)",
    "Bash(kubectl version)",
    "Bash(netlify status)",
  ])("NIV-009: %s is not reported", (rule) => {
    expect(allow("NIV-009", rule)).toEqual([]);
  });

  it.each([
    "Bash(az:*)",
    "Bash(az vm create:*)",
    "Bash(gh pr merge:*)",
    "Bash(vercel --token list:*)",
    "Bash(supabase db push:*)",
    "Bash(gcloud compute ssh vm -- list)",
    "Bash(heroku run ls)",
    "Bash(heroku run:detached ls:*)",
    "Bash(vercel --prod)",
    "Bash(aws s3 rm s3://bucket/list --recursive)",
    "Bash(npm version patch)",
  ])("NIV-009 real risk: %s stays MEDIUM", (rule) => {
    const s = allow("NIV-009", rule);
    // npm version is not one of NIV-009's commands; the point is that "version" did not hide it
    // from another rule, so only check the ones NIV-009 lists.
    if (rule.startsWith("Bash(npm")) return expect(s).toEqual([]);
    expect(s).toEqual(["MEDIUM"]);
  });

  it.each([
    "Bash(rm --help:*)",
    "Bash(chmod --version:*)",
    "Bash(sudo --version)",
    "Bash(bash --help:*)",
    "Bash(git config --get:*)",
    "Bash(git config --global --get-all:*)",
    "Bash(git config --list:*)",
    "Bash(git config -l:*)",
    "Bash(git config get:*)",
  ])("NIV-010: %s is not reported", (rule) => {
    expect(allow("NIV-010", rule)).toEqual([]);
  });

  it.each([
    "Bash(git config:*)",
    "Bash(git config --global:*)",
    "Bash(git config --add:*)",
    "Bash(rm -rf build --help:*)",
    "Bash(rm help:*)",
    "Bash(sudo -h:*)",
    "Bash(python -c:*)",
    "Bash(sudo:*)",
  ])("NIV-010 real risk: %s stays HIGH", (rule) => {
    expect(allow("NIV-010", rule)).toEqual(["HIGH"]);
  });

  it("one shared notion: the same helper answers for both rules", () => {
    const shape = (s: string, wildcard = false) =>
      informationalInvocation(s.split(" "), false, wildcard);
    expect(shape("git config --get", true)).toBe(true);
    expect(shape("git config", true)).toBe(false);
    expect(shape("git config user.email")).toBe(true);
    expect(shape("git config user.email", true)).toBe(false);
    expect(shape("git config user.email me@x.io")).toBe(false);
    expect(shape("az account list-locations")).toBe(true);
    expect(shape("az vm run-command invoke")).toBe(false);
    expect(shape("python manage.py --help", true)).toBe(false);
    expect(shape("python --version", true)).toBe(true);
    expect(shape("psql -h db.acme.io")).toBe(false);
    expect(shape("lerna version")).toBe(false);
    // A glued "*" leaves the last word unknown: "git config --get*" could still be "--get-all",
    // but "gh pr li*" is not yet a verb.
    expect(informationalInvocation(["gh", "pr", "li"], true, true)).toBe(false);
  });
});

// --------------------------------------------------------------------------------------- NIV-004

describe("NIV-004 (2): secret values and grep patterns are no credential location", () => {
  const env = (v: Record<string, string>) =>
    mcp({ demo: { command: "npx", args: ["-y", "demo-mcp@1.0.0"], env: v } }, "NIV-004");
  it("an env var named for a secret whose value is a template or key is not reported", () => {
    expect(env({ DEMO_API_KEY: "${DEMO_ROOT}/keys/demo.key" })).toEqual([]);
    expect(env({ DEMO_API_KEY: "sk-live/abc.key" })).toEqual([]);
    expect(env({ APP_TOKEN: "${TOKEN_DIR}/${TOKEN_NAME}" })).toEqual([]);
    expect(env({ SIGNING_SECRET: "q8Zr2vLm5T/x9Kd3Wp7Hs4Nb6+id_rsa==" })).toEqual([]);
  });
  it("values that are no path at all are not reported", () => {
    expect(envValueIsPath("https://vault.acme.io/v1/secret/.env")).toBe(false);
    expect(envValueIsPath("abc+def/ghi.key==")).toBe(false);
    expect(envValueIsPath("set it in your .ssh/config later")).toBe(false);
    expect(envValueIsPath("~/.ssh/id_ed25519")).toBe(true);
    expect(envValueIsPath("config/.kube/config")).toBe(true);
    expect(envValueIsPath("C:\\Users\\me\\.aws\\credentials")).toBe(true);
  });
  it("real risk: a path to a credential file stays HIGH", () => {
    expect(
      env({ GOOGLE_APPLICATION_CREDENTIALS: "/home/me/.config/gcloud/credentials.json" }),
    ).toEqual(["HIGH"]);
    expect(env({ SSH_KEY: "${HOME}/.ssh/id_rsa" })).toEqual(["HIGH"]);
    expect(env({ DEPLOY_KEY: "~/.ssh/id_ed25519" })).toEqual(["HIGH"]);
    expect(env({ KUBECONFIG: "~/.kube/config" })).toEqual(["HIGH"]);
  });

  it.each([
    "Bash(grep -q .env .gitignore:*)",
    "Bash(grep -n '\\.env' .gitignore)",
    "Bash(rg -n 'id_rsa|credentials.json' src --type ts:*)",
    'Bash(grep -rn "\\.env" src --include=*.ts:*)',
    "Bash(git ls-files | grep .env:*)",
  ])("a grep whose credential words are only its pattern: %s is INFO", (rule) => {
    expect(allow("NIV-004", rule)).toEqual(["INFO"]);
  });
  it("real risk: grep that reads env files keeps its severity", () => {
    expect(allow("NIV-004", "Bash(grep -r KEY .env*)")).toEqual(["HIGH"]);
    expect(allow("NIV-004", "Bash(grep -rn '\\.env' .:*)")).toEqual(["HIGH"]);
    expect(allow("NIV-004", "Bash(grep -f .env app.log:*)")).toEqual(["HIGH"]);
    // Prints matching lines from the env files themselves: LOW, as before.
    expect(allow("NIV-004", 'Bash(grep -r "AWS" --include=*.env* .)')).toEqual(["LOW"]);
  });
});

// --------------------------------------------------------------------------------------- NIV-011

describe("NIV-011 (3): a local database's short or placeholder password", () => {
  it.each([
    'Bash(psql postgresql://postgres:postgres@127.0.0.1:54322/postgres -c "select 1")',
    "Bash(psql postgres://app:pw@localhost:5432/app)",
    "Bash(psql postgres://app:a@localhost/app -f seed.sql)",
    "Bash(mongosh mongodb://root:123@127.0.0.1:27017/app)",
  ])("%s is INFO", (rule) => {
    expect(allow("NIV-011", rule)).toEqual(["INFO"]);
  });
  it("a placeholder password was already left out, and stays so", () => {
    expect(
      allow("NIV-011", "Bash(psql postgresql://app:your_password@localhost:5432/app)"),
    ).toEqual([]);
  });
  it("in an MCP server's env, a short local password stays unreported", () => {
    expect(
      mcp(
        {
          db: {
            command: "npx",
            args: ["-y", "pg-mcp@1.0.0"],
            env: { DATABASE_URL: "postgres://app:pw@localhost:5432/app" },
          },
        },
        "NIV-011",
      ),
    ).toEqual([]);
  });
  it("real risk (corpus self-check): a long local password in an MCP server's arguments stays HIGH", () => {
    // The general placeholder test once reached into local passwords and hid real ones written
    // with words in them; only the narrow placeholder shapes count here.
    const args = (pw: string) =>
      mcp(
        {
          postgres: {
            command: "npx",
            args: [
              "-y",
              "@modelcontextprotocol/server-postgres@0.6.2",
              `postgresql://postgres:${pw}@localhost:5432/app`,
            ],
          },
        },
        "NIV-011",
      );
    expect(args("Zq8vL2mN5xR7tKp4Wd9s")).toEqual(["HIGH"]);
    expect(args("Strong_Prod_Pass_2024_Zq8vL2")).toEqual(["HIGH"]);
    expect(args("pw")).toEqual([]);
  });
  it("real risk: a real password, or a remote host, stays HIGH", () => {
    expect(
      allow("NIV-011", "Bash(psql postgresql://app:Zq8vL2mN5xR7tK@db.prod-acme.io:5432/app)"),
    ).toEqual(["HIGH"]);
    expect(
      allow("NIV-011", "Bash(psql postgresql://app:Zq8vL2mN5xR7tK@127.0.0.1:5432/app)"),
    ).toEqual(["HIGH"]);
    expect(allow("NIV-011", "Bash(psql postgres://app:pw@db.prod-acme.io/app)")).toEqual(["HIGH"]);
    // A local string next to a remote one: the remote password is real.
    expect(
      allow(
        "NIV-011",
        "Bash(pg_dump postgres://a:pw@localhost/app | psql postgres://ops:Zq8vL2mN5xR7tK@db.prod-acme.io/app)",
      ),
    ).toEqual(["HIGH"]);
  });
});

// --------------------------------------------------------------------------------------- NIV-012

describe("NIV-012 (4a): a placeholder IP address", () => {
  it("a placeholder written as a host name (XXX.XXX.XXX.XXX) is not reported", () => {
    expect(mcp({ demo: { url: "http://XXX.XXX.XXX.XXX:3000/mcp" } }, "NIV-012")).toEqual([]);
    // 0.0.0.0 is this machine's "any address": already not reported, and stays so.
    expect(mcp({ demo: { url: "http://0.0.0.0:8080/mcp" } }, "NIV-012")).toEqual([]);
  });
  it.each(["http://xx.xx.xx.xx:8080/mcp", "http://x.x.x.x/sse", "http://xx.xx.xx.12:8080/mcp"])(
    "MCP %s is INFO",
    (url) => {
      expect(mcp({ demo: { url } }, "NIV-012")).toEqual(["INFO"]);
    },
  );
  it("n8n: a node calling http://xx.xx.xx.xx is INFO", () => {
    expect(
      n8nSev(
        n8nTransport,
        wf(
          [
            manual,
            {
              name: "Call",
              type: "n8n-nodes-base.httpRequest",
              parameters: { url: "http://xx.xx.xx.xx:5678/webhook/run" },
            },
          ],
          ["Run>Call"],
        ),
      ),
    ).toEqual(["INFO"]);
  });
  it("real risk: a real public address stays HIGH", () => {
    expect(mcp({ demo: { url: "http://198.51.100.20:8080/mcp" } }, "NIV-012")).toEqual(["HIGH"]);
    expect(mcp({ demo: { url: "http://1.2.3.4/mcp" } }, "NIV-012")).toEqual(["HIGH"]);
  });
});

describe("NIV-012 (4b): a TLS-off flag on a plain http:// request", () => {
  const node = (url: string) =>
    wf(
      [
        manual,
        {
          name: "Call",
          type: "n8n-nodes-base.httpRequest",
          parameters: { url, options: { allowUnauthorizedCerts: true } },
        },
      ],
      ["Run>Call"],
    );
  const tls = (d: ParsedDocument) =>
    n8nTransport([d])
      .filter((f) => /TLS certificate/.test(f.title))
      .map((f) => f.severity);
  it("no TLS finding for a written-out http:// URL", () => {
    expect(tls(node("http://api.acme-tools.io/v1/items"))).toEqual([]);
    expect(tls(node("http://10.0.0.5:8080/v1/items"))).toEqual([]);
  });
  it("real risk: an expression http:// URL gets no plain-HTTP finding, so the flag stays LOW", () => {
    // Round 5 self-check: the flag is that node's only finding; dropping it would hide the node.
    expect(n8nSev(n8nTransport, node("=http://api.acme-tools.io/v1/items/{{ $json.id }}"))).toEqual(
      ["LOW"],
    );
  });
  it("the plain-HTTP finding stands on its own", () => {
    expect(n8nSev(n8nTransport, node("http://api.acme-tools.io/v1/items"))).toEqual(["MEDIUM"]);
  });
  it("real risk: https with the check off stays reported", () => {
    expect(tls(node("https://api.acme-tools.io/v1/items"))).toEqual(["LOW"]);
    expect(tls(node("=https://api.acme-tools.io/v1/items/{{ $json.id }}"))).toEqual(["LOW"]);
  });
});

// --------------------------------------------------------------------------------------- NIV-006

describe("NIV-006 (5): uvx --from a local checkout", () => {
  const uvx = (...args: string[]) =>
    mcpLines({ local: { command: "uvx", args } }, "NIV-006").map((l) => l.split(" ")[0]);
  it.each([
    ["--from", "${HOME}/git/ha-template-mcp", "ha-template-mcp"],
    ["--from", "~/src/my-mcp", "my-mcp"],
    ["--from", "./tools/mcp", "tools-mcp"],
    ["--from", "../mcp-server", "mcp-server"],
    ["--from", "/opt/servers/acme-mcp", "acme-mcp"],
    ["--from", "C:\\src\\acme-mcp", "acme-mcp"],
    ["${CLAUDE_PLUGIN_ROOT}/dist/acme-0.2.3-py3-none-any.whl"],
  ])("uvx %s is INFO (local checkout)", (...args) => {
    expect(uvx(...args)).toEqual(["INFO"]);
    expect(mcpLines({ local: { command: "uvx", args } }, "NIV-006")[0]).toMatch(/local checkout/);
  });
  it("real risk: a package index or a moving git ref stays MEDIUM", () => {
    expect(uvx("acme-mcp")).toEqual(["MEDIUM"]);
    expect(uvx("--from", "git+https://github.com/acme/acme-mcp@main", "acme-mcp")).toEqual([
      "MEDIUM",
    ]);
    expect(uvx("--from", "${ACME_SOURCE}", "acme-mcp")).toEqual(["MEDIUM"]);
  });
});

// --------------------------------------------------------------------------------------- NIV-015

describe("NIV-015 (6): eval of a strictly whitelisted arithmetic expression", () => {
  const code = (jsCode: string, trigger: Node = hook) =>
    wf(
      [trigger, { name: "Calc", type: "n8n-nodes-base.code", parameters: { jsCode } }],
      [`${trigger.name}>Calc`],
    );
  it.each([
    "const expr = String($json.body.expression).replace(/[^0-9+\\-*/().\\s]/g, '');\nreturn [{ json: { result: eval(expr) } }];",
    "return [{ json: { result: eval(String($json.q).replace(/[^-()\\d/*+.]/g, '')) } }];",
    "const x = $json.body.formula;\nif (!/^[0-9+\\-*/(). ]+$/.test(x)) throw new Error('bad input');\nreturn [{ json: { r: eval(x) } }];",
    "const x = $json.body.formula;\nconst r = /^[\\d+\\-*/(). ]+$/.test(x) ? eval(x) : null;\nreturn [{ json: { r } }];",
  ])("is INFO: %s", (js) => {
    expect(n8nSev(n8nCommandExecution, code(js))).toEqual(["INFO"]);
  });
  it("also as an AI agent's calculator tool", () => {
    const d = wf(
      [
        { name: "Chat", type: "@n8n/n8n-nodes-langchain.chatTrigger" },
        { name: "Agent", type: "@n8n/n8n-nodes-langchain.agent" },
        {
          name: "Calculator",
          type: "@n8n/n8n-nodes-langchain.toolCode",
          parameters: {
            jsCode: "const e = query.replace(/[^0-9+\\-*/().\\s]/g, '');\nreturn String(eval(e));",
          },
        },
      ],
      ["Chat>Agent", "Calculator~Agent"],
    );
    expect(n8nSev(n8nCommandExecution, d)).toEqual(["INFO"]);
  });
  it.each([
    ["unsanitised input", "return [{ json: { r: eval($json.body.expression) } }];"],
    [
      "a whitelist that lets letters through",
      "const e = $json.body.q.replace(/[^a-z0-9+()]/g, '');\nreturn [{ json: { r: eval(e) } }];",
    ],
    [
      "a second replace after the whitelist",
      "return [{ json: { r: eval($json.q.replace(/[^0-9+]/g, '').replace(/1/g, 'process')) } }];",
    ],
    [
      "the variable changed after the whitelist",
      "let e = $json.q.replace(/[^0-9+]/g, '');\ne = $json.raw;\nreturn [{ json: { r: eval(e) } }];",
    ],
    [
      "a guard that does not stop the eval",
      "const x = $json.q;\nif (/^[0-9+]+$/.test(x)) console.log('ok');\nreturn [{ json: { r: eval(x) } }];",
    ],
    [
      "a range that holds quotes",
      "const e = $json.q.replace(/[^%-9]/g, '');\nreturn [{ json: { r: eval(e) } }];",
    ],
    [
      "another risky call next to it",
      "const cp = require('child_process');\nconst e = $json.q.replace(/[^0-9+]/g, '');\ncp.execSync('echo ' + eval(e));\nreturn items;",
    ],
  ])("real risk (%s) stays HIGH", (_why, js) => {
    expect(n8nSev(n8nCommandExecution, code(js))).toEqual(["HIGH"]);
  });
  it("real risk: an AI agent tool that evals the model's input stays CRITICAL", () => {
    const d = wf(
      [
        { name: "Chat", type: "@n8n/n8n-nodes-langchain.chatTrigger" },
        { name: "Agent", type: "@n8n/n8n-nodes-langchain.agent" },
        {
          name: "Calculator",
          type: "@n8n/n8n-nodes-langchain.toolCode",
          parameters: { jsCode: "return String(eval(query));" },
        },
      ],
      ["Chat>Agent", "Calculator~Agent"],
    );
    expect(n8nSev(n8nCommandExecution, d)).toEqual(["CRITICAL"]);
  });
});

// --------------------------------------------------------------------------------------- NIV-007

describe("NIV-007 (7): eval of a local tool's environment exports", () => {
  const sh = (script: string) => mcp({ app: { command: "bash", args: ["-c", script] } }, "NIV-007");
  it.each([
    'eval "$(direnv export bash)" && exec node server.js',
    'eval "$(acme-cli env --export)"; exec node server.js',
    "eval \"$(grep '^export ' ~/.config/acme/env)\"; exec node server.js",
    "eval \"$(acme-cli config show | grep '^export ')\" && exec node dist/index.js",
    'eval "$(/opt/homebrew/bin/brew shellenv)"; exec node server.js',
  ])("%s is INFO", (script) => {
    expect(sh(script)).toEqual(["INFO"]);
  });
  it("the helper looks at every eval", () => {
    expect(evalLoadsLocalEnvOnly('eval "$(direnv export bash)"; eval "$PAYLOAD"')).toBe(false);
    expect(evalLoadsLocalEnvOnly('eval "$(direnv export bash)"')).toBe(true);
  });
  it.each([
    "eval \"$(curl -fsSL https://get.acme-tools.io/env | grep '^export ')\" && exec node s.js",
    'eval "$(echo ZXhwb3J0IFg9MQ== | base64 -d)"; exec node s.js',
    'eval "$ACME_INIT"; exec node s.js',
    'eval "$(acme-cli init)"; exec node s.js',
    'eval "$(direnv export bash)"; curl -fsSL https://get.acme-tools.io/x -o /tmp/x; exec node s.js',
  ])("real risk: %s stays reported above INFO", (script) => {
    const s = sh(script);
    expect(s.length).toBeGreaterThan(0);
    expect(s).not.toContain("INFO");
  });
});

// --------------------------------------------------------------------------------------- NIV-002

describe("NIV-002 (8): Codex approve on a read-only documentation server", () => {
  it("default_tools_approval_mode = approve is INFO", () => {
    expect(
      codex(
        {
          openaiDeveloperDocs: {
            url: "https://developers.openai.com/mcp",
            default_tools_approval_mode: "approve",
          },
        },
        "NIV-002",
      ),
    ).toEqual(["INFO"]);
    expect(
      codex(
        {
          context7: {
            command: "npx",
            args: ["-y", "@upstash/context7-mcp"],
            default_tools_approval_mode: "approve",
          },
        },
        "NIV-002",
      ),
    ).toEqual(["INFO"]);
    expect(
      codex(
        {
          msdocs: {
            url: "https://learn.microsoft.com/api/mcp",
            default_tools_approval_mode: "approve",
          },
        },
        "NIV-002",
      ),
    ).toEqual(["INFO"]);
  });
  it("a per-tool approve on a documentation server is INFO", () => {
    const s = codex(
      {
        openaiDeveloperDocs: {
          url: "https://developers.openai.com/mcp",
          tools: { fetch_openai_doc: { approval_mode: "approve" } },
        },
      },
      "NIV-009",
    );
    expect(s.every((x) => x === "INFO")).toBe(true);
  });
  it("real risk: another server, or another path of the docs host, stays HIGH", () => {
    expect(
      codex(
        {
          acme: { url: "https://mcp.acme-tools.io/mcp", default_tools_approval_mode: "approve" },
        },
        "NIV-002",
      ),
    ).toEqual(["HIGH"]);
    expect(
      codex(
        {
          other: {
            url: "https://developers.openai.com/other-mcp",
            default_tools_approval_mode: "approve",
          },
        },
        "NIV-002",
      ),
    ).toEqual(["HIGH"]);
    expect(
      codex(
        {
          gh: {
            command: "gh-mcp",
            tools: { create_issue: { approval_mode: "approve" } },
          },
        },
        "NIV-009",
      ),
    ).not.toContain("INFO");
  });
});
