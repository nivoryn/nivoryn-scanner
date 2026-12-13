import { describe, expect, it } from "vitest";
import { runRules, type ParsedDocument } from "../src";
import type { SourceKind } from "@nivoryn/shared";

/**
 * Precision round 4 (12 Dec 2026), settings, permissions and MCP. Two blind reviewers judged false:
 * plain Write/Edit in a project command's allowed-tools, Glob(**), a read-only Codex review profile,
 * known_hosts lookups, test-name filters, Docker socket folders and a fixed sed edit called
 * credential access, a "deploy-services-reader" tool, a local editor's
 * tools, a product's default password for a localhost install, and NODE_TLS_REJECT_UNAUTHORIZED on a
 * Python server. Each false-alarm test sits next to the real risk of the same shape. Servers
 * marked "disabled" in clients that have no such key keep their severity and say why. Values are
 * made up.
 */

function doc(
  displayPath: string,
  kind: SourceKind,
  data: unknown,
  extra: Partial<ParsedDocument> = {},
): ParsedDocument {
  return {
    source: { displayPath, kind, label: "t", scope: "project" },
    data,
    text: JSON.stringify(data, null, 2),
    ...extra,
  };
}
const run = (docs: ParsedDocument[], rule: string) =>
  runRules({ documents: docs, includeUserConfig: false }).findings.filter((f) => f.ruleId === rule);
const lines = (docs: ParsedDocument[], rule: string) =>
  run(docs, rule).map((f) => `${f.severity} ${f.title}`);
const allow = (rule: string, ...rules: string[]) =>
  lines(
    [doc(".claude/settings.local.json", "claude-code-settings", { permissions: { allow: rules } })],
    rule,
  );
const mcp = (servers: Record<string, unknown>, rule: string, path = ".mcp.json") =>
  lines([doc(path, "claude-code-mcp", { mcpServers: servers })], rule);
const severities = (l: string[]) => l.map((x) => x.split(" ")[0]);

/** A slash command whose frontmatter grants these tools. */
function command(name: string, tools: string[]): ParsedDocument {
  return doc(
    `.claude/commands/${name}.md`,
    "agent-instructions",
    { "allowed-tools": tools },
    { grant: { kind: "command", name: `/${name}`, tools } },
  );
}

describe("NIV-003: file changes inside the project", () => {
  it("plain Write/Edit in a command's allowed-tools is a note", () => {
    const l = lines([command("write-plan", ["Read", "Write", "Edit", "Glob"])], "NIV-003");
    expect(severities(l)).toEqual(["INFO", "INFO"]);
  });

  it("stays LOW when the same command also grants a path outside the project", () => {
    const l = lines([command("sync-home", ["Write", "Read(~/**)"])], "NIV-003");
    expect(l).toContain('LOW File changes are auto-approved while /sync-home runs ("Write")');
    expect(l.some((x) => x.startsWith("HIGH ") && x.includes("Read(~/**)"))).toBe(true);
  });

  it("Glob and Grep over the project are notes, not broad access", () => {
    expect(severities(allow("NIV-003", "Glob(**)", "Grep(**)"))).toEqual(["INFO", "INFO"]);
  });

  it("keeps the real broad grants", () => {
    expect(severities(allow("NIV-003", "Edit(**)"))).toEqual(["HIGH"]);
    expect(severities(allow("NIV-003", "Write(~/**)"))).toEqual(["HIGH"]);
    expect(severities(allow("NIV-003", "Grep(//**)"))).toEqual(["HIGH"]);
    expect(severities(allow("NIV-003", "Glob(~/**)"))).toEqual(["LOW"]);
  });
});

describe("NIV-002: an opt-in Codex profile with a read-only sandbox", () => {
  const codex = (data: unknown) =>
    lines([doc(".codex/config.toml", "codex-config", data)], "NIV-002");

  it("approval never under read-only is a note", () => {
    expect(
      severities(
        codex({ profiles: { review: { approval_policy: "never", sandbox_mode: "read-only" } } }),
      ),
    ).toEqual(["INFO"]);
  });

  // Codex 0.134+ ignores [profiles.*] tables and the selector (developers.openai.com/codex/config-advanced),
  // so a legacy table stays a note whatever its sandbox; the base config keeps its severity.
  it("legacy tables are notes even with a writable sandbox or when selected; the base file is not", () => {
    expect(
      severities(
        codex({
          profiles: { fast: { approval_policy: "never", sandbox_mode: "workspace-write" } },
        }),
      ),
    ).toEqual(["INFO"]);
    expect(
      severities(
        codex({
          profile: "review",
          profiles: { review: { approval_policy: "never", sandbox_mode: "read-only" } },
        }),
      ),
    ).toEqual(["INFO"]);
    expect(
      severities(codex({ approval_policy: "never", sandbox_mode: "workspace-write" })),
    ).toEqual(["MEDIUM"]);
  });
});

// Precision round 5: a profile file (~/.codex/<name>.config.toml) applies only with --profile <name>.
describe("NIV-002: a Codex profile file the user must opt into", () => {
  const profile = (data: unknown) =>
    lines([doc("~/.codex/yolo.config.toml", "codex-config", data)], "NIV-002");

  it("never with the workspace sandbox kept is a note that names --profile", () => {
    const data = { approval_policy: "never", sandbox_mode: "workspace-write" };
    expect(severities(profile(data))).toEqual(["INFO"]);
    const [f] = run([doc("~/.codex/yolo.config.toml", "codex-config", data)], "NIV-002");
    expect(f!.description).toContain("--profile yolo");
  });

  it("stays reported, one level lower than the base file, when it also turns the sandbox off", () => {
    const base = severities(
      lines(
        [
          doc(".codex/config.toml", "codex-config", {
            approval_policy: "never",
            sandbox_mode: "danger-full-access",
          }),
        ],
        "NIV-002",
      ),
    );
    const f = severities(profile({ approval_policy: "never", sandbox_mode: "danger-full-access" }));
    expect(base).toEqual(["CRITICAL"]);
    expect(f).toEqual(["HIGH"]);
  });
});

describe("NIV-004: rules that name a credential place without reading a secret", () => {
  it.each([
    'PowerShell(ssh-keygen -F "10.0.0.7" -f "$env:USERPROFILE\\.ssh\\known_hosts")',
    "Bash(ssh-keygen -R build-box -f ~/.ssh/known_hosts)",
    'Bash(.venv/bin/pytest tests/api -k "login or password or credentials" -q)',
    'Bash(npx playwright test specs/auth.spec.js --grep "rejects bad credentials")',
    "Read(//Users/sam/.docker/run/**)",
    "Bash(sed -i 's/VECTOR_STORE=chroma/VECTOR_STORE=memory/' .env)",
    "Bash(sed -i.bak 's/^PORT=3000/PORT=3001/' .env.local)",
  ])("%s is not reported", (r) => {
    expect(allow("NIV-004", r)).toEqual([]);
  });

  // Round 6: one exact command that reads a credential file on this machine is LOW.
  it.each([
    "Bash(ssh-keygen -y -f ~/.ssh/id_ed25519)",
    "Bash(sed -i 's/API_KEY=old/API_KEY=new/' .env)",
    "Bash(sed -n 's/PORT=3000/PORT=3001/p' .env)",
    "Bash(sed -i 's/PORT=1/PORT=2/' .env && cat .env)",
    'Bash(cat ~/.ssh/credentials; pytest -k "x")',
  ])("%s stays reported (LOW)", (r) => {
    expect(severities(allow("NIV-004", r))).toEqual(["LOW"]);
  });

  it.each([
    "Read(~/.docker/config.json)",
    "Read(~/.docker/**)",
    'Bash(source app/.env 2>/dev/null; curl -s -H "X-API-KEY: $ACME_KEY" https://api.example.com/v1/token)',
    "Bash(git commit -m \"$\\(cat <<''EOF'' fix: playwright test for bad credentials EOF\\)\")",
  ])("%s stays HIGH", (r) => {
    expect(severities(allow("NIV-004", r))).toEqual(["HIGH"]);
  });

  it("a key path handed to the program it starts is LOW, and printing it is not", () => {
    expect(
      severities(allow("NIV-004", "Bash(DEPLOY_KEY=~/.ssh/id_ed25519_ci uv run pytest:*)")),
    ).toEqual(["LOW"]);
    // Round 6: exact commands that print on this machine are LOW.
    expect(severities(allow("NIV-004", "Bash(DEPLOY_KEY=~/.ssh/id_ed25519_ci printenv)"))).toEqual([
      "LOW",
    ]);
    expect(
      severities(allow("NIV-004", "Bash(DEPLOY_KEY=~/.ssh/id_ed25519_ci cat ~/.ssh/id_rsa)")),
    ).toEqual(["LOW"]);
    expect(severities(allow("NIV-004", "Bash(DEPLOY_KEY=~/.ssh/id_ed25519_ci cat:*)"))).toEqual([
      "HIGH",
    ]);
  });

  it("an MCP launch that sources .env for its own key is LOW, one that prints it stays HIGH", () => {
    const launch = (line: string) =>
      severities(mcp({ search: { command: "bash", args: ["-c", line] } }, "NIV-004"));
    expect(launch("set -a; source ./.env 2>/dev/null; set +a; exec npx -y search-mcp")).toEqual([
      "LOW",
    ]);
    expect(launch("source ./.env 2>/dev/null; printenv; exec npx -y search-mcp")).toEqual(["HIGH"]);
  });
});

describe("servers marked off in a client that has no off switch", () => {
  // Reviewers read "disabled": true as off. These clients have no such key and start the server
  // (model.ts, ignoresOffSwitch, with the documentation links), so the finding keeps its severity
  // and says so.
  const off = { disabled: true, command: "npx", args: ["-y", "@acme/tracker-mcp"] };
  const niv006 = (server: Record<string, unknown>, path: string) =>
    run([doc(path, "claude-code-mcp", { mcpServers: { tracker: server } })], "NIV-006");

  it.each([
    [".mcp.json", "Claude Code", "disabledMcpjsonServers"],
    ["claude_desktop_config.json", "Claude Desktop", "remove the entry"],
    [".cursor/mcp.json", "Cursor", "Cursor's MCP settings"],
    [".vscode/mcp.json", "VS Code", "remove the entry"],
  ])("in %s keep their severity and name %s", (path, client, remedy) => {
    const [f] = niv006(off, path);
    expect(f!.severity).toBe("MEDIUM");
    expect(f!.description).toContain(
      `The entry is marked "disabled", but ${client} ignores that key and still starts the server;`,
    );
    expect(f!.description).toContain(remedy);
  });

  it('say "enabled": false when that is the key used', () => {
    const [f] = niv006({ ...off, disabled: undefined, enabled: false }, ".mcp.json");
    expect(f!.severity).toBe("MEDIUM");
    expect(f!.description).toContain('marked "enabled": false, but Claude Code ignores');
  });

  it("carry no such sentence when on, and are skipped where the client honours the key", () => {
    const [on] = niv006({ ...off, disabled: false }, ".mcp.json");
    expect(on!.severity).toBe("MEDIUM");
    expect(on!.description).not.toContain("ignores that key");
    expect(niv006(off, ".roo/mcp.json")).toEqual([]);
  });
});

describe("NIV-009: readers and local editors", () => {
  it("a tool named as a reader reads, even with deploy in its name", () => {
    expect(allow("NIV-009", "mcp__netlify__netlify-deploy-services-reader")).toEqual([]);
    expect(allow("NIV-009", "mcp__vercel__deployments_list")).toEqual([]);
  });

  it("the writer next to it, and change verbs before list, are still reported", () => {
    expect(allow("NIV-009", "mcp__netlify__netlify-deploy-services-updater")).toHaveLength(1);
    expect(allow("NIV-009", "mcp__netlify__deploy_site")).toHaveLength(1);
    expect(allow("NIV-009", "mcp__trello__create_list")).toHaveLength(1);
  });

  it("changes in a local editor's project are LOW, its code execution is not", () => {
    const codex = (tool: string) =>
      severities(
        lines(
          [
            doc(".codex/config.toml", "codex-config", {
              mcp_servers: {
                "unity-editor": {
                  url: "https://relay.example.dev/mcp/p/abc123",
                  tools: { [tool]: { approval_mode: "approve" } },
                },
              },
            }),
          ],
          "NIV-009",
        ),
      );
    expect(codex("gameobject-destroy")).toEqual(["LOW"]);
    expect(codex("script-execute")).toEqual(["MEDIUM"]);
    expect(severities(allow("NIV-009", "mcp__godot__write_file"))).toEqual(["LOW"]);
    // The same tool on a hosted service keeps MEDIUM.
    expect(severities(allow("NIV-009", "mcp__github__delete_issue"))).toEqual(["MEDIUM"]);
  });
});

describe("NIV-011: a product's default password for a local install", () => {
  const server = (url: string, password = "Administrator") => ({
    command: "uv",
    args: ["run", "content-mcp"],
    env: { CMS_URL: url, CMS_USERNAME: "Administrator", CMS_PASSWORD: password },
  });

  it("is a note when every URL is on this machine", () => {
    expect(severities(mcp({ cms: server("http://localhost:8080/cms") }, "NIV-011"))).toEqual([
      "INFO",
    ]);
    expect(
      severities(mcp({ cms: server("http://127.0.0.1:8080/cms", "administrator") }, "NIV-011")),
    ).toEqual(["INFO"]);
  });

  it("stays MEDIUM for a remote host or a password that is not a default", () => {
    expect(severities(mcp({ cms: server("https://cms.example.com") }, "NIV-011"))).toEqual([
      "MEDIUM",
    ]);
    expect(
      severities(mcp({ cms: server("http://localhost:8080", "Tq7#vLm2pX9wKz4") }, "NIV-011")),
    ).toEqual(["MEDIUM"]);
  });
});

describe("NIV-012: NODE_TLS_REJECT_UNAUTHORIZED outside Node.js", () => {
  const tls = (command: string, args: string[]) =>
    severities(
      mcp({ s: { command, args, env: { NODE_TLS_REJECT_UNAUTHORIZED: "0" } } }, "NIV-012"),
    );

  it("is a note for a Python server", () => {
    expect(tls("python", ["-m", "acme_mcp"])).toEqual(["INFO"]);
    expect(tls("uvx", ["acme-mcp"])).toEqual(["INFO"]);
  });

  it("stays MEDIUM for Node.js and unknown launchers", () => {
    expect(tls("npx", ["-y", "acme-mcp"])).toEqual(["MEDIUM"]);
    expect(tls("node", ["server.js"])).toEqual(["MEDIUM"]);
    expect(tls("./start.sh", [])).toEqual(["MEDIUM"]);
  });
});

describe("Codex model providers on a private network", () => {
  const provider = (base_url: string) =>
    lines(
      [
        {
          ...doc("config.toml", "codex-config", { model_providers: { m: { base_url } } }),
          source: {
            displayPath: "~/.codex/config.toml",
            kind: "codex-config",
            label: "t",
            scope: "user",
          },
        },
      ],
      "NIV-005",
    );

  it("a Compose service name is not an outside host", () => {
    expect(provider("http://ollama:11434/v1")).toEqual([]);
  });

  it("a public host is still reported", () => {
    expect(provider("http://llm.example.com/v1")).toHaveLength(1);
  });
});
