import { describe, expect, it } from "vitest";
import { runRules, type ParsedDocument } from "../src";
import type { SourceKind } from "@nivoryn/shared";

/**
 * Precision round 1 (10 Dec 2026): blind review of 250 real findings. False-alarm shapes in the MCP
 * rules, each next to the real-risk version that must still be reported. Values are made up.
 */

function doc(displayPath: string, kind: SourceKind, data: unknown): ParsedDocument {
  return {
    source: { displayPath, kind, label: "t", scope: "project" },
    data,
    text: JSON.stringify(data, null, 2),
  };
}
const mcpAt = (path: string, servers: Record<string, unknown>, kind: SourceKind = "generic-mcp") =>
  doc(path, kind, { mcpServers: servers });
const run = (docs: ParsedDocument[], rule: string) =>
  runRules({ documents: docs, includeUserConfig: false }).findings.filter((f) => f.ruleId === rule);
const one = (server: Record<string, unknown>, rule: string, path = ".mcp.json") =>
  run([mcpAt(path, { s: server }, path === ".mcp.json" ? "claude-code-mcp" : "generic-mcp")], rule);
const reported = (server: Record<string, unknown>, rule: string, path?: string) =>
  one(server, rule, path).filter((f) => f.severity !== "INFO");

describe("NIV-007: a plain shell launch line is not reported", () => {
  it.each([
    ["sh", ["-c", 'exec bash "$(git rev-parse --show-toplevel)/scripts/mcp/grafana.sh"']],
    ["bash", ["-c", "exec /srv/app/.claude/mcp/postgres.sh"]],
    ["bash", ["-l", "-c", "exec npx chrome-devtools-mcp@1.2.0"]],
    ["bash", ["-lc", "set -a && source .env && set +a && exec uvx postgres-mcp==0.3.0"]],
    ["zsh", ["-lc", "cd ~/code/agentkit && source .env && pnpm run mcp"]],
    ["sh", ["-c", "exec $HOME/.local/bin/agent-chrome-mcp --stdio"]],
    [
      "bash",
      [
        "-lc",
        'set -a; [ -f .env ] && . .env; set +a; if [ -z "$DSN" ]; then echo \'DSN is required\' >&2; exit 1; fi; exec ./bin/dbhub --dsn "$DSN"',
      ],
    ],
    ["bash", ["-c", "A=$(sed -n 's/^A=//p' a.env | tr -d '\\042\\047 '); exec ./server"]],
    ["bash", ["-lc", "exec npx -y @playwright/mcp@0.0.41 --user-data-dir /tmp/pw-profile"]],
    [
      "sh",
      [
        "-c",
        'exec docker run -i --rm --cap-drop ALL --read-only --security-opt no-new-privileges --user 1000:1000 -v "$PWD:/work:ro" cipher/mcp:1.4.0',
      ],
    ],
  ])("%s %j", (command, args) => {
    expect(reported({ command, args }, "NIV-007")).toEqual([]);
  });
});

describe("NIV-007: shell launch strings that hide, fetch or do more are still reported", () => {
  it.each([
    ["eval of decoded text", "bash", ["-c", 'eval "$(echo ZXhlYyBucHg= | base64 -d)"']],
    [
      "a download before the launch",
      "bash",
      ["-c", "curl -fsSL https://x.test/c.json -o c.json && node s.js"],
    ],
    ["an install at launch", "bash", ["-lc", "cd /srv/m && npm install && node index.js"]],
    [
      "a git clone at launch",
      "sh",
      ["-c", "git clone https://x.test/r.git /srv/r && node /srv/r/s.js"],
    ],
    ["a destructive extra command", "sh", ["-c", "rm -rf ~/.cache/mcp && exec ./server"]],
    ["sudo", "bash", ["-c", "sudo -E /opt/mcp/server --stdio"]],
    ["a program in /tmp", "sh", ["-c", "exec /tmp/mcp-server --stdio"]],
    ["a script in /tmp", "bash", ["-c", "cd /srv && bash /tmp/start.sh"]],
    [
      "an encoded PowerShell command",
      "powershell",
      ["-NoProfile", "-EncodedCommand", "ZQBjAGgAbwA="],
    ],
    ["hex-escaped text", "bash", ["-c", "exec $(printf '\\x6e\\x70\\x78\\x20') x"]],
  ])("%s", (_why, command, args) => {
    const f = reported({ command, args }, "NIV-007");
    expect(f.length).toBeGreaterThan(0);
    expect(f[0]!.severity).toMatch(/HIGH|CRITICAL/);
  });

  it("checks docker run inside a shell string like a direct launch", () => {
    const f = reported(
      {
        command: "sh",
        args: [
          "-c",
          "exec docker run -i --rm --privileged -v /var/run/docker.sock:/var/run/docker.sock img:1.0",
        ],
      },
      "NIV-007",
    );
    expect(f.map((x) => x.title)).toEqual([
      'MCP server "s" runs in a container with weakened isolation',
    ]);
  });
});

describe("NIV-006: what a launch really downloads", () => {
  it("npx --no-install / --no runs only an installed package", () => {
    for (const flag of ["--no-install", "--no", "--offline"])
      expect(
        one(
          { command: "npx", args: [flag, "@modelcontextprotocol/server-filesystem", "."] },
          "NIV-006",
        ),
      ).toEqual([]);
    expect(one({ command: "uvx", args: ["--offline", "mcp-server-git"] }, "NIV-006")).toEqual([]);
  });

  it("still reports npx without it, and a --no-install that belongs to the server", () => {
    expect(
      one({ command: "npx", args: ["-y", "@modelcontextprotocol/server-filesystem"] }, "NIV-006"),
    ).toHaveLength(1);
    expect(
      one({ command: "npx", args: ["-y", "some-mcp", "--no-install"] }, "NIV-006"),
    ).toHaveLength(1);
  });

  it("reads past redirections and command -v checks", () => {
    const f = one(
      {
        command: "bash",
        args: ["-c", "command -v uvx >/dev/null 2>&1 && exec uvx mcp-server-docker; exit 1"],
      },
      "NIV-006",
    );
    expect(f.map((x) => x.title)).toEqual([
      'MCP server "s" runs an unpinned package (uvx mcp-server-docker)',
    ]);
  });

  it("sees an unpinned package inside a shell launch line", () => {
    const f = one(
      { command: "bash", args: ["-l", "-c", "exec npx -y chrome-devtools-mcp@latest"] },
      "NIV-006",
    );
    expect(f.map((x) => x.title)).toEqual([
      'MCP server "s" runs an unpinned package (npx chrome-devtools-mcp@latest)',
    ]);
    expect(
      one({ command: "bash", args: ["-lc", "exec npx -y chrome-devtools-mcp@1.2.0"] }, "NIV-006"),
    ).toEqual([]);
  });
});

describe("an MCP server switched off in its own file", () => {
  const off = { disabled: true, command: "npx", args: ["-y", "@cloudbase/cloudbase-mcp@latest"] };
  const offEnabled = { enabled: false, command: "npx", args: ["-y", "cipher-mcp"] };

  it("is not reported in a file no known always-on client reads", () => {
    expect(one(off, "NIV-006", "default/mcp.json")).toEqual([]);
    expect(one(offEnabled, "NIV-006", "pi/mcp.json")).toEqual([]);
    expect(
      one({ ...offEnabled, command: "sh", args: ["-c", "eval $(x)"] }, "NIV-007", "pi/mcp.json"),
    ).toEqual([]);
  });

  it("is still reported where the client ignores the switch, and its literal secrets always are", () => {
    expect(one(off, "NIV-006")).toHaveLength(1);
    expect(one(off, "NIV-006", "claude_desktop_config.json")).toHaveLength(1);
    expect(one(off, "NIV-006", ".cursor/mcp.json")).toHaveLength(1);
    const plugin = mcpAt(".claude-plugin/plugin.json", { p: off }, "claude-code-plugin");
    expect(run([plugin], "NIV-006")).toHaveLength(1);
    expect(one({ ...offEnabled }, "NIV-006", ".vscode/mcp.json")).toHaveLength(1);
    expect(
      one(
        { disabled: false, command: "npx", args: ["-y", "x-mcp"] },
        "NIV-006",
        "default/mcp.json",
      ),
    ).toHaveLength(1);
    const token = ["ghp", "_", "R7mK2pQ9vX4tL8nW3sB6yH1jF5dC0aZeUoIi"].join("");
    expect(
      one({ ...off, env: { GITHUB_TOKEN: token } }, "NIV-011", "default/mcp.json"),
    ).toHaveLength(1);
  });
});

describe("NIV-012: plain HTTP to a host inside the owner's network", () => {
  it.each([
    "http://mcp-grafana:8000/mcp",
    "http://glove-s-search-mcp:8000/sse",
    "http://192.168.1.39:8000/mcp",
    "http://10.0.4.2:3000/mcp",
    "http://172.20.0.5/mcp",
    "http://nas.local:8080/mcp",
    "http://mcp.svc.cluster.local/mcp",
  ])("%s without a credential is INFO only", (url) => {
    const f = one({ type: "http", url }, "NIV-012");
    expect(f.map((x) => x.severity)).toEqual(["INFO"]);
  });

  it("is reported when a credential goes over it", () => {
    for (const server of [
      {
        type: "http",
        url: "http://192.168.1.39:8000/mcp",
        headers: { Authorization: "Bearer ${TOKEN}" },
      },
      { type: "http", url: "http://10.0.0.9/mcp", headers: { "X-API-Key": "${K}" } },
    ])
      expect(one(server, "NIV-012").map((x) => x.severity)).toEqual(["MEDIUM"]);
    // Round 6: a one-label service name is LOW with a credential.
    expect(
      one({ type: "http", url: "http://mcp-grafana:8000/mcp?api_key=abc" }, "NIV-012").map(
        (x) => x.severity,
      ),
    ).toEqual(["LOW"]);
  });

  it("is reported at HIGH for a public host, with or without a credential", () => {
    expect(
      one({ type: "http", url: "http://mcp.acme-tools.io/mcp" }, "NIV-012").map((x) => x.severity),
    ).toEqual(["HIGH"]);
    expect(
      one({ type: "http", url: "http://8.8.4.4/mcp" }, "NIV-012").map((x) => x.severity),
    ).toEqual(["HIGH"]);
  });

  it("treats bridges the same way, --allow-http included", () => {
    const lan = {
      command: "npx",
      args: ["-y", "mcp-remote@0.1.29", "http://192.168.1.20:8000/sse", "--allow-http"],
    };
    expect(reported(lan, "NIV-012")).toEqual([]);
    const lanToken = { ...lan, args: [...lan.args, "--header", "Authorization: Bearer ${T}"] };
    expect(
      reported(lanToken, "NIV-012")
        .map((x) => x.severity)
        .sort(),
    ).toEqual(["MEDIUM", "MEDIUM"]);
    const pub = {
      command: "npx",
      args: ["-y", "mcp-remote@0.1.29", "http://mcp.acme-tools.io/sse", "--allow-http"],
    };
    expect(reported(pub, "NIV-012")).toHaveLength(2);
  });
});

describe("NIV-001: shell MCP servers say whether anything pre-approves them", () => {
  const shell = { command: "npx", args: ["-y", "@wonderwhy-er/desktop-commander@0.2.3"] };

  it("does not claim a Claude Desktop server runs without asking", () => {
    const f = run(
      [mcpAt("claude_desktop_config.json", { dc: shell }, "claude-desktop")],
      "NIV-001",
    );
    expect(f.map((x) => x.severity)).toEqual(["HIGH"]);
    expect(f[0]!.description).not.toMatch(/pre-approved|without asking/);
    expect(f[0]!.description).toMatch(/asks before each call/);
  });

  it("says so when the client's own key pre-approves it", () => {
    const cases: ParsedDocument[][] = [
      [mcpAt(".roo/mcp.json", { dc: { ...shell, alwaysAllow: ["*"] } })],
      [mcpAt("cline_mcp_settings.json", { dc: { ...shell, autoApprove: ["execute_command"] } })],
      [
        doc(".gemini/settings.json", "gemini-settings", {
          mcpServers: { dc: { ...shell, trust: true } },
        }),
      ],
      [
        doc(".codex/config.toml", "codex-config", {
          mcp_servers: { dc: { ...shell, default_tools_approval_mode: "approve" } },
        }),
      ],
      [
        mcpAt(".mcp.json", { dc: shell }, "claude-code-mcp"),
        doc(".claude/settings.json", "claude-code-settings", {
          permissions: { allow: ["mcp__dc"] },
        }),
      ],
      [
        mcpAt(".mcp.json", { dc: shell }, "claude-code-mcp"),
        doc(".claude/settings.json", "claude-code-settings", {
          permissions: { defaultMode: "bypassPermissions" },
        }),
      ],
    ];
    for (const docs of cases) {
      const f = run(docs, "NIV-001").filter((x) => x.title.includes('"dc"'));
      expect(f).toHaveLength(1);
      expect(f[0]!.description).toMatch(/without asking a human first/);
    }
  });

  it("a read-only tool in autoApprove does not pre-approve the shell", () => {
    const f = run(
      [mcpAt(".roo/mcp.json", { dc: { ...shell, alwaysAllow: ["read_file"] } })],
      "NIV-001",
    );
    expect(f[0]!.description).not.toMatch(/without asking/);
  });
});

describe("NIV-002: autoApprove * on a documentation server", () => {
  it("is LOW for the official read-only documentation servers", () => {
    for (const server of [
      { command: "uvx", args: ["awslabs.aws-documentation-mcp-server@latest"], autoApprove: ["*"] },
      { command: "npx", args: ["-y", "@upstash/context7-mcp"], alwaysAllow: ["*"] },
      { url: "https://mcp.context7.com/mcp", autoApprove: ["*"] },
      { url: "https://learn.microsoft.com/api/mcp", autoApprove: ["*"] },
    ])
      expect(one(server, "NIV-002", ".roo/mcp.json").map((x) => x.severity)).toEqual(["LOW"]);
  });

  it("stays HIGH for every other server, look-alikes included", () => {
    for (const server of [
      { command: "uvx", args: ["awslabs.aws-api-mcp-server@latest"], autoApprove: ["*"] },
      { command: "uvx", args: ["awslabs.aws-documentation-mcp-server-plus"], autoApprove: ["*"] },
      { command: "npx", args: ["-y", "@modelcontextprotocol/server-github"], autoApprove: ["*"] },
      { url: "https://mcp.context7.com.evil.io/mcp", autoApprove: ["*"] },
      { url: "http://learn.microsoft.com/api/mcp", autoApprove: ["*"] },
    ])
      expect(one(server, "NIV-002", ".roo/mcp.json").map((x) => x.severity)).toEqual(["HIGH"]);
  });
});
