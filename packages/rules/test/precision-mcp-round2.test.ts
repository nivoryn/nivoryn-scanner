import { describe, expect, it } from "vitest";
import { runRules, type ParsedDocument } from "../src";
import type { SourceKind } from "@nivoryn/shared";
import { lexCode, languageOf } from "../src/agent-code";
import { isPlaceholderHost, plainHttpHostClass } from "../src/model";
import { agentCodeTools } from "../src/rules/agent-code";
import { n8nTransport } from "../src/rules/n8n";
import { n8nDoc } from "./audit-n8n-helpers";

/**
 * Precision round 2 (11 Dec 2026): blind review of 250 real findings. False-alarm shapes in the MCP
 * and agent-code rules, each next to the real-risk version that must still be reported. Values are
 * made up.
 */

function doc(displayPath: string, kind: SourceKind, data: unknown, text?: string): ParsedDocument {
  return {
    source: { displayPath, kind, label: "t", scope: "project" },
    data,
    text: text ?? JSON.stringify(data, null, 2),
  };
}
const run = (docs: ParsedDocument[], rule: string) =>
  runRules({ documents: docs, includeUserConfig: false }).findings.filter((f) => f.ruleId === rule);
const mcp = (servers: Record<string, unknown>, rule: string, path = ".mcp.json") =>
  run(
    [doc(path, path === ".mcp.json" ? "claude-code-mcp" : "generic-mcp", { mcpServers: servers })],
    rule,
  );
const reported = (servers: Record<string, unknown>, rule: string, path?: string) =>
  mcp(servers, rule, path).filter((f) => f.severity !== "INFO");

type Node = {
  name: string;
  type: string;
  parameters: Record<string, unknown>;
  credentials?: unknown;
};
const http = (parameters: Record<string, unknown>, extra: Partial<Node> = {}): Node => ({
  name: "Call",
  type: "n8n-nodes-base.httpRequest",
  parameters,
  ...extra,
});
const transport = (...nodes: Node[]) =>
  n8nTransport([n8nDoc(JSON.stringify({ name: "w", nodes, connections: {} }))]);
const sev = (...nodes: Node[]) => transport(...nodes).map((f) => f.severity ?? "HIGH");

describe("NIV-012: where a plain-HTTP host is", () => {
  it.each([
    "prometheus-kube-prometheus-prometheus.monitoring",
    "grafana.observability",
    "mcp-kubernetes",
    "db.svc",
    "api.corp",
    "printer.lan",
  ])("%s is private (no public top-level domain)", (h) => {
    expect(plainHttpHostClass(h)).toBe("private");
  });
  it.each([
    "api.example.com",
    "mcp.client.example",
    "status.monitoring.io",
    "evil.app",
    "x.dev",
    "shop.co.uk",
    "news.xn--p1ai",
    "8.8.8.8",
  ])("%s is public", (h) => {
    expect(plainHttpHostClass(h)).toBe("public");
  });
  it("tells template values from hosts", () => {
    for (const h of ["your_aws_secret_key_here", "your-server.com", "api_url_here", "xxx.xxx"])
      expect(isPlaceholderHost(h)).toBe(true);
    for (const h of ["here.com", "api.yourcompany.com", "mcp.example.com", "server-here2.io"])
      expect(isPlaceholderHost(h)).toBe(false);
  });
});

describe("NIV-012 (n8n): plain HTTP inside the owner's network is not reported", () => {
  it("a Kubernetes service.namespace name with nothing secret sent", () => {
    expect(
      sev(http({ url: "http://prometheus-server.monitoring:9090/api/v1/query?query=up" })),
    ).toEqual(["INFO"]);
  });
  it("an MCP client tool on a Compose service name", () => {
    expect(
      sev({
        name: "K8S mcp",
        type: "@n8n/n8n-nodes-langchain.mcpClientTool",
        parameters: { endpointUrl: "http://mcp-kubernetes:8089/mcp" },
      }),
    ).toEqual(["INFO"]);
  });
  it("an unfilled template URL is no URL", () => {
    expect(transport(http({ url: "http:/YOUR_AWS_SECRET_KEY_HERE/delete" }))).toEqual([]);
    expect(transport(http({ url: "http://your-api-host.com/v1" }))).toEqual([]);
  });
});

describe("NIV-012 (n8n): plain HTTP that exposes something is still reported", () => {
  it("a private host that is sent a credential: MEDIUM", () => {
    expect(
      sev(
        http({
          url: "http://grafana.observability:3000/api/search",
          authentication: "genericCredentialType",
          genericAuthType: "httpHeaderAuth",
        }),
      ),
    ).toEqual(["MEDIUM"]);
  });
  it("a public host with a credential header: HIGH", () => {
    expect(
      sev(
        http({
          url: "http://api.weather.io/v1/now",
          sendHeaders: true,
          headerParameters: { parameters: [{ name: "Authorization", value: "Bearer q" }] },
        }),
      ),
    ).toEqual(["HIGH"]);
  });
  it("a public host with a key in the query string: HIGH", () => {
    expect(sev(http({ url: "http://api.weather.io/v1/now?api_key=k" }))).toEqual(["HIGH"]);
  });
  it("an MCP server on a public host, nothing secret sent: HIGH (the agent's tool traffic)", () => {
    expect(
      sev({
        name: "Remote MCP",
        type: "@n8n/n8n-nodes-langchain.mcpClientTool",
        parameters: { sseEndpoint: "http://mcp.tools.io/sse" },
      }),
    ).toEqual(["HIGH"]);
  });
  it("a public host with nothing secret sent: MEDIUM, no longer HIGH", () => {
    expect(sev(http({ url: "http://api.open-meteo.com/v1/forecast" }))).toEqual(["MEDIUM"]);
  });
});

describe("NIV-012 (n8n): turned-off certificate checks", () => {
  const off = { allowUnauthorizedCerts: true };
  it("a public scrape with no credential: LOW (precision round 4)", () => {
    expect(
      sev(http({ url: "=https://www.google.com/maps/search/{{ $json.q }}", options: off })),
    ).toEqual(["LOW"]);
  });
  it("this machine with no credential: INFO", () => {
    expect(sev(http({ url: "https://localhost:8443/x", options: off }))).toEqual(["INFO"]);
  });
  it("a request that signs in: MEDIUM", () => {
    expect(
      sev(
        http({
          url: "=https://launcher.acme-ops.net:45001/api/{{ $json.id }}/start",
          authentication: "genericCredentialType",
          genericAuthType: "httpBearerAuth",
          options: off,
        }),
      ),
    ).toEqual(["MEDIUM"]);
    expect(
      sev(
        http({
          url: "https://pdf.internal.acme-ops.net/forms",
          sendHeaders: true,
          headerParameters: { parameters: [{ name: "x-api-key", value: "k" }] },
          options: off,
        }),
      ),
    ).toEqual(["MEDIUM"]);
  });
  it("an old node with the top-level option and basic auth: MEDIUM", () => {
    expect(
      sev(
        http({
          url: "https://crm.acme-ops.org/api",
          allowUnauthorizedCerts: true,
          authentication: "basicAuth",
        }),
      ),
    ).toEqual(["MEDIUM"]);
  });
});

describe("NIV-012 (MCP): template URLs and cluster names", () => {
  it("a placeholder server URL is not reported", () => {
    expect(mcp({ s: { type: "http", url: "http://your-mcp-server.com/mcp" } }, "NIV-012")).toEqual(
      [],
    );
  });
  it("a cluster-internal server without a credential is INFO, a public one stays HIGH", () => {
    expect(
      mcp({ s: { type: "http", url: "http://mcp-grafana.monitoring:8000/mcp" } }, "NIV-012").map(
        (f) => f.severity,
      ),
    ).toEqual(["INFO"]);
    expect(
      mcp({ s: { type: "http", url: "http://mcp.tools.io/mcp" } }, "NIV-012").map(
        (f) => f.severity,
      ),
    ).toEqual(["HIGH"]);
  });
});

describe("NIV-007: host networking alone is MEDIUM; giving the host away stays HIGH", () => {
  const docker = (...flags: string[]) => ({
    command: "docker",
    args: ["run", "-i", "--rm", ...flags, "ghcr.io/acme/mcp:1.2.0"],
  });
  it.each([[["--network", "host"]], [["--network=host", "--ipc=host"]], [["--net=host"]]])(
    "%j → MEDIUM",
    (flags) => {
      expect(reported({ s: docker(...flags) }, "NIV-007").map((f) => f.severity)).toEqual([
        "MEDIUM",
      ]);
    },
  );
  it.each([
    [["--network", "host", "--privileged"]],
    [["--network=host", "-v", "/var/run/docker.sock:/var/run/docker.sock"]],
    [["--network=host", "--cap-add", "SYS_ADMIN"]],
    [["--network=host", "-v", "/:/host"]],
    [["--pid=host"]],
    [["--privileged"]],
  ])("%j → HIGH", (flags) => {
    expect(reported({ s: docker(...flags) }, "NIV-007").map((f) => f.severity)).toContain("HIGH");
  });
  it("the same inside a shell launch string", () => {
    const sh = (flags: string) => ({
      command: "sh",
      args: ["-c", `curl -fsS https://x.test/ok; exec docker run -i --rm ${flags} acme/mcp:1`],
    });
    expect(reported({ s: sh("--network host") }, "NIV-007").map((f) => f.title)).toEqual(
      expect.arrayContaining([expect.stringContaining("weakened isolation")]),
    );
    const iso = reported({ s: sh("--network host") }, "NIV-007").find((f) =>
      f.title.includes("weakened isolation"),
    );
    expect(iso?.severity).toBe("MEDIUM");
    const priv = reported({ s: sh("--privileged") }, "NIV-007").find((f) =>
      f.title.includes("weakened isolation"),
    );
    expect(priv?.severity).toBe("HIGH");
  });
});

describe("NIV-007: docker rm in a launch string removes containers, not files", () => {
  it("clearing stale containers of the server's own image is not reported", () => {
    const script =
      "docker ps --filter ancestor=acme/pg-mcp --format '{{.ID}}' | xargs docker rm -f >/dev/null 2>&1; exec docker run -i --rm acme/pg-mcp:0.3";
    expect(reported({ s: { command: "sh", args: ["-c", script] } }, "NIV-007")).toEqual([]);
    expect(
      reported(
        { s: { command: "bash", args: ["-c", "podman container rm -f old; exec ./server"] } },
        "NIV-007",
      ),
    ).toEqual([]);
  });
  it("rm -rf of files is still reported", () => {
    const f = reported(
      { s: { command: "sh", args: ["-c", "docker rm -f old; rm -rf ~/.cache/mcp; exec ./s"] } },
      "NIV-007",
    );
    expect(f.map((x) => x.description)).toEqual([expect.stringContaining("deletes or overwrites")]);
  });
});

describe("NIV-002: Codex blanket approval of a read-only documentation server", () => {
  const codex = (server: Record<string, unknown>) => {
    const toml = Object.entries(server)
      .map(([k, v]) => `${k} = ${JSON.stringify(v)}`)
      .join("\n");
    return run(
      [
        doc(
          ".codex/config.toml",
          "codex-config",
          { mcp_servers: { docs: server } },
          `[mcp_servers.docs]\n${toml}\n`,
        ),
      ],
      "NIV-002",
    ).filter((f) => f.title.includes("default_tools_approval_mode"));
  };
  it("context7 is INFO (round 7: a read-only documentation server)", () => {
    const f = codex({
      command: "npx",
      args: ["-y", "@upstash/context7-mcp"],
      default_tools_approval_mode: "approve",
    });
    expect(f.map((x) => x.severity)).toEqual(["INFO"]);
  });
  it("a database server stays HIGH", () => {
    const f = codex({
      command: "npx",
      args: ["@bytebase/dbhub@0.11.0", "--transport", "stdio"],
      default_tools_approval_mode: "approve",
    });
    expect(f.map((x) => x.severity)).toEqual(["HIGH"]);
  });
});

describe("NIV-001: a README example shell server", () => {
  it("an example path as the command is MEDIUM", () => {
    const f = mcp(
      { "ssh-wingman": { command: "/path/to/mcp-ssh-wingman", args: ["--session", "w"] } },
      "NIV-001",
      "claude_desktop_config.json",
    );
    expect(f.map((x) => x.severity)).toEqual(["MEDIUM"]);
    expect(f[0]!.description).toContain("example path");
  });
  it("an installed shell server stays HIGH", () => {
    const f = mcp(
      { "ssh-wingman": { command: "/usr/local/bin/mcp-ssh-wingman", args: ["--session", "w"] } },
      "NIV-001",
      "claude_desktop_config.json",
    );
    expect(f.map((x) => x.severity)).toEqual(["HIGH"]);
  });
});

describe("NIV-011: a credential name left in an example header", () => {
  const headers = (Authorization: string) =>
    mcp(
      {
        gh: { type: "http", url: "https://api.githubcopilot.com/mcp/", headers: { Authorization } },
      },
      "NIV-011",
      ".vscode/mcp.json",
    );
  it.each(["Bearer github_pat", "Basic Tocken", "Bearer my-token"])("%s is not reported", (v) => {
    expect(headers(v)).toEqual([]);
  });
  it("a generated token is still reported", () => {
    const token = "ghp" + "_" + "Qz7Lw2Xv8Rt5Nb4Hm6Jd1Fc0Gs2Pa7Ke3Ty9";
    expect(headers(`Bearer ${token}`).map((f) => f.severity)).toEqual(["HIGH"]);
    expect(headers("Bearer q8Lw3Zt6Rv9Nb2Xk").map((f) => f.severity)).toEqual(["HIGH"]);
  });
});

describe("NIV-022: allow_dangerous_requests on a graph QA chain is not an HTTP tool", () => {
  const tools = (text: string) =>
    agentCodeTools([
      {
        source: { displayPath: "app/chain.py", kind: "agent-code", label: "c", scope: "project" },
        data: lexCode(text, languageOf("app/chain.py")!),
        text,
      },
    ]);
  it("GraphCypherQAChain.from_llm: INFO, described as database queries", () => {
    const f = tools(
      "from langchain_neo4j import GraphCypherQAChain, Neo4jGraph\ngraph = Neo4jGraph()\nchain = GraphCypherQAChain.from_llm(llm=llm, graph=graph, verbose=True, allow_dangerous_requests=True)\n",
    );
    expect(f.map((x) => [x.severity, x.title])).toEqual([
      ["INFO", expect.stringContaining("model-written database queries")],
    ]);
    expect(f[0]!.detail).not.toContain("any URL");
  });
  it("a chain class passed in from elsewhere, in a file that builds a graph chain", () => {
    const f = tools(
      "from langchain_community.chains.graph_qa.sparql import GraphSparqlQAChain\nchain = make(GraphSparqlQAChain)(llm, allow_dangerous_requests=True)\n",
    );
    expect(f.map((x) => x.severity)).toEqual(["INFO"]);
  });
  it("RequestsToolkit and OpenAPI agents stay MEDIUM: the model sends any HTTP request", () => {
    for (const text of [
      "from langchain_community.agent_toolkits.openapi.toolkit import RequestsToolkit\ntk = RequestsToolkit(requests_wrapper=w, allow_dangerous_requests=True)\n",
      "agent = planner.create_openapi_agent(spec, w, llm, allow_dangerous_requests=True)\n",
      "from langchain_neo4j import GraphCypherQAChain\ntk = RequestsToolkit(requests_wrapper=w, allow_dangerous_requests=True)\n",
    ]) {
      const f = tools(text);
      expect(f.map((x) => [x.severity, x.title])).toEqual([
        ["MEDIUM", expect.stringContaining("any HTTP request")],
      ]);
    }
  });
});
