import { describe, expect, it } from "vitest";
import { detectSecretFormats, detectSecretMatches } from "@nivoryn/shared";
import { runRules, type ParsedDocument } from "../src";
import { yamlLines } from "../../scanner/src/yaml";

/**
 * Rule regressions from the bug hunt of 12 Dec 2026 (docs/quality/bug-hunt-2026-12-12.md). Each
 * case failed before its fix. Token-shaped values are assembled at run time so the file holds no
 * key-shaped text.
 */

const ANTHROPIC = ["sk", "ant", "api03", "Qm7Lw2Xv8Rt5Nb4Hm6Jd1Fc0Gs2Pa7Zk3y9"].join("-");
const OPENAI = ["sk", "proj", "Zx81kLmQ2pR7vT9wB4nCq3Hj6Ty1Ue0Ws"].join("-");
const GITHUB = ["ghp", "Fq8Lm2Vx7Rt4Wz9Ny5Pc3KdLmQ0sB6hJ1tY"].join("_");

function agent(body: string): ParsedDocument {
  const text = `---\nname: a\ndescription: d\ntools: Read\n---\n${body}\n`;
  return {
    source: {
      displayPath: ".claude/agents/a.md",
      kind: "claude-code-agent",
      label: "t",
      scope: "project",
    },
    data: { name: "a", description: "d", tools: "Read" },
    text,
    frontmatter: {
      values: { name: "a", description: "d", tools: "Read" },
      lines: { name: 2, description: 3, tools: 4 },
      bodyStartLine: 6,
    },
  };
}
const niv011 = (docs: ParsedDocument[]) =>
  runRules({ documents: docs, includeUserConfig: false })
    .findings.filter((f) => f.ruleId === "NIV-011")
    .map((f) => `${f.severity} ${f.title} :${f.evidence[0]?.line}`);

describe("B1: NIV-011 in subagent definitions skips documentation placeholders", () => {
  it.each([
    "Connect with postgres://user:password@localhost:5432/app",
    "Call the API with `Authorization: Bearer xxxxxxxxxxxxxxxx`.",
    "Set OPENAI_API_KEY=sk-your-api-key-goes-here-1234",
    "Keys look like sk-ant-api03-XXXXXXXXXXXXXXXXXXXXXXXXXXXX",
    "Pass `Bearer sk-ant-api03-...` in the header",
  ])("%s is not reported", (body) => {
    expect(niv011([agent(body)])).toEqual([]);
  });

  it("real risk: a real key after a placeholder is reported, on its own line", () => {
    expect(niv011([agent(`Not sk-your-key-here-000000000000 but:\n${OPENAI}`)])).toEqual([
      "HIGH Credential found in agent definition (OpenAI API key) :7",
    ]);
    expect(niv011([agent(`Token: ${GITHUB}`)])).toEqual([
      "HIGH Credential found in agent definition (GitHub token) :6",
    ]);
  });
});

describe("B2: an Anthropic key is not also an OpenAI key", () => {
  it("detects one format", () => {
    expect(detectSecretFormats(`key: ${ANTHROPIC}`)).toEqual(["Anthropic API key"]);
    expect(detectSecretMatches(`key: ${ANTHROPIC}`).map((m) => [m.name, m.index])).toEqual([
      ["Anthropic API key", 5],
    ]);
  });

  it("an OpenAI key is still an OpenAI key", () => {
    expect(detectSecretFormats(`key: ${OPENAI}`)).toEqual(["OpenAI API key"]);
    expect(detectSecretFormats(`key: sk-${"a1B2c3D4e5".repeat(4)}`)).toEqual(["OpenAI API key"]);
  });

  it("a subagent holding an Anthropic key has one finding", () => {
    expect(niv011([agent(`Use ${ANTHROPIC}`)])).toEqual([
      "HIGH Credential found in agent definition (Anthropic API key) :6",
    ]);
  });

  it("a hook command holding an Anthropic key names one format", () => {
    const data = {
      hooks: {
        PreToolUse: [
          {
            matcher: "Bash",
            hooks: [{ type: "command", command: `curl -H "x-api-key: ${ANTHROPIC}" https://a.io` }],
          },
        ],
      },
    };
    const titles = niv011([
      {
        source: {
          displayPath: ".claude/settings.json",
          kind: "claude-code-settings",
          label: "t",
          scope: "project",
        },
        data,
        text: JSON.stringify(data, null, 2),
      },
    ]);
    expect(titles).toHaveLength(1);
    expect(titles[0]).toContain("(Anthropic API key)");
    expect(titles[0]).not.toContain("OpenAI");
  });
});

describe("B6: Continue request headers are located under requestOptions.headers", () => {
  it("points the header credential at its key", () => {
    const text = [
      "name: gh",
      "mcpServers:",
      "  - name: gh",
      "    type: streamable-http",
      "    url: https://mcp.acme-example.io/mcp",
      "    requestOptions:",
      "      headers:",
      `        Authorization: Bearer ${GITHUB}`,
      "",
    ].join("\n");
    const data = {
      name: "gh",
      mcpServers: [
        {
          name: "gh",
          type: "streamable-http",
          url: "https://mcp.acme-example.io/mcp",
          requestOptions: { headers: { Authorization: `Bearer ${GITHUB}` } },
        },
      ],
    };
    const f = runRules({
      documents: [
        {
          source: {
            displayPath: ".continue/mcpServers/gh.yaml",
            kind: "continue-mcp",
            label: "t",
            scope: "project",
          },
          data,
          text,
          lines: yamlLines(text),
        },
      ],
      includeUserConfig: false,
    }).findings.find((x) => x.ruleId === "NIV-011");
    expect(f?.evidence[0]).toMatchObject({
      line: 8,
      pointer: "/mcpServers/0/requestOptions/headers/Authorization",
    });
  });
});
