import { describe, expect, it } from "vitest";
import { agentImportOf, isTestPath, languageOf, lexCode } from "../src/agent-code";
import { agentCodeSecrets, agentCodeTools } from "../src/rules/agent-code";
import type { ParsedDocument } from "../src/model";

// Provider-shaped fakes are built from pieces, so the repository holds no string a secret scanner
// (or GitHub push protection) reads as a key.
const OPENAI = "sk" + "-proj-" + "Qz7Lw2Xv8Rt5Nb4Hm6Jd1Fc0Gs2Pa7Ke3Ty9Uo4Mi";
const ANTHROPIC = "sk" + "-ant-api03-" + "q8Lw3Zt6Rv9Nb2Xk5Hm7Jd4Pc1Fs0Ga";
const GOOGLE = "AI" + "za" + "SyD4kQ9mZ2xL7vR8nT3kW6pB1cY5dF0jS-Ab";

function doc(path: string, text: string): ParsedDocument {
  return {
    source: { displayPath: path, kind: "agent-code", label: "Agent code", scope: "project" },
    data: lexCode(text, languageOf(path)!),
    text,
  };
}
const tools = (path: string, text: string) => agentCodeTools([doc(path, text)]);
const secrets = (path: string, text: string) => agentCodeSecrets([doc(path, text)]);

describe("lexer", () => {
  it("blanks Python comments and docstrings and keeps string literals apart", () => {
    const text = '"""ShellTool()"""\nx = "a#b"  # ShellTool()\ny = f"{z}"\n';
    const v = lexCode(text, "python");
    expect(v.code).not.toContain("ShellTool");
    expect(v.code.length).toBe(text.length);
    expect(v.strings.map((s) => s.value)).toEqual(["a#b", "{z}"]);
    expect(v.strings[1]!.interpolated).toBe(true);
  });

  it("keeps a triple-quoted argument as a literal, not a docstring", () => {
    const v = lexCode('f(\n    """abc"""\n)\n', "python");
    expect(v.strings.map((s) => s.value)).toEqual(["abc"]);
  });

  it("handles JavaScript comments, regular expressions and nested templates", () => {
    const text =
      "const re = /'\"/g; // ShellTool()\n/* 'x' */ const t = `a${`b${c}`}d`; const s = 'e';\n";
    const v = lexCode(text, "javascript");
    expect(v.code).not.toContain("ShellTool");
    expect(v.code.length).toBe(text.length);
    expect(v.strings.map((s) => s.value)).toContain("e");
    expect(v.strings.find((s) => s.value.startsWith("a"))!.interpolated).toBe(true);
  });

  it("is linear on hostile input", () => {
    const big = "'".repeat(200_000) + '"""'.repeat(50_000) + "#".repeat(100_000);
    const t0 = performance.now();
    lexCode(big, "python");
    lexCode(big + "`${".repeat(50_000) + "/".repeat(100_000), "javascript");
    expect(performance.now() - t0).toBeLessThan(2000);
  });
});

describe("rule cost", () => {
  it("stays bounded on a file full of matches", () => {
    const text =
      "x = f(" +
      "allow_dangerous_code=True, ".repeat(20_000) +
      "ShellTool(), ".repeat(20_000) +
      '"terminal", '.repeat(20_000) +
      `api_key="${OPENAI}", `.repeat(5_000) +
      ")\n";
    const t0 = performance.now();
    const n = tools("a.py", text).length + secrets("a.py", text).length;
    expect(n).toBeGreaterThan(0);
    expect(performance.now() - t0).toBeLessThan(3000);
  });
});

describe("agent framework gate", () => {
  const gate = (path: string, text: string) => agentImportOf(lexCode(text, languageOf(path)!));
  it("recognises Python and JavaScript imports", () => {
    expect(gate("a.py", "from langchain_community.tools import ShellTool\n")).toBe(
      "langchain_community",
    );
    expect(gate("a.py", "import os, anthropic\n")).toBe("anthropic");
    expect(gate("a.py", "from agents import Agent, Runner\n")).toBe("agents");
    expect(gate("a.ts", 'import { query } from "@anthropic-ai/claude-agent-sdk";\n')).toBe(
      "@anthropic-ai/claude-agent-sdk",
    );
    expect(gate("a.js", 'const OpenAI = require("openai");\n')).toBe("openai");
  });
  it("ignores imports in comments and strings, and look-alike packages", () => {
    expect(gate("a.py", "# from langchain import x\ns = 'import openai'\n")).toBeUndefined();
    expect(gate("a.py", "from agents.research import Planner\n")).toBeUndefined();
    expect(gate("a.py", "import openai_helpers\n")).toBeUndefined();
    expect(gate("a.ts", '// import x from "openai"\nimport y from "openai-ish";\n')).toBe(
      undefined,
    );
  });
  it("knows test paths and languages", () => {
    expect(isTestPath("tests/agent.py")).toBe(true);
    expect(isTestPath("src/agent.test.ts")).toBe(true);
    expect(isTestPath("app/test_agent.py")).toBe(true);
    expect(isTestPath("app/contest.py")).toBe(false);
    expect(languageOf("types.d.ts")).toBeUndefined();
    expect(languageOf("x.tsx")).toBeUndefined();
  });
});

describe("NIV-022 agent tools", () => {
  it("reports LangChain shell and REPL tools, with the agent and web context", () => {
    const f = tools(
      "agent.py",
      "from langchain_experimental.tools import PythonREPLTool\nfrom langchain_community.tools import TavilySearchResults\nagent = AgentExecutor(agent=a, tools=[PythonREPLTool(), TavilySearchResults()])\n",
    );
    expect(f).toHaveLength(1);
    expect(f[0]!.severity).toBe("HIGH");
    expect(f[0]!.detail).toContain("AgentExecutor");
    expect(f[0]!.detail).toContain("TavilySearchResults");
    expect(f[0]!.evidence[0]!.line).toBe(3);
  });

  it("reports dangerous flags and the shell tool loaded by name", () => {
    const f = tools(
      "a.py",
      'agent = create_pandas_dataframe_agent(llm, df, allow_dangerous_code=True)\ntk = RequestsToolkit(requests_wrapper=w, allow_dangerous_requests=True)\nt = load_tools(["terminal", "llm-math"], llm=llm)\n',
    );
    expect(f.map((x) => [x.severity, x.title])).toEqual([
      [
        "HIGH",
        "Agent code execution allowed (allow_dangerous_code=True in create_pandas_dataframe_agent)",
      ],
      [
        "MEDIUM",
        "Agent can send any HTTP request (allow_dangerous_requests=True in RequestsToolkit)",
      ],
      ["HIGH", 'Agent shell tool loaded (load_tools with "terminal")'],
    ]);
  });

  it("reports AutoGen 0.2 without Docker, smolagents with any import, and the Claude Code flag", () => {
    const f = tools(
      "a.py",
      'u = UserProxyAgent("u", code_execution_config={"work_dir": "w", "use_docker": False})\nc = CodeAgent(tools=[], model=m, additional_authorized_imports=["*"])\nsubprocess.run(["claude", "-p", task, "--dangerously-skip-permissions"])\nopts = ClaudeAgentOptions(permission_mode="bypassPermissions")\n',
    );
    expect(f.map((x) => x.title)).toEqual([
      "AutoGen runs model-written code on the host (use_docker=False)",
      'Agent code may import any module (additional_authorized_imports=["*"])',
      "Claude Code launched with --dangerously-skip-permissions",
      "Agent permission prompts turned off (permission_mode: bypassPermissions)",
    ]);
  });

  it("lowers a tool behind a visible approval step to MEDIUM", () => {
    const f = tools(
      "a.py",
      "tools = [ShellTool(callbacks=[HumanApprovalCallbackHandler()])]\nagent = create_react_agent(llm, tools)\n",
    );
    expect(f[0]!.severity).toBe("MEDIUM");
  });

  it("skips a tool's own implementation, conditional SDK flags, and repeats one requests flag", () => {
    expect(
      tools(
        "a.py",
        "def _default() -> PythonREPL:\n    return PythonREPL(_globals=globals())\n\nclass PythonREPLTool(BaseTool):\n    pass\n",
      ),
    ).toEqual([]);
    expect(
      tools(
        "a.ts",
        "const o = { permissionMode: mode, ...(mode === 'bypassPermissions' && { allowDangerouslySkipPermissions: true }) };\n",
      ),
    ).toEqual([]);
    expect(
      tools(
        "a.py",
        "a = RequestsGetTool(allow_dangerous_requests=True)\nb = RequestsPostTool(allow_dangerous_requests=True)\n",
      ),
    ).toHaveLength(1);
  });

  it("stays silent on near misses", () => {
    expect(
      tools(
        "a.py",
        [
          '"""Never use ShellTool() or allow_dangerous_code=True."""',
          "# tools = [ShellTool()]",
          "class ShellTool(BaseTool):",
          "    pass",
          "def PythonREPL(x):",
          "    return x",
          "msg = \"ShellTool() is banned; permission_mode='bypassPermissions'\"",
          "agent = Agent(allow_code_execution=False)",
          'u = UserProxyAgent("u", code_execution_config={"use_docker": True})',
          'opts = ClaudeAgentOptions(permission_mode="acceptEdits")',
          'if mode == "bypassPermissions":',
          "    pass",
          "x = CodeInterpreterTool()",
          "",
        ].join("\n"),
      ),
    ).toEqual([]);
    expect(
      tools(
        "a.ts",
        'const mode = "bypassPermissions"; // a label\nconst o = { permissionMode: "default" };\n',
      ),
    ).toEqual([]);
  });
});

describe("NIV-023 agent secrets", () => {
  it("reports known provider formats wherever a literal sits", () => {
    const f = secrets(
      "a.py",
      `client = OpenAI(api_key="${OPENAI}")\nKEYS = ["${ANTHROPIC}"]\ngenai.configure(api_key='${GOOGLE}')\n`,
    );
    expect(f.map((x) => [x.severity, x.title])).toEqual([
      ["HIGH", "Hardcoded OpenAI API key in agent code (api_key)"],
      ["HIGH", "Hardcoded Anthropic API key in agent code"],
      ["HIGH", "Hardcoded Google API key in agent code (api_key)"],
    ]);
    for (const x of f) expect(JSON.stringify(x.evidence)).not.toMatch(/sk-|AIza/);
    expect(f[0]!.secretValues).toContain(OPENAI);
  });

  it("reports a generated value under a key name, in both languages", () => {
    const value = "gsk_" + "7hQ2mZ9xL4vR8nT3kW6pB1cY5dF0jS";
    expect(secrets("a.py", `MISTRAL_API_KEY: str = "${value}"\n`)[0]!.title).toBe(
      "Hardcoded credential in agent code (MISTRAL_API_KEY)",
    );
    expect(secrets("a.ts", `const groq = new Groq({ apiKey: '${value}' });\n`)[0]!.title).toBe(
      "Hardcoded credential in agent code (apiKey)",
    );
    expect(secrets("a.py", `os.environ["GROQ_API_KEY"] = "${value}"\n`)).toHaveLength(1);
  });

  it("stays silent on environment reads, placeholders, comments and docstrings", () => {
    const text = [
      `"""Example: OpenAI(api_key="${OPENAI}")"""`,
      `# api_key = "${OPENAI}"`,
      'client = OpenAI(api_key=os.environ["OPENAI_API_KEY"])',
      'key = os.getenv("OPENAI_API_KEY", "sk-your-openai-key-here")',
      'docs = "sk-xxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxx"',
      'counting = "sk-1234567890abcdef1234567890abcdef"',
      'api_key = "<your-api-key>"',
      'api_key = f"{prefix}{suffix}"',
      'DB = "postgresql://postgres:postgres@localhost:5432/agent"',
      'model = "claude-sonnet-4-5-20250929"',
      'api_key_env = "OPENAI_API_KEY"',
      "",
    ].join("\n");
    expect(secrets("a.py", text)).toEqual([]);
    expect(
      secrets(
        "a.ts",
        `// apiKey: "${OPENAI}"\nconst apiKey = process.env.OPENAI_API_KEY ?? "";\nconst k = \`\${process.env.A}\`;\n`,
      ),
    ).toEqual([]);
  });

  it("does not report a public Supabase anon key", () => {
    const b64 = (o: object) => btoa(JSON.stringify(o)).replace(/=+$/, "");
    const anon = `ey${b64({ alg: "HS256" }).slice(2)}.${b64({ role: "anon", iss: "supabase" })}.abcdefghijklmnop`;
    expect(secrets("a.py", `SUPABASE_KEY = "${anon}"\n`)).toEqual([]);
  });
});
