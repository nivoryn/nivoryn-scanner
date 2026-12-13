import { afterAll, beforeAll, describe, expect, it } from "vitest";
import { mkdtemp, mkdir, rm, symlink, writeFile } from "node:fs/promises";
import { tmpdir } from "node:os";
import { dirname, join } from "node:path";
import { scanResultSchema } from "@nivoryn/shared";
import { scan } from "../src/scan";
import { findAgentCode } from "../src/agent-code";

const SHELL_AGENT =
  "from langchain_community.tools import ShellTool\nfrom langgraph.prebuilt import create_react_agent\nagent = create_react_agent(llm, [ShellTool()])\n";
const KEY = "sk" + "-proj-" + "Qz7Lw2Xv8Rt5Nb4Hm6Jd1Fc0Gs2Pa7Ke3Ty9Uo4Mi";

let tmp: string;
beforeAll(async () => {
  tmp = await mkdtemp(join(tmpdir(), "nivoryn-agent-code-"));
});
afterAll(async () => {
  await rm(tmp, { recursive: true, force: true });
});

async function project(name: string, files: Record<string, string>): Promise<string> {
  const root = join(tmp, name);
  for (const [rel, body] of Object.entries(files)) {
    await mkdir(dirname(join(root, rel)), { recursive: true });
    await writeFile(join(root, rel), body);
  }
  return root;
}

describe("agent code discovery", () => {
  it("reads agent code in the project and skips dependencies, builds, venvs, hidden and test folders", async () => {
    const root = await project("walk", {
      "src/agent.py": SHELL_AGENT,
      "src/util.py": "import os\nprint(os.getcwd())\n",
      "web/agent.ts": `import OpenAI from "openai";\nconst c = new OpenAI({ apiKey: "${KEY}" });\n`,
      "node_modules/pkg/agent.js": `const OpenAI = require("openai");\nconst k = "${KEY}";\n`,
      "dist/agent.js": `const OpenAI = require("openai");\nconst k = "${KEY}";\n`,
      "myenv/pyvenv.cfg": "home = /usr\n",
      "myenv/lib/agent.py": SHELL_AGENT,
      ".hidden/agent.py": SHELL_AGENT,
      "tests/test_agent.py": SHELL_AGENT,
      "src/agent_test.py": SHELL_AGENT,
      "src/types.d.ts": 'import type { Options } from "@anthropic-ai/claude-agent-sdk";\n',
    });
    const result = await scan({ path: root, home: "/nonexistent-home" });
    expect(scanResultSchema.safeParse(result).success).toBe(true);
    const code = result.sources.filter((s) => s.kind === "agent-code").map((s) => s.displayPath);
    expect(code.sort()).toEqual(["src/agent.py", "web/agent.ts"]);
    const files = result.findings
      .filter((f) => f.ruleId === "NIV-022" || f.ruleId === "NIV-023")
      .map((f) => `${f.ruleId} ${f.evidence[0]!.file}`);
    expect(files.sort()).toEqual(["NIV-022 src/agent.py", "NIV-023 web/agent.ts"]);
    expect(JSON.stringify(result)).not.toContain(KEY);
  });

  it("does not follow symbolic links out of the project", async () => {
    const outside = await project("outside", { "agent.py": SHELL_AGENT });
    const root = await project("links", { "README.md": "x\n" });
    await symlink(join(outside, "agent.py"), join(root, "linked.py"));
    await symlink(outside, join(root, "linked-dir"));
    const walk = await findAgentCode(root);
    expect(walk.files).toEqual([]);
  });

  it("skips large and minified files and files that import no agent framework", async () => {
    const root = await project("sizes", {
      "big.py": SHELL_AGENT + "#".repeat(1024 * 1024 + 10),
      "bundle.js": 'const o=require("openai");' + "x;".repeat(10_000),
      "app.min.js": 'const o=require("openai");\n',
      "plain.py": "def ShellTool():\n    pass\nShellTool()\n",
    });
    const walk = await findAgentCode(root);
    expect(walk.files).toEqual([]);
  });

  it("evaluates a code file passed with --file as agent code", async () => {
    const root = await project("explicit", { "README.md": "x\n" });
    const extra = await project("explicit-extra", { "runner.py": SHELL_AGENT });
    const result = await scan({
      path: root,
      files: [join(extra, "runner.py")],
      home: "/nonexistent-home",
    });
    expect(result.findings.some((f) => f.ruleId === "NIV-022")).toBe(true);
  });
});
