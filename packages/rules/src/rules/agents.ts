import type { RawFinding } from "../rule";
import type { ParsedDocument } from "../model";

/** Claude Code subagents (.claude/agents/*.md) without a `tools:` key inherit every tool, including MCP tools. */
export function agentsWithoutToolRestrictions(docs: ParsedDocument[]): RawFinding[] {
  const out: RawFinding[] = [];
  for (const doc of docs) {
    if (doc.source.kind !== "claude-code-agent" || !doc.frontmatter) continue;
    const tools = doc.frontmatter.values.tools;
    const name = doc.frontmatter.values.name ?? doc.source.displayPath;
    if (tools === undefined || tools.trim() === "") {
      out.push({
        title: `Subagent "${name}" has no tool restrictions`,
        severity: "LOW",
        confidence: "high",
        detail:
          "Without a tools: list the subagent inherits every tool available to the main session, including shell and all MCP tools.",
        evidence: [
          {
            file: doc.source.displayPath,
            pointer: "frontmatter:tools",
            line: 1,
            snippet: 'frontmatter has no "tools:" key',
          },
        ],
      });
    } else if (/(^|,)\s*\*\s*(,|$)/.test(tools)) {
      out.push({
        title: `Subagent "${name}" is granted all tools ("*")`,
        severity: "MEDIUM",
        confidence: "high",
        evidence: [
          {
            file: doc.source.displayPath,
            pointer: "frontmatter:tools",
            line: doc.frontmatter.lines.tools,
            snippet: `tools: ${tools}`,
          },
        ],
      });
    }
  }
  return out;
}

/**
 * A subagent's permissionMode (Claude Code docs, "Subagents", permission modes). acceptEdits takes
 * effect while the main conversation is in default or dontAsk mode. bypassPermissions did the same
 * before Claude Code v2.1.267; since then a subagent runs in it only when the main conversation does.
 */
export function agentPermissionModes(docs: ParsedDocument[]): RawFinding[] {
  const out: RawFinding[] = [];
  for (const doc of docs) {
    if (doc.source.kind !== "claude-code-agent" || !doc.frontmatter) continue;
    const raw = doc.frontmatter.values.permissionMode;
    if (typeof raw !== "string") continue;
    // A YAML comment starts at a "#" after whitespace. Cut there with a pattern of fixed length: the
    // value is untrusted, and "\s+#.*$" backtracks quadratically on a long run of spaces.
    const hash = raw.search(/\s#/);
    const mode = (hash >= 0 ? raw.slice(0, hash) : raw).trim();
    const name = (doc.frontmatter.values.name ?? "").trim() || doc.source.displayPath;
    const evidence = [
      {
        file: doc.source.displayPath,
        pointer: "frontmatter:permissionMode",
        line: doc.frontmatter.lines.permissionMode ?? 1,
        snippet: `permissionMode: ${mode}`,
      },
    ];
    if (mode === "bypassPermissions") {
      out.push({
        title: `Subagent "${name}" is set to skip every permission prompt (permissionMode: bypassPermissions)`,
        severity: "HIGH",
        confidence: "high",
        detail:
          "Claude Code before v2.1.267 runs this subagent with every permission prompt skipped, so its tool calls (shell, file writes, MCP tools) run without review while the main session still asks. Newer versions run a subagent in this mode only when the main conversation already is.",
        remediation:
          "Remove permissionMode: bypassPermissions from the subagent, or use plan or default and pre-approve only the specific commands the subagent needs.",
        evidence,
      });
    } else if (mode === "acceptEdits") {
      out.push({
        title: `Subagent "${name}" auto-approves file edits (permissionMode: acceptEdits)`,
        severity: "LOW",
        confidence: "high",
        detail:
          "The subagent runs in acceptEdits mode while the main conversation is in default mode, so its file edits and common filesystem commands in the working directory run without a prompt.",
        remediation:
          "Remove permissionMode: acceptEdits if the subagent's edits should be reviewed, or keep it only for subagents whose tools: list is limited to what they need.",
        evidence,
      });
    }
  }
  return out;
}
