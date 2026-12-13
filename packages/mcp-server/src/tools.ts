// The three tools, as plain functions. Each one runs the nivoryn CLI in-process with fixed arguments
// and returns what the CLI would print. Nothing here writes files, starts processes or uses the
// network. The scanner's own redaction applies to every output, because the text is the CLI's.
import { runCli } from "../../scanner/src/cli";
import { PathRefused, resolveDirectory } from "./paths";

export interface ToolOutput {
  ok: boolean;
  /** One entry per text block returned to the client. */
  texts: string[];
}

const RULE_ID = /^[A-Za-z0-9][A-Za-z0-9-]{0,19}$/;

async function cli(argv: string[]): Promise<{ code: number; stdout: string; stderr: string }> {
  // The only commands this server runs. `fix` is never given --write, `scan` never --output.
  if (argv.some((a) => a === "--write" || a === "--output" || a === "-o"))
    throw new Error("refused: write options are not available");
  let stdout = "";
  let stderr = "";
  const code = await runCli(argv, {
    stdout: (s) => {
      stdout += s;
    },
    stderr: (s) => {
      stderr += s;
    },
    isTTY: false,
    env: {},
  });
  return { code, stdout, stderr };
}

function failure(message: string): ToolOutput {
  return { ok: false, texts: [message] };
}

async function directory(path: string, root: string): Promise<string | ToolOutput> {
  try {
    return await resolveDirectory(path, root);
  } catch (err) {
    if (err instanceof PathRefused) return failure(`Path refused: ${err.message}`);
    throw err;
  }
}

/** `nivoryn scan --path <dir> --format json`: the plain-language summary, then the full result. */
export async function scanPath(path: string, root: string): Promise<ToolOutput> {
  const dir = await directory(path, root);
  if (typeof dir !== "string") return dir;
  const run = await cli(["scan", "--path", dir, "--format", "json", "--no-color"]);
  if (run.code === 2 || !run.stdout) return failure(run.stderr.trim() || "The scan failed.");
  const result = JSON.parse(run.stdout) as { plainSummary?: string[] };
  const summary = result.plainSummary?.length
    ? result.plainSummary.join("\n")
    : "No plain-language summary was produced.";
  const texts = [summary, run.stdout.trim()];
  if (run.stderr.trim()) texts.push(run.stderr.trim());
  return { ok: true, texts };
}

/** `nivoryn explain <rule>`. */
export async function explainRule(ruleId: string): Promise<ToolOutput> {
  if (!RULE_ID.test(ruleId)) return failure('Not a rule ID. Example: "NIV-010".');
  const run = await cli(["explain", "--", ruleId]);
  if (run.code !== 0) return failure(run.stderr.trim() || "Unknown rule.");
  return { ok: true, texts: [run.stdout.trim()] };
}

/** `nivoryn fix --path <dir>` without --write: the dry-run diff. Nothing is written. */
export async function fixPreview(path: string, root: string): Promise<ToolOutput> {
  const dir = await directory(path, root);
  if (typeof dir !== "string") return dir;
  const run = await cli(["fix", "--path", dir]);
  if (run.code !== 0) return failure(run.stderr.trim() || "The fix preview failed.");
  return { ok: true, texts: [run.stdout.trim()] };
}
