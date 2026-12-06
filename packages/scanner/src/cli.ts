import { Command, Option } from "commander";
import { readFile, writeFile } from "node:fs/promises";
import { resolve } from "node:path";
import {
  reviewAnnotationsSchema,
  scanResultSchema,
  SEVERITIES,
  SEVERITY_RANK,
  type ScanResult,
  type Severity,
  type ReviewAnnotations,
} from "@nivoryn/shared";
import { BUILTIN_RULES } from "@nivoryn/rules";
import {
  renderHtml,
  renderJson,
  renderPdf,
  renderSarif,
  PdfUnavailableError,
} from "@nivoryn/report-engine";
import { scan, ScanError } from "./scan";
import { applyBaseline, loadBaseline } from "./baseline";
import { printable, renderTerminal } from "./terminal";
import { PROJECT_CANDIDATES, SUPPORTED_SOURCES_DESCRIPTION } from "./discovery";
import { VERSION } from "./version";

type Format = "terminal" | "json" | "sarif" | "html" | "pdf";

export interface CliIO {
  stdout: (s: string) => void;
  stderr: (s: string) => void;
}

const defaultIO: CliIO = {
  stdout: (s) => process.stdout.write(s),
  stderr: (s) => process.stderr.write(s),
};

async function emit(
  format: Format,
  result: ScanResult,
  review: ReviewAnnotations | undefined,
  output: string | undefined,
  io: CliIO,
  color: boolean,
  verbose: boolean,
) {
  if (format === "terminal") {
    io.stdout(renderTerminal(result, { color, verbose }) + "\n");
    return;
  }
  if (format === "json" || format === "sarif") {
    const text =
      format === "json"
        ? renderJson(result, { review })
        : renderSarif(
            result,
            BUILTIN_RULES.map((r) => r.meta),
          );
    if (output) {
      await writeFile(resolve(output), text, "utf8");
      io.stderr(`${format.toUpperCase()} report written to ${output}\n`);
    } else io.stdout(text);
    return;
  }
  const html = renderHtml(result, { review });
  const file = resolve(output ?? `nivoryn-report-${result.assessmentId}.${format}`);
  if (format === "html") {
    await writeFile(file, html, "utf8");
  } else {
    await writeFile(file, await renderPdf(html));
  }
  io.stderr(`${format.toUpperCase()} report written to ${file}\n`);
}

function failOnExceeded(result: ScanResult, failOn: Severity | undefined): boolean {
  if (!failOn) return false;
  return result.findings.some(
    (f) =>
      f.ruleId !== "NIV-000" &&
      // With a baseline, only findings that are new since it count.
      (!result.baseline || f.baselineState === "new") &&
      SEVERITY_RANK[f.severity] >= SEVERITY_RANK[failOn],
  );
}

/** Why a CI gate cannot trust this result, or undefined if every discovered file was evaluated. */
export function coverageGap(result: ScanResult): string | undefined {
  const notEvaluated = result.sources.filter((s) => s.status !== "parsed").length;
  if (notEvaluated > 0)
    return `${notEvaluated} file${notEvaluated === 1 ? "" : "s"} could not be evaluated`;
  if (!result.sources.some((s) => s.status === "parsed"))
    return "no supported agent configuration was found, so nothing was checked";
  return undefined;
}

export function buildProgram(
  io: CliIO = defaultIO,
  state: { exitCode: number } = { exitCode: 0 },
): Command {
  const program = new Command();
  program
    .name("nivoryn")
    .description(
      "Local-first security scanner for AI agent configurations. Every AI action must earn permission.",
    )
    .version(VERSION, "-v, --version", "print the version")
    .configureOutput({ writeOut: io.stdout, writeErr: io.stderr })
    .exitOverride();

  program
    .command("scan", { isDefault: true })
    .description("scan agent configuration files in a project (default: current directory)")
    .option("-p, --path <dir>", "project directory to scan", process.cwd())
    .addOption(
      new Option("-f, --format <format>", "output format")
        .choices(["terminal", "json", "sarif", "html", "pdf"])
        .default("terminal"),
    )
    .option("-o, --output <file>", "write the report to this file")
    .option("--file <path...>", "also scan these files (e.g. n8n workflow exports elsewhere)")
    .option(
      "--include-user-config",
      "also scan user-level configuration in your home directory (Claude Code, Claude Desktop, Cursor)",
      false,
    )
    .addOption(
      new Option(
        "--fail-on <severity>",
        "exit with code 1 if a finding at or above this severity exists",
      ).choices(SEVERITIES.map((s) => s.toLowerCase())),
    )
    .option(
      "--allow-incomplete",
      "with --fail-on: do not fail when a file could not be evaluated or no supported file was found",
      false,
    )
    .option(
      "--baseline <file>",
      "only report findings that are not in this earlier `nivoryn scan --format json` result; --fail-on then counts only new findings",
    )
    .option("--verbose", "show evidence and remediation in terminal output", false)
    .option("--no-color", "disable colours")
    .action(
      async (opts: {
        path: string;
        format: Format;
        output?: string;
        includeUserConfig: boolean;
        file?: string[];
        failOn?: string;
        allowIncomplete: boolean;
        baseline?: string;
        verbose: boolean;
        color: boolean;
      }) => {
        let result = await scan({
          path: opts.path,
          files: opts.file,
          includeUserConfig: opts.includeUserConfig,
        });
        if (opts.baseline !== undefined) {
          const base = await loadBaseline(opts.baseline);
          if (base.tool.version !== VERSION)
            io.stderr(
              `nivoryn: baseline was made with nivoryn ${printable(base.tool.version)}; this is ${VERSION}. Findings whose wording changed are matched by rule, location and evidence.\n`,
            );
          if (base.project.name !== result.project.name)
            io.stderr(
              `nivoryn: baseline was made for project "${printable(base.project.name)}", this scan is of "${result.project.name}"; comparing anyway.\n`,
            );
          result = applyBaseline(result, base, opts.baseline);
        }
        await emit(
          opts.format,
          result,
          undefined,
          opts.output,
          io,
          opts.color && !process.env.NO_COLOR,
          opts.verbose,
        );
        if (result.baseline && opts.format !== "terminal") {
          const b = result.baseline;
          io.stderr(
            `nivoryn: baseline ${b.path}: ${b.new} new, ${b.unchanged} unchanged, ${b.updated} updated, ${b.absent} fixed since the baseline.\n`,
          );
        }
        if (failOnExceeded(result, opts.failOn?.toUpperCase() as Severity | undefined))
          state.exitCode = 1;
        // A gate must never pass because nothing was scanned (fail closed).
        const gap = opts.failOn && !opts.allowIncomplete ? coverageGap(result) : undefined;
        if (gap) {
          io.stderr(
            `nivoryn: --fail-on not satisfied: ${gap} (use --allow-incomplete to accept).\n`,
          );
          state.exitCode = 1;
        }
      },
    );

  program
    .command("report")
    .description(
      "render a report from a saved JSON scan, optionally merged with human review annotations",
    )
    .requiredOption("-s, --scan <file>", "scan result produced by `nivoryn scan --format json`")
    .option("-r, --review <file>", "review annotations JSON (verification status, notes, retest)")
    .addOption(
      new Option("-f, --format <format>", "output format")
        .choices(["json", "sarif", "html", "pdf"])
        .default("html"),
    )
    .option("-o, --output <file>", "write the report to this file")
    .action(async (opts: { scan: string; review?: string; format: Format; output?: string }) => {
      const scanJson = JSON.parse(await readFile(resolve(opts.scan), "utf8"));
      const parsedScan = scanResultSchema.safeParse(scanJson);
      if (!parsedScan.success)
        throw new ScanError(
          `${opts.scan} is not a valid NIVORYN scan result: ${parsedScan.error.issues[0]?.message ?? "invalid"}`,
        );
      let review: ReviewAnnotations | undefined;
      if (opts.review) {
        const parsedReview = reviewAnnotationsSchema.safeParse(
          JSON.parse(await readFile(resolve(opts.review), "utf8")),
        );
        if (!parsedReview.success)
          throw new ScanError(
            `${opts.review} is not valid review annotations: ${parsedReview.error.issues[0]?.path.join(".")} ${parsedReview.error.issues[0]?.message}`,
          );
        review = parsedReview.data;
        const unknown = Object.keys(review.findings ?? {}).filter(
          (id) => !parsedScan.data.findings.some((f) => f.id === id),
        );
        if (unknown.length)
          throw new ScanError(
            `Review references findings that are not in the scan: ${unknown.join(", ")}`,
          );
      }
      await emit(opts.format, parsedScan.data as ScanResult, review, opts.output, io, false, false);
    });

  program
    .command("rules")
    .description("list the security rules and the configuration files they inspect")
    .option("--json", "output as JSON", false)
    .action((opts: { json: boolean }) => {
      if (opts.json) {
        io.stdout(
          JSON.stringify(
            BUILTIN_RULES.map((r) => r.meta),
            null,
            2,
          ) + "\n",
        );
        return;
      }
      const out: string[] = ["", "NIVORYN rules", ""];
      for (const r of BUILTIN_RULES) {
        out.push(
          `  ${r.meta.id}  ${r.meta.defaultSeverity.padEnd(8)}  ${r.meta.name}  (${r.meta.method})`,
        );
        out.push(`           ${r.meta.description}`);
      }
      out.push(
        "",
        "Supported configuration files (explicit locations only; nothing is executed or uploaded):",
      );
      for (const s of SUPPORTED_SOURCES_DESCRIPTION) out.push(`  - ${s}`);
      out.push(
        `  Project paths checked: ${PROJECT_CANDIDATES.map((p) => p.relPath).join(", ")}, .claude/agents/*.md`,
        "",
      );
      io.stdout(out.join("\n") + "\n");
    });

  program
    .command("version")
    .description("print the version")
    .action(() => io.stdout(`nivoryn ${VERSION}\n`));

  return program;
}

export async function runCli(argv: string[], io: CliIO = defaultIO): Promise<number> {
  const state = { exitCode: 0 };
  const program = buildProgram(io, state);
  try {
    await program.parseAsync(argv, { from: "user" });
    return state.exitCode;
  } catch (err) {
    const e = err as { code?: string; exitCode?: number; message?: string };
    if (
      e.code === "commander.helpDisplayed" ||
      e.code === "commander.version" ||
      e.code === "commander.help"
    )
      return 0;
    if (e.code?.startsWith("commander.")) return 2;
    if (err instanceof ScanError || err instanceof PdfUnavailableError) {
      io.stderr(`nivoryn: ${e.message}\n`);
      return 2;
    }
    if (err instanceof SyntaxError) {
      io.stderr(`nivoryn: invalid JSON input (${e.message})\n`);
      return 2;
    }
    io.stderr(`nivoryn: scan failed: ${e.message ?? String(err)}\n`);
    return 2;
  }
}
