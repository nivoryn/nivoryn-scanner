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
import { BUILTIN_RULES, standardLabel } from "@nivoryn/rules";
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
  const failedRules = result.coverage.filter((c) => (c.failedSources ?? 0) > 0).length;
  if (failedRules > 0)
    return `${failedRules} rule${failedRules === 1 ? "" : "s"} could not be evaluated on every file`;
  if (!result.sources.some((s) => s.status === "parsed"))
    return "no supported agent configuration was found, so nothing was checked";
  return undefined;
}

/** Read a JSON file named on the command line; errors name the file, never its content. */
async function readJsonFile(path: string, what: string): Promise<unknown> {
  const text = await readFile(resolve(path), "utf8").catch((err: NodeJS.ErrnoException) => {
    throw new ScanError(
      `${what} ${printable(path, 200)} could not be read (${err.code ?? "error"}).`,
    );
  });
  try {
    return JSON.parse(text.replace(/^\uFEFF/, ""));
  } catch {
    throw new ScanError(`${what} ${printable(path, 200)} is not valid JSON.`);
  }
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
              `nivoryn: baseline was made for project "${printable(base.project.name)}", this scan is of "${printable(result.project.name)}"; comparing anyway.\n`,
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
      const scanJson = await readJsonFile(opts.scan, "scan result");
      const parsedScan = scanResultSchema.safeParse(scanJson);
      if (!parsedScan.success)
        throw new ScanError(
          `${opts.scan} is not a valid NIVORYN scan result: ${parsedScan.error.issues[0]?.message ?? "invalid"}`,
        );
      let review: ReviewAnnotations | undefined;
      if (opts.review) {
        const parsedReview = reviewAnnotationsSchema.safeParse(
          await readJsonFile(opts.review, "review annotations"),
        );
        if (!parsedReview.success)
          throw new ScanError(
            `${printable(opts.review, 200)} is not valid review annotations (${printable(parsedReview.error.issues[0]?.path.join(".") ?? "", 80)}).`,
          );
        review = parsedReview.data;
        const unknown = Object.keys(review.findings ?? {}).filter(
          (id) => !parsedScan.data.findings.some((f) => f.id === id),
        );
        if (unknown.length)
          throw new ScanError(
            `Review references findings that are not in the scan: ${printable(unknown.join(", "), 200)}`,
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
    .command("explain")
    .argument("<rule>", 'rule ID, e.g. "NIV-010" (also "niv-10" or "10")')
    .description(
      "explain one rule: what it finds, why it matters, how to fix it, CWE and OWASP labels",
    )
    .option("--json", "output as JSON", false)
    .action((id: string, opts: { json: boolean }) => {
      const rule = findRule(id);
      if (!rule) {
        io.stderr(
          `nivoryn: unknown rule ${printable(id, 40)}. Run "nivoryn rules" for the list (NIV-001 to ${BUILTIN_RULES[BUILTIN_RULES.length - 1]!.meta.id}).\n`,
        );
        state.exitCode = 2;
        return;
      }
      const m = rule.meta;
      if (opts.json) {
        io.stdout(JSON.stringify(m, null, 2) + "\n");
        return;
      }
      const wrap = (text: string): string[] => wrapText(text, 76).map((l) => `  ${l}`);
      const out: string[] = [
        "",
        `${m.id}  ${m.name}`,
        `Default severity: ${m.defaultSeverity}   Method: ${m.method}`,
        "",
        "What it finds",
        ...wrap(m.description),
        "",
        "Why it matters",
        ...wrap(m.risk),
        "",
        "How to fix it",
        ...wrap(m.remediation),
        "",
        "Checks these files",
        ...wrap(m.appliesTo.join(", ")),
      ];
      if (m.standards) {
        out.push("", "Standards (a mapping, not a certification)");
        for (const sid of [...m.standards.cwe, ...m.standards.owasp])
          out.push(...wrap(standardLabel(sid)).map((l, i) => (i === 0 ? l : `    ${l}`)));
      }
      if (m.references?.length) {
        out.push("", "References");
        for (const r of m.references) out.push(`  ${r}`);
      }
      out.push("", `Documentation: https://getnivoryn.com/docs#${m.id}`, "");
      io.stdout(out.join("\n") + "\n");
    });

  program
    .command("version")
    .description("print the version")
    .action(() => io.stdout(`nivoryn ${VERSION}\n`));

  return program;
}

/** "NIV-010", "niv-010", "NIV-10", "niv10" or "10" find NIV-010. */
export function findRule(input: string): (typeof BUILTIN_RULES)[number] | undefined {
  const m = /^\s*(?:niv-?)?0*(\d{1,3})\s*$/i.exec(input);
  if (!m) return undefined;
  const id = `NIV-${m[1]!.padStart(3, "0")}`;
  return BUILTIN_RULES.find((r) => r.meta.id === id);
}

function wrapText(text: string, width: number): string[] {
  const lines: string[] = [];
  let line = "";
  for (const word of text.split(/\s+/).filter(Boolean)) {
    if (line && line.length + 1 + word.length > width) {
      lines.push(line);
      line = word;
    } else line = line ? `${line} ${word}` : word;
  }
  if (line) lines.push(line);
  return lines;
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
      // The message quotes bytes of the file (possibly escape sequences or part of a secret).
      io.stderr(`nivoryn: invalid JSON input\n`);
      return 2;
    }
    io.stderr(`nivoryn: scan failed: ${printable(e.message ?? "unknown error", 300)}\n`);
    return 2;
  }
}
