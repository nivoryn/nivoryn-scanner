import { Command, Option } from "commander";
import { readFile, stat, writeFile } from "node:fs/promises";
import { dirname, join, resolve } from "node:path";
import {
  plainText,
  reviewAnnotationsSchema,
  scanResultSchema,
  SEVERITIES,
  SEVERITY_RANK,
  type RuleMetadata,
  type ScanResult,
  type Severity,
  type ReviewAnnotations,
} from "@nivoryn/shared";
import { BUILTIN_RULES, standardLabel } from "@nivoryn/rules";
import {
  renderHtml,
  renderJson,
  renderClientHtml,
  renderPdf,
  renderSarif,
  PdfUnavailableError,
} from "@nivoryn/report-engine";
import { scan, ScanError } from "./scan";
import { applyBaseline, loadBaseline } from "./baseline";
import {
  addIgnoreEntry,
  applyIgnore,
  IGNORE_FILE_NAME,
  isCalendarDate,
  loadIgnoreFile,
  MAX_EXPIRY_DAYS,
  utcDay,
  type IgnoreEntry,
} from "./ignore";
import { printable, renderTerminal } from "./terminal";
import { scanContext } from "./context";
import { PROJECT_CANDIDATES, SUPPORTED_SOURCES_DESCRIPTION } from "./discovery";
import { VERSION } from "./version";
import { parsePin, planFixes, unifiedDiff, writeChanges, type Pin } from "./fix";

type Format = "terminal" | "json" | "sarif" | "html" | "pdf";

/** `--client` / `--prepared-by`: a client hand-over report instead of the standard HTML/PDF. */
interface ClientLabels {
  client: string;
  preparedBy?: string;
}

const MAX_LABEL = 200;

/** Validate --client and --prepared-by. Errors never repeat the value (it may hold escapes). */
function clientLabels(
  opts: { client?: string; preparedBy?: string },
  format: Format,
): ClientLabels | undefined {
  if (opts.client === undefined) {
    if (opts.preparedBy !== undefined) throw new ScanError("--prepared-by needs --client.");
    return undefined;
  }
  if (format !== "html" && format !== "pdf")
    throw new ScanError("--client makes a client report; use it with --format html or pdf.");
  const check = (flag: string, value: string): string => {
    const clean = plainText(value);
    if (!clean) throw new ScanError(`${flag} is empty.`);
    if (clean.length > MAX_LABEL)
      throw new ScanError(`${flag} is longer than ${MAX_LABEL} characters.`);
    return clean;
  };
  const client = check("--client", opts.client);
  return opts.preparedBy === undefined
    ? { client }
    : { client, preparedBy: check("--prepared-by", opts.preparedBy) };
}

export interface CliIO {
  stdout: (s: string) => void;
  stderr: (s: string) => void;
  /** True when stdout is a terminal (colours are then on by default). Absent: not a terminal. */
  isTTY?: boolean;
  /** Environment read for NO_COLOR, FORCE_COLOR and TERM. Default: process.env. */
  env?: NodeJS.ProcessEnv;
}

/**
 * Set when a reader of the output went away (`nivoryn scan | head`): later output is dropped, so the
 * scan ends quietly with the exit code it would have had, not with a stack trace.
 */
export const brokenPipes = { stdout: false, stderr: false };

/**
 * Handle EPIPE on an output stream: call `onBroken` instead of crashing. Any other stream error is
 * thrown as before.
 */
export function guardBrokenPipe(
  stream: { on(event: "error", listener: (err: NodeJS.ErrnoException) => void): unknown },
  onBroken: () => void,
): void {
  stream.on("error", (err) => {
    if (err.code === "EPIPE") onBroken();
    else throw err;
  });
}

const defaultIO: CliIO = {
  stdout: (s) => {
    if (!brokenPipes.stdout) process.stdout.write(s);
  },
  stderr: (s) => {
    if (!brokenPipes.stderr) process.stderr.write(s);
  },
  isTTY: process.stdout.isTTY === true,
};

/**
 * Whether terminal output is coloured. --color / --no-color decide when given; otherwise
 * FORCE_COLOR (other than "0" or "false") turns colours on, NO_COLOR (non-empty) or TERM=dumb
 * turns them off, and else they are on only when the report goes to a terminal.
 */
export function useColor(
  flag: boolean | undefined,
  env: NodeJS.ProcessEnv,
  toTerminal: boolean,
): boolean {
  if (flag !== undefined) return flag;
  const force = env.FORCE_COLOR;
  if (force !== undefined) return force !== "0" && force.toLowerCase() !== "false";
  if (env.NO_COLOR) return false;
  if (env.TERM === "dumb") return false;
  return toTerminal;
}

async function emit(
  format: Format,
  result: ScanResult,
  review: ReviewAnnotations | undefined,
  output: string | undefined,
  io: CliIO,
  color: boolean,
  verbose: boolean,
  client?: ClientLabels,
) {
  if (format === "terminal") {
    const text = renderTerminal(result, { color, verbose }) + "\n";
    if (output) {
      await writeFile(resolve(output), text, "utf8");
      io.stderr(`Terminal report written to ${printable(output, 200)}\n`);
    } else io.stdout(text);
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
  const html = client
    ? renderClientHtml(result, { ...client, review })
    : renderHtml(result, { review });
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
    .option(
      "--ignore-file <file>",
      `accepted risks (reason and expiry per entry); default: ${IGNORE_FILE_NAME} in the scanned directory, if present`,
    )
    .option("--no-ignore-file", `do not apply ${IGNORE_FILE_NAME}`)
    .option(
      "--client <name>",
      "with --format html or pdf: a client hand-over report for this client",
    )
    .option("--prepared-by <name>", "with --client: the agency or person handing the report over")
    .option(
      "--owner <name>",
      "label the result with its owner (name or email; or NIVORYN_OWNER), to merge results across a team",
    )
    .option("--device <label>", "label the result with a device name (or NIVORYN_DEVICE)")
    .option("--team <name>", "label the result with a team name (or NIVORYN_TEAM)")
    .option("--verbose", "show evidence and remediation in terminal output", false)
    .option("--color", "colour the terminal output even when it is not a terminal")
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
        ignoreFile?: string | false;
        client?: string;
        preparedBy?: string;
        owner?: string;
        device?: string;
        team?: string;
        verbose: boolean;
        color?: boolean;
      }) => {
        const client = clientLabels(opts, opts.format);
        const now = new Date();
        const context = await scanContext(opts, process.env, resolve(opts.path), now);
        let result = await scan({
          path: opts.path,
          files: opts.file,
          includeUserConfig: opts.includeUserConfig,
          now,
        });
        if (context) result = { ...result, context };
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
        // After the baseline, so an accepted finding keeps its baseline state.
        if (opts.ignoreFile !== false) {
          const explicit = typeof opts.ignoreFile === "string";
          const path = explicit
            ? (opts.ignoreFile as string)
            : join(resolve(opts.path), IGNORE_FILE_NAME);
          const ignore = await loadIgnoreFile(path, { optional: !explicit });
          if (ignore)
            result = applyIgnore(result, ignore, explicit ? path : IGNORE_FILE_NAME, new Date());
        }
        await emit(
          opts.format,
          result,
          undefined,
          opts.output,
          io,
          useColor(
            opts.color,
            io.env ?? process.env,
            opts.format === "terminal" && !opts.output && io.isTTY === true,
          ),
          opts.verbose,
          client,
        );
        if (result.baseline && opts.format !== "terminal") {
          const b = result.baseline;
          io.stderr(
            `nivoryn: baseline ${b.path}: ${b.new} new, ${b.unchanged} unchanged, ${b.updated} updated, ${b.absent} fixed since the baseline.\n`,
          );
        }
        if (result.ignore && opts.format !== "terminal") {
          const g = result.ignore;
          io.stderr(
            `nivoryn: ignore file ${printable(g.path, 200)}: ${g.accepted} accepted, ${g.expired} expired, ${g.stale} stale.\n`,
          );
          for (const w of g.warnings) io.stderr(`nivoryn: warning: ${printable(w, 300)}\n`);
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
    .command("fix")
    .description(
      "safe autofix: move literal MCP credentials to environment variables, remove bypassPermissions, pin packages you name (dry run unless --write)",
    )
    .option("-p, --path <dir>", "project directory", process.cwd())
    .option("--write", "apply the changes (default: only print the diff)", false)
    .option(
      "--pin <package@version>",
      "pin an unpinned MCP package to this exact version (repeatable); never guessed",
      (value: string, prev: string[]) => [...prev, value],
      [] as string[],
    )
    .action(async (opts: { path: string; write: boolean; pin: string[] }) => {
      const pins: Pin[] = opts.pin.map((spec) => {
        try {
          return parsePin(spec);
        } catch (err) {
          throw new ScanError((err as Error).message);
        }
      });
      const root = resolve(opts.path);
      // As `nivoryn scan` reports it: risks accepted in the project's ignore file are left alone.
      const ignore = await loadIgnoreFile(join(root, IGNORE_FILE_NAME), { optional: true });
      const scanForFix = async () => {
        const r = await scan({ path: root });
        return ignore ? applyIgnore(r, ignore, IGNORE_FILE_NAME, new Date()) : r;
      };
      const before = await scanForFix();
      const plan = await planFixes(root, before, pins);
      const out: string[] = [];
      out.push(
        opts.write
          ? "nivoryn fix: applying the changes below."
          : "nivoryn fix: dry run, nothing is written. Run again with --write to apply.",
        "",
      );
      if (plan.changes.length === 0) out.push("Nothing to fix automatically.", "");
      for (const c of plan.changes) out.push(unifiedDiff(c));
      for (const c of plan.changes) {
        for (const n of c.notes) out.push(`  ${printable(c.file, 200)}: ${n}`);
        if (c.rotate)
          out.push(
            `  ! ${printable(c.file, 200)}: rotate this key: it was stored in the file (and may still be in its git history).`,
          );
      }
      if (plan.skipped.length) {
        out.push("", "Not changed:");
        for (const s of plan.skipped)
          out.push(`  ${printable(s.file, 200)}: ${s.what}: ${printable(s.reason, 600)}`);
      }
      for (const p of plan.unusedPins)
        out.push(
          `  --pin ${printable(p.name, 120)}: no unpinned use of this package was found in a file nivoryn fix edits.`,
        );
      if (opts.write && plan.changes.length) {
        const { written, changedSince, failed } = await writeChanges(plan, root);
        out.push("");
        for (const f of written) out.push(`Wrote ${printable(f, 200)}.`);
        for (const f of changedSince)
          out.push(`Not written: ${printable(f, 200)} changed while nivoryn fix was running.`);
        for (const f of failed)
          out.push(`Not written: ${printable(f.file, 200)} (${printable(f.reason, 40)}).`);
        // A change that was planned but not written must not look like success.
        if (changedSince.length || failed.length) state.exitCode = 1;
        const after = await scanForFix();
        const line = (r: ScanResult) =>
          `${SEVERITIES.map((sev) => `${sev} ${r.summary.counts[sev]}`).join(" · ")} (${r.summary.total} finding${r.summary.total === 1 ? "" : "s"})`;
        out.push("", `Before: ${line(before)}`, `After:  ${line(after)}`);
      }
      io.stdout(out.join("\n") + "\n");
    });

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
    .option("--client <name>", "with html or pdf: a client hand-over report for this client")
    .option("--prepared-by <name>", "with --client: the agency or person handing the report over")
    .action(
      async (opts: {
        scan: string;
        review?: string;
        format: Format;
        output?: string;
        client?: string;
        preparedBy?: string;
      }) => {
        const client = clientLabels(opts, opts.format);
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
          const known = new Set(
            [...parsedScan.data.findings, ...(parsedScan.data.accepted ?? [])].map((f) => f.id),
          );
          const unknown = Object.keys(review.findings ?? {}).filter((id) => !known.has(id));
          if (unknown.length)
            throw new ScanError(
              `Review references findings that are not in the scan: ${printable(unknown.join(", "), 200)}`,
            );
        }
        await emit(
          opts.format,
          parsedScan.data as ScanResult,
          review,
          opts.output,
          io,
          false,
          false,
          client,
        );
      },
    );

  const ignore = program
    .command("ignore")
    .description(
      `manage accepted risks in ${IGNORE_FILE_NAME} (each with a reason and an expiry date)`,
    );
  ignore
    .command("add")
    .argument("<rule>", 'rule ID, e.g. "NIV-006"')
    .description(`accept a finding as a known risk: add an entry to ${IGNORE_FILE_NAME}`)
    .option("--file <glob>", "file the finding is in, relative to the project (globs: *, ?, **)")
    .option(
      "--pointer <pointer>",
      'with --file: JSON pointer of the finding, or a parent (e.g. "/mcpServers/browser")',
    )
    .option("--node <name>", "with --file: MCP server, n8n node or subagent name")
    .option(
      "--fingerprint <hex>",
      'instead of --file: the finding\'s SARIF fingerprint ("nivoryn/v1")',
    )
    .requiredOption("--reason <text>", "why the risk is accepted (shown in every report)")
    .requiredOption("--expires <date>", "last day the acceptance applies, YYYY-MM-DD (UTC)")
    .option("--accepted-by <name>", "who accepted the risk")
    .option("-p, --path <dir>", "project directory", process.cwd())
    .option("--ignore-file <file>", `file to edit (default: ${IGNORE_FILE_NAME} in the project)`)
    .action(
      async (
        rule: string,
        opts: {
          file?: string;
          pointer?: string;
          node?: string;
          fingerprint?: string;
          reason: string;
          expires: string;
          acceptedBy?: string;
          path: string;
          ignoreFile?: string;
        },
      ) => {
        const found = findRule(rule);
        if (!found)
          throw new ScanError(
            `unknown rule ${printable(rule, 40)}. Run "nivoryn rules" for the list.`,
          );
        if (!isCalendarDate(opts.expires))
          throw new ScanError("--expires must be a date written YYYY-MM-DD.");
        const today = utcDay(new Date());
        if (opts.expires < today)
          throw new ScanError("--expires is in the past; an acceptance needs a future end date.");
        const entry: IgnoreEntry = {
          rule: found.meta.id,
          ...(opts.file !== undefined ? { file: opts.file } : {}),
          ...(opts.pointer !== undefined ? { pointer: opts.pointer } : {}),
          ...(opts.node !== undefined ? { node: opts.node } : {}),
          ...(opts.fingerprint !== undefined ? { fingerprint: opts.fingerprint } : {}),
          reason: opts.reason,
          expires: opts.expires,
          ...(opts.acceptedBy !== undefined ? { acceptedBy: opts.acceptedBy } : {}),
        };
        const path = opts.ignoreFile ?? join(resolve(opts.path), IGNORE_FILE_NAME);
        const folder = await stat(dirname(resolve(path))).catch(() => null);
        if (!folder?.isDirectory())
          throw new ScanError(
            `${opts.ignoreFile !== undefined ? "Folder of the ignore file" : "Project directory"} ${printable(opts.ignoreFile !== undefined ? dirname(resolve(path)) : opts.path, 200)} does not exist.`,
          );
        const file = await addIgnoreEntry(path, entry).catch((err: NodeJS.ErrnoException) => {
          if (err instanceof ScanError || !err.code) throw err;
          throw new ScanError(`${printable(path, 200)} could not be written (${err.code}).`);
        });
        io.stdout(
          `Added entries[${file.entries.length - 1}] (${entry.rule}, expires ${entry.expires}) to ${printable(path, 200)}.\n`,
        );
        const limit = new Date(`${today}T00:00:00Z`);
        limit.setUTCDate(limit.getUTCDate() + MAX_EXPIRY_DAYS);
        if (opts.expires > limit.toISOString().slice(0, 10))
          io.stderr(
            "nivoryn: warning: the expiry is more than a year away; review accepted risks at least once a year.\n",
          );
      },
    );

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
      const rule = findRule(id) ?? (isDiagnosticId(id) ? { meta: DIAGNOSTIC_META } : undefined);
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
        ...wrap(m.appliesTo.length ? m.appliesTo.join(", ") : "Every file the scan discovers."),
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
    .command("team")
    .description(
      "NIVORYN Team (pilot, not part of this package): merge many results, org policy, drift, audit evidence. See https://getnivoryn.com/team",
    )
    .allowUnknownOption()
    .allowExcessArguments()
    // Handled by runCli before parsing; listed here for `nivoryn --help`.
    .action(() => undefined);

  program
    .command("version")
    .description("print the version")
    .action(() => io.stdout(`nivoryn ${VERSION}\n`));

  return program;
}

/** NIV-000 is not a rule but the diagnostic for what the scan could not evaluate. */
export const DIAGNOSTIC_META: RuleMetadata = {
  id: "NIV-000",
  name: "Configuration not evaluated",
  defaultSeverity: "INFO",
  description:
    "Not a rule: a diagnostic the scanner adds when a discovered file could not be evaluated (invalid, unreadable, too large, not a regular file, a link outside the project, or past a file limit), when a rule stopped with an internal error on a file, or when a file has more findings than a report lists. The scan is then marked incomplete, and --fail-on fails unless --allow-incomplete is given.",
  risk: "Any risky settings in a file that was not evaluated are unknown. Treat it as unreviewed, not as safe.",
  remediation:
    "Fix the file (or its permissions) and scan again, pass files past a limit with --file, or review the file manually. NIV-000 cannot be accepted in the ignore file.",
  method: "static",
  appliesTo: [],
};

function isDiagnosticId(input: string): boolean {
  return /^\s*(?:niv-?)?0{1,3}\s*$/i.test(input);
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

/** The team package, loaded only when `nivoryn team` is run. Overridable for tests. */
export const teamLoader = {
  load: async (): Promise<{ runTeam(argv: string[], io: CliIO): Promise<number> }> => {
    // A variable specifier: the bundler leaves it alone, so the free CLI never contains team code.
    const spec = "@nivoryn/team";
    return (await import(/* @vite-ignore */ spec)) as {
      runTeam(argv: string[], io: CliIO): Promise<number>;
    };
  },
};

export const TEAM_NOT_INSTALLED =
  "NIVORYN Team (merge many results, org policy, drift, audit evidence) is not part of this package and is not installed. It is in a pilot; to join, see https://getnivoryn.com/team\n";

async function runTeamCommand(argv: string[], io: CliIO): Promise<number> {
  let mod: Awaited<ReturnType<typeof teamLoader.load>>;
  try {
    mod = await teamLoader.load();
  } catch {
    io.stderr(`nivoryn: ${TEAM_NOT_INSTALLED}`);
    return 2;
  }
  return mod.runTeam(argv, io);
}

export async function runCli(argv: string[], io: CliIO = defaultIO): Promise<number> {
  if (argv[0] === "team") return runTeamCommand(argv.slice(1), io);
  const state = { exitCode: 0 };
  const program = buildProgram(io, state);
  // `scan` is the default command and takes no arguments, so a word that is not a command is a typo.
  const first = argv[0];
  if (first !== undefined && !first.startsWith("-")) {
    const known = new Set(["help"]);
    for (const c of program.commands) for (const n of [c.name(), ...c.aliases()]) known.add(n);
    if (!known.has(first)) {
      io.stderr(
        `nivoryn: unknown command ${printable(first, 40)}. Commands: ${[...known].filter((n) => n !== "help").join(", ")}; run "nivoryn --help" for details.\n`,
      );
      return 2;
    }
  }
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
