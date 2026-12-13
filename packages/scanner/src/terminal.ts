import pc from "picocolors";
import type { ScanResult, Severity } from "@nivoryn/shared";
import { BRAND, neutralizeText, plainSummary, SEVERITIES } from "@nivoryn/shared";

type Colors = ReturnType<typeof pc.createColors>;

/** A string read from a file, safe to print: no control characters (terminal escapes), bounded. */
export function printable(text: string, max = 120): string {
  // Invisible characters become visible markers and CI log commands are broken up first; then
  // the remaining control bytes (tab, newline) are replaced so each item stays on one line.
  // eslint-disable-next-line no-control-regex
  const clean = neutralizeText(text).replace(/[\u0000-\u001f\u007f-\u009f]/g, "?");
  return clean.length > max ? `${clean.slice(0, max - 1)}…` : clean;
}

export function renderTerminal(
  scan: ScanResult,
  opts: { color?: boolean; verbose?: boolean } = {},
): string {
  const c: Colors = pc.createColors(opts.color ?? pc.isColorSupported);
  const sev = (s: Severity) => {
    const label = s.padEnd(8);
    switch (s) {
      case "CRITICAL":
        return c.bold(c.red(label));
      case "HIGH":
        return c.red(label);
      case "MEDIUM":
        return c.yellow(label);
      case "LOW":
        return c.blue(label);
      default:
        return c.gray(label);
    }
  };
  const lines: string[] = [];
  lines.push("");
  lines.push(
    `  ${c.bold("[") + c.blue("■") + c.bold("]")} ${c.bold("N I V O R Y N")}  ${c.gray(`scanner ${scan.tool.version}`)}`,
  );
  lines.push(`  ${c.gray(BRAND.tagline)}`);
  lines.push("");
  lines.push(`  ${c.gray("Assessment")}  ${scan.assessmentId}`);
  lines.push(
    `  ${c.gray("Project   ")}  ${printable(scan.project.name)} ${c.gray(`(${printable(scan.project.root, 200)})`)}`,
  );
  lines.push(
    `  ${c.gray("Scope     ")}  ${scan.scope.includeUserConfig ? "project + user configuration" : "project configuration only"}`,
  );
  const b = scan.baseline;
  if (b) {
    const origin = c.gray(`(${printable(b.assessmentId)}, nivoryn ${printable(b.toolVersion)})`);
    const counts = [
      `${b.new} new`,
      `${b.unchanged} unchanged`,
      `${b.updated} updated`,
      `${b.absent} fixed`,
    ].join(c.gray(" · "));
    lines.push(`  ${c.gray("Baseline  ")}  ${printable(b.path, 200)} ${origin}: ${counts}`);
  }
  lines.push("");
  // A few plain sentences first, for readers who will not read the list of findings.
  const short = scan.plainSummary ?? plainSummary(scan);
  if (short.length > 0) {
    lines.push(`  ${c.bold("In short")}`);
    for (const sentence of short) lines.push(`   ${printable(sentence, 300)}`);
    lines.push("");
  }

  if (scan.sources.length === 0) {
    lines.push(`  ${c.yellow("No supported agent configuration files were found.")}`);
    lines.push(
      `  ${c.gray("Nothing was evaluated. Run `nivoryn rules` to see supported files, or use --include-user-config.")}`,
    );
    lines.push("");
    return lines.join("\n");
  }

  lines.push(`  ${c.bold("Files")}`);
  for (const s of scan.sources) {
    const mark = s.status === "parsed" ? c.green("✓") : c.red("✗");
    lines.push(`   ${mark} ${printable(s.displayPath, 200)} ${c.gray(`— ${printable(s.label)}`)}`);
    if (s.detail) lines.push(`     ${c.red(printable(s.detail, 300))}`);
  }
  lines.push("");

  const findings = scan.findings.filter((f) => f.ruleId !== "NIV-000");
  // With a baseline, findings already in it are listed only with --verbose.
  const listed = b && !opts.verbose ? findings.filter((f) => f.baselineState === "new") : findings;
  const hidden = findings.length - listed.length;
  const accepted = scan.accepted ?? [];
  if (findings.length === 0 && accepted.length > 0) {
    lines.push(
      `  ${c.green("No open findings.")} ${c.gray("Every finding is an accepted risk (below).")}`,
    );
  } else if (findings.length === 0) {
    lines.push(
      `  ${c.green("No supported rule matched.")} ${c.gray("This does not mean the agent is secure — see `nivoryn rules` for what is checked.")}`,
    );
  } else {
    lines.push(`  ${c.bold("Findings")}`);
    if (b && !findings.some((f) => f.baselineState === "new"))
      lines.push(`   ${c.green("No new findings since the baseline.")}`);
    for (const f of listed) {
      const tag =
        f.method === "heuristic"
          ? c.gray(" [heuristic]")
          : f.method === "manual_review"
            ? c.gray(" [manual review]")
            : "";
      const known =
        f.baselineState === "unchanged"
          ? c.gray(" [baseline]")
          : f.baselineState === "updated"
            ? c.gray(" [baseline, updated]")
            : "";
      lines.push(`   ${sev(f.severity)} ${c.gray(f.id)} ${printable(f.title, 220)}${tag}${known}`);
      const e = f.evidence[0];
      if (e)
        lines.push(
          `            ${c.gray(`${f.ruleId} · ${printable(e.file, 200)}${e.line ? `:${e.line}` : ""}`)}`,
        );
      if (opts.verbose) {
        for (const ev of f.evidence) lines.push(`            ${c.dim(printable(ev.snippet, 300))}`);
        lines.push(`            ${c.cyan("Fix:")} ${printable(f.remediation, 2000)}`);
      }
    }
    if (hidden > 0)
      lines.push(
        `   ${c.gray(`${hidden} finding${hidden === 1 ? "" : "s"} already in the baseline (unchanged or updated) ${hidden === 1 ? "is" : "are"} hidden; --verbose shows them.`)}`,
      );
  }
  if (accepted.length > 0 || scan.ignore) {
    lines.push("");
    lines.push(
      `  ${c.bold("Accepted risks")} ${c.gray(`(${accepted.length}, from ${printable(scan.ignore?.path ?? "ignore file", 200)}; not counted by --fail-on)`)}`,
    );
    for (const f of accepted) {
      const a = f.acceptance;
      lines.push(`   ${sev(f.severity)} ${c.gray(f.id)} ${printable(f.title, 220)}`);
      const e = f.evidence[0];
      if (e)
        lines.push(
          `            ${c.gray(`${f.ruleId} · ${printable(e.file, 200)}${e.line ? `:${e.line}` : ""}`)}`,
        );
      if (a)
        lines.push(
          `            ${c.gray("Accepted until")} ${a.expires}${a.acceptedBy ? ` ${c.gray("by")} ${printable(a.acceptedBy, 120)}` : ""}${c.gray(":")} ${printable(a.reason, 300)}`,
        );
    }
    for (const w of scan.ignore?.warnings ?? [])
      lines.push(`   ${c.yellow("!")} ${printable(w, 300)}`);
  }
  lines.push("");
  const counts = SEVERITIES.map((s) => `${s} ${scan.summary.counts[s]}`).join(c.gray("  ·  "));
  lines.push(
    `  ${c.bold("Summary")}  ${counts}${accepted.length ? c.gray(`  ·  ${accepted.length} accepted`) : ""}`,
  );
  if (!scan.complete) {
    lines.push(
      `  ${c.red(c.bold("INCOMPLETE SCAN"))} ${c.red("— some files could not be evaluated. Their contents are unknown, not safe.")}`,
    );
  }
  lines.push(
    `  ${c.gray("Static configuration review only; not a certification or guarantee. Use --format html for the full report.")}`,
  );
  lines.push("");
  return lines.join("\n");
}
