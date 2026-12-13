import type { Finding, ReviewAnnotations, ScanResult, Severity } from "@nivoryn/shared";
import { neutralizeText, plainText, redactText, SEVERITIES } from "@nivoryn/shared";
import { escapeHtml, inShort } from "./html";
import { buildReportModel, type ReportModel } from "./model";

/**
 * Client hand-over report (`nivoryn report --client "<name>" --prepared-by "<agency>"`): a plain
 * document an agency gives its client. Cover, one-paragraph summary, findings by severity with the
 * fix, accepted risks, and what was and was not checked. No vendor branding beyond the footer line.
 */
export interface ClientReportOptions {
  client: string;
  preparedBy?: string;
  review?: ReviewAnnotations;
}

/** Text typed by a person (client, agency, reason): redacted, one line, no escapes, bounded. */
function label(text: string, max = 200): string {
  const clean = plainText(redactText(text));
  return clean.length > max ? `${clean.slice(0, max - 1)}…` : clean;
}

/** Any text in the report: no terminal escape sequences or hidden characters, then HTML-escaped. */
function h(text: unknown): string {
  return escapeHtml(plainText(String(text ?? "")));
}

const SEV_COLOR: Record<Severity, string> = {
  CRITICAL: "#B42318",
  HIGH: "#C4320A",
  MEDIUM: "#B54708",
  LOW: "#175CD3",
  INFO: "#475467",
};

const SEV_WORD: Record<Severity, string> = {
  CRITICAL: "critical",
  HIGH: "high",
  MEDIUM: "medium",
  LOW: "low",
  INFO: "informational",
};

const SEV_ADVICE: Record<Severity, string> = {
  CRITICAL: "Fix before the agent is used with production systems or client data.",
  HIGH: "Fix soon; these give the agent more access than it should have.",
  MEDIUM: "Plan a fix; these widen what a mistake or a malicious input could do.",
  LOW: "Good practice; fix when convenient.",
  INFO: "For information.",
};

function day(iso: string): string {
  const d = new Date(iso);
  return Number.isNaN(d.getTime()) ? iso : d.toISOString().slice(0, 10);
}

function plural(n: number, one: string, many = `${one}s`): string {
  return `${n} ${n === 1 ? one : many}`;
}

function location(f: Finding): string {
  const e = f.evidence[0];
  return e ? `${e.file}${e.line ? `:${e.line}` : ""}` : "";
}

/** One paragraph, in plain words, for someone who will not read the rest. */
export function clientSummary(model: ReportModel, client: string, preparedBy?: string): string {
  const { scan, counts, total } = model;
  const open = model.findings.filter((f) => f.verification !== "false_positive");
  const parsed = scan.sources.filter((s) => s.status === "parsed").length;
  const who = preparedBy ? preparedBy : "We";
  const parts: string[] = [];
  if (scan.sources.length === 0) {
    parts.push(
      `${who} looked for AI agent configuration files for ${client} on ${day(scan.createdAt)} and found none that this review supports, so nothing was checked and no conclusion can be drawn.`,
    );
    return parts.join(" ");
  }
  parts.push(
    `${who} reviewed the AI agent configuration of ${client} on ${day(scan.createdAt)}: ${plural(parsed, "configuration file")} of ${scan.sources.length} found ${parsed === 1 ? "was" : "were"} checked.`,
  );
  if (total === 0) {
    parts.push("None of the risky patterns this review looks for was found among the open items.");
  } else {
    const bySev = SEVERITIES.filter((s) => counts[s] > 0).map((s) => `${counts[s]} ${SEV_WORD[s]}`);
    parts.push(
      `${plural(total, "issue")} ${total === 1 ? "needs" : "need"} attention (${bySev.join(", ")}).`,
    );
    if (open.some((f) => f.severity === "CRITICAL" || f.severity === "HIGH"))
      parts.push(
        "The critical and high issues should be fixed before the agent is given access to production systems or client data.",
      );
  }
  const n = model.accepted.length;
  if (n)
    parts.push(
      n === 1
        ? "1 further issue was accepted as a known risk, with a recorded reason and an end date."
        : `${n} further issues were accepted as known risks, each with a recorded reason and an end date.`,
    );
  if (!scan.complete)
    parts.push(
      "Some files could not be checked; their content is unknown and must not be assumed safe.",
    );
  parts.push(
    "This review covers configuration files only; it is not a certification or a guarantee of security.",
  );
  return parts.join(" ");
}

function findingBlock(f: Finding): string {
  const ev = f.evidence
    .map(
      (e) =>
        `<div class="ev"><div class="mono small">${h(e.file)}${e.line ? `:${e.line}` : ""}${e.pointer ? ` · ${h(e.pointer)}` : ""}</div><pre class="mono">${escapeHtml(neutralizeText(e.snippet))}</pre></div>`,
    )
    .join("");
  return `<article class="finding" id="${h(f.id)}">
  <div class="f-top"><span class="sev" style="--c:${SEV_COLOR[f.severity]}">${f.severity}</span><span class="mono small">${h(f.id)} · ${h(f.ruleId)}</span></div>
  <h3>${h(f.title)}</h3>
  <p><strong>What we found.</strong> ${h(f.description)}</p>
  <p><strong>Why it matters.</strong> ${h(f.risk)}</p>
  <p class="fix"><strong>How to fix it.</strong> ${h(f.remediation)}</p>
  ${f.reviewerNote ? `<p><strong>Reviewer note.</strong> ${h(f.reviewerNote)}</p>` : ""}
  <details open><summary class="small">Where</summary>${ev}</details>
</article>`;
}

export function renderClientHtml(scan: ScanResult, opts: ClientReportOptions): string {
  const model = buildReportModel(scan, opts.review);
  const client = label(opts.client) || "the client";
  const preparedBy = opts.preparedBy ? label(opts.preparedBy) || undefined : undefined;
  const version = label(scan.tool.version, 40);
  const open = model.findings.filter((f) => f.verification !== "false_positive");
  const dismissed = model.findings.length - open.length;

  const bySeverity = SEVERITIES.map((s) => {
    const list = open.filter((f) => f.severity === s);
    if (!list.length) return "";
    return `<section class="sev-group"><h2>${s[0]}${s.slice(1).toLowerCase()} (${list.length})</h2><p class="small">${SEV_ADVICE[s]}</p>${list.map(findingBlock).join("")}</section>`;
  }).join("");

  const acceptedRows = model.accepted
    .map((f) => {
      const a = f.acceptance;
      return `<tr><td><span class="sev" style="--c:${SEV_COLOR[f.severity]}">${f.severity}</span></td><td>${h(f.title)}<div class="small mono">${h(f.ruleId)} · ${h(location(f))}</div></td><td>${h(label(a?.reason ?? "", 1000))}</td><td class="nw">${h(a?.expires ?? "")}</td><td>${h(a?.acceptedBy ? label(a.acceptedBy) : "—")}</td></tr>`;
    })
    .join("");
  const expired = scan.ignore?.expired ?? 0;

  const parsed = scan.sources.filter((s) => s.status === "parsed");
  const notParsed = scan.sources.filter((s) => s.status !== "parsed");
  const evaluatedRules = scan.coverage.filter((c) => c.status === "evaluated");
  const notApplicable = scan.coverage.filter((c) => c.status === "not_applicable");

  const checked = [
    ...parsed.map((s) => `<li><span class="mono">${h(s.displayPath)}</span> — ${h(s.label)}</li>`),
  ].join("");
  const notChecked = [
    ...notParsed.map(
      (s) =>
        `<li><span class="mono">${h(s.displayPath)}</span> — could not be checked${s.detail ? ` (${h(s.detail)})` : ""}. Its content is unknown, not safe.</li>`,
    ),
    ...model.diagnostics.map((d) => `<li>${h(d.title)}</li>`),
    ...(notApplicable.length
      ? [
          `<li>Checks with nothing to look at in this project: ${notApplicable.map((c) => h(c.ruleName)).join("; ")}.</li>`,
        ]
      : []),
    ...scan.notChecked.map((n) => `<li>${h(n)}</li>`),
  ].join("");

  const title = `AI agent security review — ${client}`;
  return `<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta http-equiv="Content-Security-Policy" content="default-src 'none'; style-src 'unsafe-inline'; img-src data:; base-uri 'none'; form-action 'none'">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>${escapeHtml(title)}</title>
<style>
:root{--ink:#16181D;--ink2:#3A4049;--muted:#6B7280;--line:#E3E3E0;--paper:#FFFFFF}
*{box-sizing:border-box}
html{-webkit-print-color-adjust:exact;print-color-adjust:exact}
body{margin:0;background:var(--paper);color:var(--ink);font:14px/1.6 "Helvetica Neue",ui-sans-serif,system-ui,-apple-system,"Segoe UI",Roboto,sans-serif}
.wrap{max-width:860px;margin:0 auto;padding:0 32px}
.mono{font-family:ui-monospace,SFMono-Regular,Menlo,Consolas,monospace;font-size:12px}
.small{font-size:12px;color:var(--muted)}
.cover{padding:72px 0 40px;border-bottom:2px solid var(--ink);break-after:page;page-break-after:always;min-height:60vh}
.cover .kicker{font-size:12px;letter-spacing:.14em;text-transform:uppercase;color:var(--muted)}
.cover h1{font-size:34px;line-height:1.15;margin:16px 0 40px;font-weight:600}
.cover dl{display:grid;grid-template-columns:160px 1fr;gap:10px 16px;margin:0}
.cover dt{color:var(--muted);font-size:12px;letter-spacing:.08em;text-transform:uppercase;padding-top:2px}
.cover dd{margin:0;font-size:15px;word-break:break-word}
section{padding:28px 0 4px}
h2{font-size:18px;margin:0 0 10px;font-weight:600;padding-bottom:8px;border-bottom:1px solid var(--line)}
h3{font-size:16px;margin:8px 0 8px;font-weight:600}
h2,h3{break-after:avoid;page-break-after:avoid}
p{margin:0 0 10px}
.lead{font-size:15px}
.sev{display:inline-block;font:600 10.5px/1 ui-sans-serif,system-ui,sans-serif;letter-spacing:.08em;padding:4px 7px;color:var(--c);border:1px solid var(--c)}
.finding{border:1px solid var(--line);padding:14px 18px 8px;margin:0 0 14px;break-inside:avoid;page-break-inside:avoid}
.f-top{display:flex;gap:10px;align-items:center}
.fix{border-left:3px solid #067647;padding-left:10px}
.ev{margin:6px 0}
pre{margin:4px 0 0;padding:8px;white-space:pre-wrap;word-break:break-word;background:#F7F7F5;border:1px solid var(--line)}
table{width:100%;border-collapse:collapse;font-size:13px}
th,td{text-align:left;padding:8px 10px;border-bottom:1px solid var(--line);vertical-align:top}
th{font-size:11px;letter-spacing:.08em;text-transform:uppercase;color:var(--muted);font-weight:600}
td.nw{white-space:nowrap}
ul{margin:0 0 10px;padding-left:18px}li{margin:3px 0}
footer{border-top:1px solid var(--line);margin-top:36px;padding:14px 0 40px;color:var(--muted);font-size:11px}
@media (max-width:640px){.wrap{padding:0 16px}.cover dl{grid-template-columns:1fr}}
@media print{@page{size:A4;margin:16mm 0}}
</style>
</head>
<body>
<main class="wrap">
  <div class="cover">
    <div class="kicker">Security review</div>
    <h1>AI agent configuration review</h1>
    <dl>
      <dt>Prepared for</dt><dd>${escapeHtml(client)}</dd>
      ${preparedBy ? `<dt>Prepared by</dt><dd>${escapeHtml(preparedBy)}</dd>` : ""}
      <dt>Date</dt><dd>${h(day(scan.createdAt))}</dd>
      <dt>Project</dt><dd>${h(scan.project.name)}</dd>
      <dt>Scanner version</dt><dd class="mono">${escapeHtml(version)}</dd>
      <dt>Reference</dt><dd class="mono">${h(scan.assessmentId)}</dd>
    </dl>
  </div>

  <section id="summary">
    <h2>Summary</h2>
    <p class="lead">${escapeHtml(clientSummary(model, client, preparedBy))}</p>
    <ul id="in-short">${inShort(model)
      .map((s) => `<li>${escapeHtml(s)}</li>`)
      .join("")}</ul>
  </section>

  <section id="findings">
    <h2>Findings by severity</h2>
    ${open.length ? "" : "<p>No open findings.</p>"}
    ${dismissed ? `<p class="small">${plural(dismissed, "finding was", "findings were")} reviewed and dismissed as false positives; ${dismissed === 1 ? "it is" : "they are"} not listed.</p>` : ""}
  </section>
  ${bySeverity}

  <section id="accepted">
    <h2>Accepted risks</h2>
    ${
      model.accepted.length
        ? `<p>These findings were accepted as known risks. They are not counted above. Each acceptance ends on its expiry date, after which the finding is reported again.</p>
    <table><thead><tr><th>Severity</th><th>Finding</th><th>Reason</th><th>Expires</th><th>Accepted by</th></tr></thead><tbody>${acceptedRows}</tbody></table>`
        : "<p>No risks were accepted.</p>"
    }
    ${expired ? `<p class="small">${plural(expired, "earlier acceptance has", "earlier acceptances have")} expired; any finding ${expired === 1 ? "it" : "they"} covered is listed with the findings above again.</p>` : ""}
  </section>

  <section id="scope">
    <h2>What was checked</h2>
    ${checked ? `<ul>${checked}</ul>` : "<p>No supported configuration file was found.</p>"}
    <p class="small">${plural(evaluatedRules.length, "check")} ran against these files. Files were read locally; no server or command found in them was run.</p>
    <h2 style="margin-top:20px">What was not checked</h2>
    <p>The security of the following is <strong>unknown</strong>, not confirmed safe.</p>
    <ul>${notChecked}</ul>
  </section>

  <footer>Scanned with NIVORYN ${escapeHtml(version)}</footer>
</main>
</body>
</html>`;
}
