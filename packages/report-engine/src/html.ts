import type { Finding, ScanResult, Severity, VerificationStatus } from "@nivoryn/shared";
import { BRAND, plainSummary, SEVERITIES } from "@nivoryn/shared";
import { brandMarkSvg } from "./brand";
import { buildReportModel, executiveSummary, type ReportModel } from "./model";
import type { ReviewAnnotations } from "@nivoryn/shared";

export function escapeHtml(value: unknown): string {
  return String(value ?? "")
    .replace(/&/g, "&amp;")
    .replace(/</g, "&lt;")
    .replace(/>/g, "&gt;")
    .replace(/"/g, "&quot;")
    .replace(/'/g, "&#39;");
}

const SEV_COLOR: Record<Severity, string> = {
  CRITICAL: "#B42318",
  HIGH: "#C4320A",
  MEDIUM: "#B54708",
  LOW: "#175CD3",
  INFO: "#475467",
};

const VERIFICATION_LABEL: Record<VerificationStatus, string> = {
  automated: "Automatically detected",
  manually_verified: "Manually verified",
  false_positive: "Reviewed — false positive",
  unverified_recommendation: "Unverified recommendation",
};

const SHORT_VERIFICATION: Record<VerificationStatus, string> = {
  automated: "Automated",
  manually_verified: "Verified",
  false_positive: "Dismissed",
  unverified_recommendation: "Recommendation",
};

const METHOD_LABEL = {
  static: "Static check",
  heuristic: "Heuristic",
  manual_review: "Requires manual review",
} as const;

/**
 * The plain-language summary. A reviewed report is summarised from the reviewed findings (changed
 * severities, dismissed findings left out); otherwise the scan's own summary is used when present.
 */
export function inShort(model: ReportModel): string[] {
  if (!model.review && model.scan.plainSummary) return model.scan.plainSummary;
  return plainSummary({
    findings: model.findings,
    complete: model.scan.complete,
    sources: model.scan.sources,
  });
}

function sevChip(s: Severity): string {
  return `<span class="sev" style="--c:${SEV_COLOR[s]}">${s}</span>`;
}

function formatDate(iso: string): string {
  const d = new Date(iso);
  return Number.isNaN(d.getTime()) ? iso : d.toISOString().slice(0, 10);
}

function findingCard(f: Finding): string {
  const ev = f.evidence
    .map(
      (e) =>
        `<div class="ev"><div class="ev-loc"><span class="mono">${escapeHtml(e.file)}${e.line ? `:${e.line}` : ""}</span>${e.pointer ? `<span class="ptr mono">${escapeHtml(e.pointer)}</span>` : ""}</div><pre class="mono">${escapeHtml(e.snippet)}</pre></div>`,
    )
    .join("");
  return `<article class="finding${f.verification === "false_positive" ? " fp" : ""}" id="${escapeHtml(f.id)}">
  <header>
    <div class="f-top">${sevChip(f.severity)}<span class="fid mono">${escapeHtml(f.id)}</span><span class="rid mono">${escapeHtml(f.ruleId)} · ${escapeHtml(f.ruleName)}</span></div>
    <h3>${escapeHtml(f.title)}</h3>
    <div class="tags"><span class="tag ver-${f.verification}">${VERIFICATION_LABEL[f.verification]}</span><span class="tag">${METHOD_LABEL[f.method]}</span><span class="tag">Confidence: ${f.confidence}</span>${f.server ? `<span class="tag mono">server: ${escapeHtml(f.server)}</span>` : ""}${[...(f.standards?.cwe ?? []), ...(f.standards?.owasp ?? [])].map((id) => `<span class="tag mono">${escapeHtml(id)}</span>`).join("")}</div>
  </header>
  <div class="f-body">
    <div><h4>What was found</h4><p>${escapeHtml(f.description)}</p></div>
    <div><h4>Why it matters</h4><p>${escapeHtml(f.risk)}</p></div>
    <div><h4>Evidence</h4>${ev}</div>
    <div><h4>Remediation</h4><p>${escapeHtml(f.remediation)}</p></div>
    ${f.reviewerNote ? `<div class="note"><h4>Reviewer note</h4><p>${escapeHtml(f.reviewerNote)}</p></div>` : ""}
  </div>
</article>`;
}

/** Accepted risks (from an ignore file): who accepted what, why, and until when. Empty without one. */
export function acceptedSection(model: ReportModel): string {
  const { accepted } = model;
  const ignore = model.scan.ignore;
  if (!accepted.length && !ignore) return "";
  const rows = accepted
    .map((f) => {
      const a = f.acceptance;
      const e = f.evidence[0];
      return `<tr><td class="mono">${escapeHtml(f.id)}</td><td>${sevChip(f.severity)}</td><td>${escapeHtml(f.title)}<div class="small mono">${escapeHtml(f.ruleId)}${e ? ` · ${escapeHtml(e.file)}${e.line ? `:${e.line}` : ""}` : ""}</div></td><td>${escapeHtml(a?.reason ?? "")}</td><td class="nw">${escapeHtml(a?.expires ?? "")}</td><td>${escapeHtml(a?.acceptedBy ?? "—")}</td></tr>`;
    })
    .join("");
  const warnings = (ignore?.warnings ?? []).map((w) => `<li>${escapeHtml(w)}</li>`).join("");
  return `<section id="accepted">
    <h2>Accepted risks</h2>
    <p>Findings a person accepted as known risks, with the reason they gave and the date the acceptance ends. They are not counted above. After the expiry date they are reported as findings again.</p>
    ${accepted.length ? `<table><thead><tr><th>ID</th><th>Severity</th><th>Finding</th><th>Reason</th><th>Expires</th><th>Accepted by</th></tr></thead><tbody>${rows}</tbody></table>` : "<p>No finding is currently accepted.</p>"}
    ${warnings ? `<ul class="small" style="margin-top:10px">${warnings}</ul>` : ""}
  </section>`;
}

const SOURCE_STATUS_LABEL = {
  parsed: "Evaluated",
  parse_error: "Not evaluated — invalid",
  unreadable: "Not evaluated — unreadable",
  skipped: "Not evaluated — skipped",
} as const;

export interface HtmlOptions {
  review?: ReviewAnnotations;
}

export function renderHtml(scan: ScanResult, opts: HtmlOptions = {}): string {
  const model: ReportModel = buildReportModel(scan, opts.review);
  const { counts, total, findings, review } = model;
  const max = Math.max(1, ...SEVERITIES.map((s) => counts[s]));
  const title = review ? "AI Agent Security Review" : "AI Agent Configuration Scan";
  const automated = findings.filter((f) => f.verification === "automated").length;
  const verified = findings.filter((f) => f.verification === "manually_verified").length;
  const recs = findings.filter((f) => f.verification === "unverified_recommendation").length;
  const fps = findings.filter((f) => f.verification === "false_positive").length;
  const retest = review?.retest?.status ?? "not_requested";
  const retestLabel = {
    not_requested: "Not requested",
    requested: "Requested — pending",
    completed: "Completed",
  }[retest];

  const findingRows = findings
    .map(
      (f) =>
        `<tr><td class="mono"><a href="#${escapeHtml(f.id)}">${escapeHtml(f.id)}</a></td><td>${sevChip(f.severity)}</td><td>${escapeHtml(f.title)}</td><td class="mono">${escapeHtml(f.ruleId)}</td><td class="nw">${SHORT_VERIFICATION[f.verification]}</td></tr>`,
    )
    .join("");

  const bars = SEVERITIES.map(
    (s) =>
      `<div class="bar-row"><span class="bar-label">${s}</span><span class="bar"><span style="width:${(counts[s] / max) * 100}%;background:${SEV_COLOR[s]}"></span></span><span class="bar-n mono">${counts[s]}</span></div>`,
  ).join("");

  const sources = scan.sources.length
    ? scan.sources
        .map(
          (s) =>
            `<tr><td class="mono">${escapeHtml(s.displayPath)}</td><td>${escapeHtml(s.label)}</td><td>${s.scope}</td><td class="st-${s.status}">${SOURCE_STATUS_LABEL[s.status]}${s.detail ? `<div class="small">${escapeHtml(s.detail)}</div>` : ""}</td></tr>`,
        )
        .join("")
    : `<tr><td colspan="4">No supported configuration files were found.</td></tr>`;

  const coverage = scan.coverage
    .map(
      (c) =>
        `<tr><td class="mono">${escapeHtml(c.ruleId)}</td><td>${escapeHtml(c.ruleName)}</td><td>${c.status === "evaluated" ? `Evaluated on ${c.sourcesEvaluated} file${c.sourcesEvaluated === 1 ? "" : "s"}` : "Not applicable — no matching files"}</td><td class="mono">${c.findings}</td></tr>`,
    )
    .join("");

  const extraRecs = (review?.additionalRecommendations ?? [])
    .map((r) => `<li><strong>${escapeHtml(r.title)}</strong> — ${escapeHtml(r.detail)}</li>`)
    .join("");

  return `<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta http-equiv="Content-Security-Policy" content="default-src 'none'; style-src 'unsafe-inline'; img-src data:; base-uri 'none'; form-action 'none'">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>${escapeHtml(`NIVORYN ${title} — ${scan.project.name} — ${scan.assessmentId}`)}</title>
<style>
:root{--ink:#111418;--ink2:#3A4049;--muted:#6B7280;--line:#E4E2DC;--paper:#FAFAF7;--card:#FFFFFF;--graphite:#0E1013;--off:#ECEAE4;--accent:#3B82F6}
*{box-sizing:border-box}
html{-webkit-print-color-adjust:exact;print-color-adjust:exact}
body{margin:0;background:var(--paper);color:var(--ink);font:14px/1.55 Inter,"Helvetica Neue",ui-sans-serif,system-ui,-apple-system,"Segoe UI",Roboto,sans-serif}
.mono{font-family:"JetBrains Mono",ui-monospace,SFMono-Regular,Menlo,Consolas,monospace;font-size:12px}
.wrap{max-width:960px;margin:0 auto;padding:0 32px}
.cover{background:var(--graphite);color:var(--off);padding:40px 0 36px}
.brand{display:flex;align-items:center;gap:12px;font-weight:600;letter-spacing:.32em;font-size:13px}
.cover h1{font-size:32px;line-height:1.15;font-weight:600;letter-spacing:-.01em;margin:40px 0 8px}
.cover .sub{color:#9AA0A9;margin:0}
.meta{display:grid;grid-template-columns:repeat(4,1fr);gap:0;margin-top:32px;border-top:1px solid #2A2F37}
.meta div{padding:14px 16px 0 0}
.meta dt{font-size:11px;letter-spacing:.12em;text-transform:uppercase;color:#9AA0A9}
.meta dd{margin:4px 0 0;font-size:14px;word-break:break-word}
.notice{border:1px solid var(--line);border-left:3px solid var(--accent);background:var(--card);padding:14px 18px;margin:28px 0 0;color:var(--ink2);font-size:13px}
.incomplete{border-left-color:#B42318;background:#FEF3F2;color:#7A271A}
section{padding:28px 0 4px}
h2{font-size:12px;letter-spacing:.16em;text-transform:uppercase;color:var(--muted);font-weight:600;margin:0 0 14px;padding-bottom:10px;border-bottom:1px solid var(--line)}
h3{font-size:17px;margin:8px 0 10px;font-weight:600;letter-spacing:-.005em}
h4{font-size:11px;letter-spacing:.12em;text-transform:uppercase;color:var(--muted);margin:0 0 4px;font-weight:600}
p{margin:0 0 10px}
.in-short{margin:0;padding-left:20px;font-size:17px;line-height:1.6}.summary-grid{display:grid;grid-template-columns:1.4fr 1fr;gap:32px;align-items:start}
.bar-row{display:grid;grid-template-columns:80px 1fr 28px;align-items:center;gap:10px;margin:6px 0;font-size:12px}
.bar-label{color:var(--ink2);font-weight:600;letter-spacing:.04em}
.bar{height:8px;background:#EEECE6;display:block}
.bar span{display:block;height:100%}
.bar-n{text-align:right}
.kpis{display:grid;grid-template-columns:repeat(4,1fr);border:1px solid var(--line);background:var(--card);margin-top:16px}
.kpis div{padding:12px 14px;border-right:1px solid var(--line)}
.kpis div:last-child{border-right:0}
.kpis b{display:block;font-size:20px;font-weight:600}
.kpis span{font-size:11px;color:var(--muted);text-transform:uppercase;letter-spacing:.08em}
table{width:100%;border-collapse:collapse;background:var(--card);border:1px solid var(--line);font-size:13px}
th,td{text-align:left;padding:9px 12px;border-bottom:1px solid var(--line);vertical-align:top}
th{font-size:11px;letter-spacing:.1em;text-transform:uppercase;color:var(--muted);font-weight:600;background:#F4F3EF}
td a{color:var(--ink)}
td.mono,td.nw{white-space:nowrap}
h2,h3,h4{break-after:avoid;page-break-after:avoid}
.small{font-size:12px;color:var(--muted);margin-top:2px}
.st-parsed{color:#067647}.st-parse_error,.st-unreadable,.st-skipped{color:#B42318}
.sev{display:inline-block;font:600 10.5px/1 Inter,ui-sans-serif,system-ui,sans-serif;letter-spacing:.08em;padding:4px 7px;color:var(--c);border:1px solid var(--c);background:color-mix(in srgb,var(--c) 7%,white)}
.finding{background:var(--card);border:1px solid var(--line);margin:0 0 16px;break-inside:avoid;page-break-inside:avoid}
.finding header{padding:16px 20px 12px;border-bottom:1px solid var(--line)}
.finding.fp{opacity:.6}
.f-top{display:flex;align-items:center;gap:10px;flex-wrap:wrap}
.fid{font-weight:600}.rid{color:var(--muted)}
.tags{display:flex;gap:6px;flex-wrap:wrap}
.tag{font-size:11px;padding:2px 8px;border:1px solid var(--line);color:var(--ink2);background:#F7F6F2}
.ver-manually_verified{border-color:#067647;color:#067647;background:#ECFDF3}
.ver-unverified_recommendation{border-color:#B54708;color:#B54708;background:#FFFAEB}
.f-body{padding:14px 20px 8px;display:grid;gap:12px}
.ev{border:1px solid var(--line);margin:6px 0}
.ev-loc{display:flex;justify-content:space-between;gap:12px;padding:6px 10px;background:#F4F3EF;border-bottom:1px solid var(--line);flex-wrap:wrap}
.ptr{color:var(--muted)}
pre{margin:0;padding:10px;white-space:pre-wrap;word-break:break-word;background:#FBFBF9}
.note{border-left:3px solid #067647;padding-left:12px}
ul{margin:0;padding-left:18px}li{margin:4px 0}
footer.doc{border-top:1px solid var(--line);margin-top:36px;padding:18px 0 40px;color:var(--muted);font-size:12px;display:flex;justify-content:space-between;gap:24px}
@media (max-width:720px){.meta,.kpis{grid-template-columns:repeat(2,1fr)}.summary-grid{grid-template-columns:1fr}.wrap{padding:0 16px}th:nth-child(5),td:nth-child(5){display:none}}
@media print{body{background:#fff}.finding,.kpis,table{background:#fff}section{padding-top:18px}@page{size:A4;margin:14mm 0}a{text-decoration:none}}
</style>
</head>
<body>
<div class="cover"><div class="wrap">
  <div class="brand">${brandMarkSvg({ size: 26, stroke: "#ECEAE4" })}<span>NIVORYN</span></div>
  <h1>${escapeHtml(title)}</h1>
  <p class="sub">${escapeHtml(review?.workflowName ? `Workflow: ${review.workflowName}` : "Configuration and permissions assessment")}</p>
  <dl class="meta">
    <div><dt>Assessment ID</dt><dd class="mono">${escapeHtml(scan.assessmentId)}</dd></div>
    <div><dt>Date</dt><dd>${escapeHtml(formatDate(scan.createdAt))}</dd></div>
    <div><dt>Project</dt><dd>${escapeHtml(scan.project.name)}</dd></div>
    <div><dt>${review?.clientName ? "Prepared for" : "Scope"}</dt><dd>${escapeHtml(review?.clientName ?? (scan.scope.includeUserConfig ? "Project + user config" : "Project config"))}</dd></div>
  </dl>
</div></div>
<main class="wrap">
  <div class="notice${scan.complete ? "" : " incomplete"}">${
    scan.complete
      ? 'This report describes risky patterns detected in agent configuration files. It is not a certification, audit opinion or guarantee of security. Areas that were not evaluated are listed under <a href="#unknown">Not checked</a>.'
      : "<strong>Incomplete scan.</strong> One or more configuration files could not be evaluated (see Scope). Their contents are unknown and must not be treated as safe."
  }</div>

  <section id="in-short">
    <h2>In short</h2>
    <ul class="in-short">${inShort(model)
      .map((s) => `<li>${escapeHtml(s)}</li>`)
      .join("")}</ul>
  </section>

  <section id="summary">
    <h2>Executive summary</h2>
    <div class="summary-grid">
      <div>${executiveSummary(model)
        .map((p) => `<p>${escapeHtml(p)}</p>`)
        .join("")}</div>
      <div>${bars}</div>
    </div>
    <div class="kpis">
      <div><b>${total}</b><span>Findings</span></div>
      <div><b>${automated}</b><span>Automated</span></div>
      <div><b>${verified}</b><span>Manually verified</span></div>
      <div><b>${recs + fps}</b><span>Recs / dismissed</span></div>
    </div>
  </section>

  <section id="scope">
    <h2>Scope</h2>
    <p>Configuration files discovered at explicit, supported locations. Files were read locally; no servers or commands were executed.</p>
    <table><thead><tr><th>File</th><th>Source</th><th>Scope</th><th>Status</th></tr></thead><tbody>${sources}</tbody></table>
    <p class="small" style="margin-top:10px">Supported sources: ${scan.scope.supportedSources.map(escapeHtml).join(" · ")}</p>
  </section>

  <section id="findings-index">
    <h2>Findings by severity</h2>
    ${findings.length ? `<table><thead><tr><th>ID</th><th>Severity</th><th>Finding</th><th>Rule</th><th>Status</th></tr></thead><tbody>${findingRows}</tbody></table>` : "<p>No supported rule produced a finding. See Limitations — this does not establish that the configuration is secure.</p>"}
  </section>

  ${findings.length ? `<section id="findings"><h2>Findings in detail</h2>${findings.map(findingCard).join("")}</section>` : ""}

  ${acceptedSection(model)}

  ${extraRecs ? `<section id="recommendations"><h2>Additional recommendations</h2><p class="small">Unverified recommendations from the reviewer, not tied to an automated detection.</p><ul>${extraRecs}</ul></section>` : ""}

  <section id="unknown">
    <h2>Not checked / unknown</h2>
    <p>The following areas were outside what this assessment could evaluate. Their security posture is <strong>unknown</strong>, not safe.</p>
    <ul>${model.diagnostics.map((d) => `<li>${escapeHtml(d.title)} — ${escapeHtml(d.description)}</li>`).join("")}${scan.notChecked.map((n) => `<li>${escapeHtml(n)}</li>`).join("")}</ul>
  </section>

  <section id="coverage">
    <h2>Rule coverage</h2>
    <table><thead><tr><th>Rule</th><th>Name</th><th>Coverage</th><th>Findings</th></tr></thead><tbody>${coverage}</tbody></table>
  </section>

  <section id="limitations">
    <h2>Limitations</h2>
    <ul>${scan.limitations.map((l) => `<li>${escapeHtml(l)}</li>`).join("")}</ul>
    <p class="small" style="margin-top:10px">Verification legend — <b>Automatically detected</b>: produced by a deterministic rule, not reviewed by a person. <b>Manually verified</b>: confirmed by a NIVORYN reviewer against the supplied configuration. <b>Unverified recommendation</b>: advice not verified against the live system.</p>
  </section>

  <section id="retest">
    <h2>Retest status</h2>
    <p><strong>${escapeHtml(retestLabel)}</strong>${review?.retest?.date ? ` — ${escapeHtml(review.retest.date)}` : ""}${review?.retest?.notes ? `. ${escapeHtml(review.retest.notes)}` : ""}</p>
    ${review?.reviewer ? `<p class="small">Reviewed by ${escapeHtml(review.reviewer)}.</p>` : ""}
  </section>

  <footer class="doc">
    <span>NIVORYN scanner ${escapeHtml(scan.tool.version)} · report schema ${escapeHtml(scan.schemaVersion)} · ${escapeHtml(scan.assessmentId)}</span>
    <span>${escapeHtml(BRAND.tagline)}</span>
  </footer>
</main>
</body>
</html>`;
}
