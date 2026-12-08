import { describe, expect, it } from "vitest";
import {
  expressionParts,
  n8nApprovalGaps,
  n8nCommandExecution,
  n8nUntrustedFlows,
  namedSources,
  stripComments,
  usesAnswerText,
} from "../src/rules/n8n";
import { n8nDoc } from "./audit-n8n-helpers";

/**
 * Audit R4 (scanner-robustness probe 04), the n8n rules' part: regular expressions that rescanned the
 * rest of a string for every unclosed opener ("{{", "/*", "$('", "!" before spaces). Each is now a
 * single pass. Every new function is compared with the old regular expression (kept here) on
 * ordinary and random inputs, and timed on the hostile input with a generous budget.
 */

// The old expressions, exactly as they were.
const OLD = {
  stripJs: (code: string) =>
    code.replace(/\/\*[\s\S]*?\*\//g, " ").replace(/(^|[\s;{}])\/\/.*$/gm, "$1"),
  parts: (text: string) => [...text.matchAll(/\{\{([\s\S]*?)\}\}/g)].map((m) => m[1]!),
  named: (expr: string) =>
    [...expr.matchAll(/\$\(\s*(['"])(.+?)\1\s*\)|\$node\[\s*(['"])(.+?)\3\s*\]/g)].map(
      (m) => m[2] ?? m[4]!,
    ),
  usesAnswer: (s: string) =>
    /\{\{[^}]*(data\.approved|\$json\.data\b|\$\(['"][^'"]+['"]\)\.(item|first|last|all)\(\)[^}]*\.data\b)/.test(
      s,
    ),
  negated: (s: string) => /!\s*\(?\s*\$json(\?\.|\.)data(\?\.|\.)approved/.test(s),
};
const NEGATED = (s: string) => /!\s*(?:\(\s*)?\$json(\?\.|\.)data(\?\.|\.)approved/.test(s);

function rng(seed: number) {
  let a = seed >>> 0;
  return () => {
    a = (a + 0x6d2b79f5) >>> 0;
    let t = a;
    t = Math.imul(t ^ (t >>> 15), t | 1);
    t ^= t + Math.imul(t ^ (t >>> 7), t | 61);
    return ((t ^ (t >>> 14)) >>> 0) / 4294967296;
  };
}
/** Random strings built from the pieces each expression cares about. */
function randomTexts(pieces: string[], count: number, seed: number): string[] {
  const rand = rng(seed);
  return Array.from({ length: count }, () => {
    const len = Math.floor(rand() * 14);
    let s = "";
    for (let i = 0; i < len; i++) s += pieces[Math.floor(rand() * pieces.length)];
    return s;
  });
}
const LINE_BREAK = String.fromCodePoint(0x2028);
const NBSP = String.fromCodePoint(0xa0);

function timed(f: () => void): number {
  const t = performance.now();
  f();
  return performance.now() - t;
}
const BIG = 200_000;
const rep = (unit: string) => unit.repeat(Math.ceil(BIG / unit.length));

describe("block comments in Code nodes", () => {
  const ordinary = [
    "const a = 1; /* note */ return a;",
    "/* header */\n// line\nconst x = require('fs'); // eval(\n/* a */ /* b */",
    "/*/ not closed",
    "/**/x/***/y/* */",
    "a /* unclosed",
    "x = '/* in a string */'; eval(y)",
    "",
  ];
  it("gives the same text as the old expression", () => {
    for (const s of [
      ...ordinary,
      ...randomTexts(["/*", "*/", "*", "/", "//", "\n", "a", " ", ";", "{"], 3000, 1),
    ])
      expect(stripComments(s, false)).toBe(OLD.stripJs(s));
  });
  it('is fast on 200 KB of "/* "', () => {
    const s = rep("/* ");
    expect(timed(() => stripComments(s, false))).toBeLessThan(1000);
  });
});

describe("{{ }} pieces of an expression", () => {
  it("gives the same pieces as the old expression", () => {
    const ordinary = [
      "=SELECT * FROM t WHERE id = '{{ $json.id }}' AND n = {{ $json.n }}",
      "={{ {a: 1} }}}",
      "{{ open",
      "{{}}{{x}}",
      "{{{x}}}",
    ];
    for (const s of [...ordinary, ...randomTexts(["{{", "}}", "{", "}", "x", " ", "\n"], 3000, 2)])
      expect(expressionParts(s)).toEqual(OLD.parts(s));
  });
  it('is fast on 200 KB of "{"', () => {
    const s = `=${rep("{")}`;
    expect(timed(() => expressionParts(s))).toBeLessThan(1000);
  });
});

describe("node names read by an expression", () => {
  it("gives the same names as the old expression", () => {
    const ordinary = [
      "{{ $('Webhook').item.json.url }}",
      `{{ $node["Config"].json.host + $('Form').first().json.x }}`,
      "{{ $( 'Spaced' ) }}",
      "{{ $('it\\'s') }}",
      "{{ $('a'b') }}",
      "{{ $('') }} {{ $('x\ny') }}",
      `{{ $node[ 'N' ]. $node["unclosed }}`,
    ];
    const pieces = [
      ...["$(", "$node[", "'", '"', ")", "]", " ", "\n", LINE_BREAK, NBSP, "ab", "x"],
      ...["$('", '$("', "$( '", "$node['", '$node[ "', "')", '")', "' )", "']", '" ]'],
    ];
    for (const s of [...ordinary, ...randomTexts(pieces, 5000, 3)])
      expect(namedSources(s)).toEqual(OLD.named(s));
  });
  it(`is fast on 200 KB of "$('" and of '$node["'`, () => {
    for (const unit of ["$('", '$node["', "$( '", "$('a' "]) {
      const s = rep(unit);
      expect(timed(() => namedSources(s))).toBeLessThan(1000);
    }
  });
});

describe("expressions that use the approval answer", () => {
  it("gives the same answer as the old expression", () => {
    const ordinary = [
      "{\"text\":\"={{ $json.data.approved ? 'yes' : 'no' }}\"}",
      '{"v":"={{ $(\'Ask\').item().json.data.approved }}"}',
      '{"v":"={{ $(\'Ask\').first().json.data }}"}',
      '{"v":"={{ $json.database }}"}',
      '{"v":"Approved by {{ $json.name }}"}',
      '{"v":"{{ x } data.approved"}',
      '{"v":"={{ $("Ask").all() }} .data"}',
    ];
    const pieces = [
      "{{",
      "}",
      "{",
      "data.approved",
      "$json.data",
      "$json.datab",
      "$('A')",
      '$("B")',
      ".item()",
      ".all()",
      ".data",
      ".datax",
      " ",
      "'",
      "x",
    ];
    for (const s of [...ordinary, ...randomTexts(pieces, 6000, 4)])
      expect(usesAnswerText(s)).toBe(OLD.usesAnswer(s));
  });
  it("is fast on 200 KB of hostile pieces", () => {
    for (const unit of ["{", "{{", "{{$('a').item()", "$('a').item()"]) {
      const s = `{{${rep(unit)}`;
      expect(timed(() => usesAnswerText(s))).toBeLessThan(1000);
    }
  });
});

describe("a negated answer test in an IF condition", () => {
  it("matches the same texts as the old expression", () => {
    const ordinary = [
      "={{ !$json.data.approved }}",
      "={{ ! ( $json.data?.approved) }}",
      "={{ !(  $json?.data.approved }}",
      "={{ $json.data.approved }}",
      "={{ !!x }}",
    ];
    const pieces = [
      ...["!", " ", "(", "\t", "$json", ".", "?.", "data", "approved", "x"],
      ...["$json.data.approved", "$json?.data?.approved", "$json.data?.approved", "!(", "! "],
    ];
    for (const s of [...ordinary, ...randomTexts(pieces, 4000, 5)])
      expect(NEGATED(s)).toBe(OLD.negated(s));
  });
  it("is fast on 200 KB of spaces after one !", () => {
    const s = `!${rep(" ")}`;
    expect(timed(() => NEGATED(s))).toBeLessThan(1000);
  });
});

describe("whole rules on the hostile inputs", () => {
  const workflow = (nodes: unknown[], connections: unknown = {}) =>
    n8nDoc(JSON.stringify({ name: "w", nodes, connections }));
  const webhook = { name: "Hook", type: "n8n-nodes-base.webhook", parameters: { path: "x" } };

  it("a Code node of unclosed comments", () => {
    const doc = workflow([
      { name: "C", type: "n8n-nodes-base.code", parameters: { jsCode: rep("/* ") } },
    ]);
    expect(timed(() => n8nCommandExecution([doc]))).toBeLessThan(2000);
  });
  it("a SQL query of unclosed {{ and an HTTP URL of unclosed $('", () => {
    const doc = workflow(
      [
        webhook,
        {
          name: "Q",
          type: "n8n-nodes-base.postgres",
          parameters: { operation: "executeQuery", query: `=${rep("{")}` },
        },
        {
          name: "H",
          type: "n8n-nodes-base.httpRequest",
          parameters: { url: `={{ $json.u }}${rep("$('")}` },
        },
      ],
      { Hook: { main: [[{ node: "Q" }, { node: "H" }]] } },
    );
    expect(timed(() => n8nUntrustedFlows([doc]))).toBeLessThan(2000);
  });
  it("an approval followed by a node full of unclosed {{ and a negation over spaces", () => {
    const doc = workflow(
      [
        webhook,
        {
          name: "Ask",
          type: "n8n-nodes-base.slack",
          parameters: {
            operation: "sendAndWait",
            approvalOptions: { values: { approvalType: "double" } },
          },
        },
        {
          name: "Check",
          type: "n8n-nodes-base.if",
          parameters: {
            conditions: {
              conditions: [
                {
                  leftValue: `!${rep(" ")}`,
                  rightValue: "approved",
                  operator: { operation: "equals" },
                },
              ],
            },
          },
        },
        {
          name: "Send",
          type: "n8n-nodes-base.gmail",
          parameters: {
            operation: "send",
            sendTo: "a@example.test",
            message: rep("{{$('a').item()"),
          },
        },
      ],
      {
        Hook: { main: [[{ node: "Ask" }]] },
        Ask: { main: [[{ node: "Check" }]] },
        Check: { main: [[{ node: "Send" }], [{ node: "Send" }]] },
      },
    );
    expect(timed(() => n8nApprovalGaps([doc]))).toBeLessThan(2000);
  });

  it("still finds SQL injection and SSRF in ordinary workflows", () => {
    const doc = workflow(
      [
        webhook,
        {
          name: "Q",
          type: "n8n-nodes-base.postgres",
          parameters: {
            operation: "executeQuery",
            query: "=SELECT * FROM users WHERE name = '{{ $json.body.name }}'",
          },
        },
        {
          name: "H",
          type: "n8n-nodes-base.httpRequest",
          parameters: { url: "={{ $('Hook').item.json.body.callback }}" },
        },
        {
          name: "Safe",
          type: "n8n-nodes-base.postgres",
          parameters: {
            operation: "executeQuery",
            query: "=SELECT * FROM users WHERE id = {{ Number($json.body.id) }}",
          },
        },
      ],
      { Hook: { main: [[{ node: "Q" }, { node: "H" }, { node: "Safe" }]] } },
    );
    expect(n8nUntrustedFlows([doc]).map((f) => f.title)).toEqual([
      'Database node "Q" pastes outside input ("Hook") into its SQL query',
      'HTTP Request "H" calls a host taken from outside input ("Hook")',
    ]);
  });
});
