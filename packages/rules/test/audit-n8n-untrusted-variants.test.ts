import { describe, expect, it } from "vitest";
import { readFileSync } from "node:fs";
import { join } from "node:path";
import { namedSources, n8nUntrustedFlows } from "../src/rules/n8n";
import { n8nDoc } from "./audit-n8n-helpers";

/**
 * Audit scanner-evasion E08 (probe 08): NIV-019 spellings that hid outside input.
 * - a field read by name from an Edit Fields (Set) node that copies it from the trigger
 *   ($('Edit Fields').item.json.target: the spelling the editor writes when a field is dragged);
 * - a host glued to an expression ("https://api.{{ x }}/", "https://api.acme.example{{ x }}");
 * - $items('Trigger')[0].json... as the recipient;
 * - SQL "safe" markers that were only substrings (a field called quote_id, .replace(/ /g, '')).
 * Not changed: a free-text Send-and-Wait still counts as human review (see the last test).
 */

const FIXTURES = join(__dirname, "../../../tests/fixtures/audit/n8n/untrusted-variants/workflows");
const fixture = (f: string) => n8nDoc(readFileSync(join(FIXTURES, f), "utf8"));

type Node = { name: string; type: string; parameters?: Record<string, unknown> };
function wf(nodes: Node[], edges: string[]) {
  const connections: Record<string, { main: { node: string }[][] }> = {};
  for (const e of edges) {
    const [from, to] = e.split(">") as [string, string];
    ((connections[from] ??= { main: [[]] }).main[0] ??= []).push({ node: to });
  }
  return n8nDoc(JSON.stringify({ name: "t", nodes, connections }));
}
const hook: Node = { name: "Incoming request", type: "n8n-nodes-base.webhook" };
const set = (name: string, fields: Record<string, string>): Node => ({
  name,
  type: "n8n-nodes-base.set",
  parameters: {
    assignments: {
      assignments: Object.entries(fields).map(([n, value], i) => ({
        id: String(i),
        name: n,
        value,
        type: "string",
      })),
    },
  },
});
const http = (name: string, url: string): Node => ({
  name,
  type: "n8n-nodes-base.httpRequest",
  parameters: { url },
});
const pg = (name: string, query: string): Node => ({
  name,
  type: "n8n-nodes-base.postgres",
  parameters: { operation: "executeQuery", query },
});
const titles = (doc: ReturnType<typeof wf>) =>
  n8nUntrustedFlows([doc])
    .map((f) => f.title)
    .sort();

describe("the probe's flows.json", () => {
  it("reports each variant", () => {
    expect(n8nUntrustedFlows([fixture("flows.json")]).map((f) => [f.title, f.severity])).toEqual(
      expect.arrayContaining([
        [
          'HTTP Request "H named set" calls a host taken from outside input ("Incoming request")',
          "MEDIUM",
        ],
        [
          'HTTP Request "H first" calls a host taken from outside input ("Incoming request")',
          "MEDIUM",
        ],
        [
          'HTTP Request "H host suffix" calls a host taken from outside input ("Incoming request")',
          "MEDIUM",
        ],
        [
          'HTTP Request "H no slash" calls a host taken from outside input ("Incoming request")',
          "MEDIUM",
        ],
        [
          'Database node "Q named set" pastes outside input ("Incoming request") into its SQL query',
          "HIGH",
        ],
        [
          'Database node "Q quote field" pastes outside input ("Incoming request") into its SQL query',
          "HIGH",
        ],
        [
          'Database node "Q replace spaces" pastes outside input ("Incoming request") into its SQL query',
          "HIGH",
        ],
      ]),
    );
    expect(n8nUntrustedFlows([fixture("flows.json")])).toHaveLength(7);
  });

  it("$items('Trigger') as the recipient of AI text", () => {
    expect(n8nUntrustedFlows([fixture("relay-items.json")]).map((f) => f.title)).toEqual([
      '"Send reply" sends text that AI node "Support agent" writes from outside input ("Incoming request") to a recipient set at run time, with no human review',
    ]);
  });
});

describe("a field read by name from an Edit Fields node", () => {
  it("negative: a field the Set node gives a fixed value (the deployer's setting)", () => {
    expect(
      titles(
        wf(
          [
            hook,
            set("Config", { base: "https://api.acme.example", id: "={{ $json.body.id }}" }),
            http("Call", "={{ $('Config').item.json.base }}/v1/x"),
            pg("Q", "=SELECT * FROM t WHERE base = '{{ $('Config').item.json.base }}'"),
          ],
          ["Incoming request>Config", "Config>Call", "Config>Q"],
        ),
      ),
    ).toEqual([]);
  });

  it("negative: the Set field holds a URL with a fixed host, or a number", () => {
    expect(
      titles(
        wf(
          [
            hook,
            set("Edit Fields", {
              url: "=https://api.acme.example/items/{{ $json.body.id }}",
              n: "={{ Number($json.body.n) }}",
            }),
            http("Call", "={{ $('Edit Fields').item.json.url }}"),
            pg("Q", "=SELECT * FROM t WHERE n = {{ $('Edit Fields').item.json.n }}"),
          ],
          ["Incoming request>Edit Fields", "Edit Fields>Call", "Edit Fields>Q"],
        ),
      ),
    ).toEqual([]);
  });

  it("negative: the Set node comes after a fetch (its data is the deployer's own)", () => {
    expect(
      titles(
        wf(
          [
            hook,
            http("Fetch config", "https://config.acme.example/site"),
            set("Edit Fields", { target: "={{ $json.site }}" }),
            http("Call", "={{ $('Edit Fields').item.json.target }}"),
          ],
          ["Incoming request>Fetch config", "Fetch config>Edit Fields", "Edit Fields>Call"],
        ),
      ),
    ).toEqual([]);
  });

  it("negative: a Set field that reads another named node, or a read of an unknown shape", () => {
    expect(
      titles(
        wf(
          [
            hook,
            set("Defaults", { host: "https://api.acme.example" }),
            set("Edit Fields", { target: "={{ $('Defaults').item.json.host }}" }),
            http("Call", "={{ $('Edit Fields').item.json.target }}"),
            http("Call 2", "={{ $('Edit Fields').item.json['target'] }}"),
          ],
          [
            "Incoming request>Defaults",
            "Defaults>Edit Fields",
            "Edit Fields>Call",
            "Edit Fields>Call 2",
          ],
        ),
      ),
    ).toEqual([]);
  });

  it("v1-v2 Set nodes (values.string[]) are read too", () => {
    const v2: Node = {
      name: "Edit Fields",
      type: "n8n-nodes-base.set",
      parameters: { values: { string: [{ name: "target", value: "={{ $json.body.target }}" }] } },
    };
    expect(
      titles(
        wf(
          [hook, v2, http("Call", "={{ $('Edit Fields').last().json.target }}")],
          ["Incoming request>Edit Fields", "Edit Fields>Call"],
        ),
      ),
    ).toEqual(['HTTP Request "Call" calls a host taken from outside input ("Incoming request")']);
  });
});

describe("hosts glued to an expression", () => {
  const one = (url: string) => titles(wf([hook, http("Call", url)], ["Incoming request>Call"]));
  it("an expression inside the host or glued to its end", () => {
    for (const url of [
      "=https://api.{{ $json.body.t }}/v1",
      "=https://api.acme.example{{ $json.body.t }}",
      "=http://{{ $json.body.t }}:8080/x",
      "=https://user@{{ $json.body.t }}/x",
      // The port and the user info are part of the authority too: a port value of
      // "@evil.example" or a user value of "evil.example#" moves the request to evil.example.
      // (These two were listed as negatives before the rules bug hunt, item 11.)
      "=https://api.acme.example:{{ $json.body.port }}/x",
      "=https://{{ $json.body.user }}@api.acme.example/x",
    ])
      expect(one(url), url).toHaveLength(1);
  });
  it("negative: the expression is in the path, query or fragment", () => {
    for (const url of [
      "=https://api.acme.example/{{ $json.body.t }}",
      "=https://api.acme.example?q={{ $json.body.t }}",
      "=https://api.acme.example#{{ $json.body.t }}",
      "=https://api.acme.example/a{{ $json.body.t }}",
    ])
      expect(one(url), url).toEqual([]);
  });
});

describe("SQL interpolations", () => {
  const q = (sql: string) => titles(wf([hook, pg("Q", sql)], ["Incoming request>Q"]));
  it("substrings that only looked safe", () => {
    for (const sql of [
      "=SELECT * FROM quotes WHERE id = '{{ $json.body.quote_id }}'",
      "=SELECT * FROM u WHERE e = '{{ $json.body.email.replace(/ /g, '') }}'",
      "=SELECT * FROM u WHERE e = '{{ $json.body.unescaped }}'",
      "=SELECT * FROM u WHERE e = '{{ $json.body.sanitized_name }}'",
    ])
      expect(q(sql), sql).toHaveLength(1);
  });
  it("negative: escaping quotes, a called escape / quote / sanitize function, numbers", () => {
    for (const sql of [
      "=SELECT * FROM u WHERE e = '{{ $json.body.email.replace(/'/g, \"''\") }}'",
      "=SELECT * FROM u WHERE e = '{{ $json.body.email.replaceAll(\"'\", \"''\") }}'",
      "=SELECT * FROM u WHERE e = '{{ $json.body.email.replace(/[\"']/g, '') }}'",
      "=SELECT * FROM u WHERE e = {{ pgEscape($json.body.email) }}",
      "=SELECT * FROM u WHERE e = {{ quoteLiteral ($json.body.email) }}",
      "=SELECT * FROM u WHERE e = '{{ sanitize($json.body.email) }}'",
      "=SELECT * FROM u WHERE id = {{ Number($json.body.id) }}",
      "=SELECT * FROM u WHERE id = {{ $json.body.id.toNumber() }}",
    ])
      expect(q(sql), sql).toEqual([]);
  });
  // Regression guard: base 581f7f2 was linear on these too. It stays so the SQL escape checks
  // added here (sanitiser words, .replace of quotes) keep linear time.
  it("regression guard: is linear on long words and many identifiers", () => {
    for (const piece of ["escape", "quote", "a ", "x.replace(", ".replace(/"]) {
      const sql = `={{ $json.x ${piece.repeat(40_000)} }}`;
      const t = performance.now();
      q(sql);
      expect(performance.now() - t, piece).toBeLessThan(2000);
    }
  });
});

describe("$items('Node')", () => {
  it("is a named read", () => {
    expect(namedSources("{{ $items('Incoming request')[0].json.body.email }}")).toEqual([
      "Incoming request",
    ]);
    expect(namedSources(`{{ $items( "A" ) + $('B') + $node["C"] }}`)).toEqual(["A", "B", "C"]);
  });
  it("negative: $items('Config') with a fixed field is the deployer's setting", () => {
    expect(
      titles(
        wf(
          [
            hook,
            set("Config", { base: "https://api.acme.example" }),
            http("Call", "={{ $items('Config')[0].json.base }}/v1"),
          ],
          ["Incoming request>Config", "Config>Call"],
        ),
      ),
    ).toEqual([]);
  });
});

describe("not changed", () => {
  it("a free-text Send-and-Wait between the AI node and the send still counts as review", () => {
    // In the public corpus, 5 of 5 workflows that this would newly report route the free-text or
    // form answer through an IF or Switch (a real review): the variant could not be made precise.
    expect(n8nUntrustedFlows([fixture("relay-freetext.json")])).toEqual([]);
  });
});
