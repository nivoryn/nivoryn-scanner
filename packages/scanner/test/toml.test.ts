import { describe, expect, it } from "vitest";
import { MAX_TOML_DEPTH, parseToml } from "../src/toml";

/**
 * Fixed cases for the built-in TOML reader. The reader was also compared with Python's tomllib on
 * 200,000 generated documents during development (every document tomllib accepts is read to the same
 * value); these cases pin the behaviour that matters for a scanner of untrusted files.
 */

function read(text: string) {
  const r = parseToml(text);
  if (!r.ok) throw new Error(`unexpected TOML error at line ${r.line}: ${r.message}`);
  return r;
}

function rejected(text: string): { line: number; message: string } {
  const r = parseToml(text);
  if (r.ok) throw new Error(`expected a TOML error, got ${JSON.stringify(r.data)}`);
  return r;
}

/** Plain JSON copy, so toEqual does not compare prototypes. */
function plain(value: unknown): unknown {
  return JSON.parse(JSON.stringify(value));
}

const BACKSLASH = String.fromCharCode(92);

describe("parseToml: values", () => {
  it("reads strings, numbers, booleans and dates", () => {
    const r = read(
      [
        'name = "example"',
        "literal = 'C:\\Users\\dev'",
        "count = 1_000",
        "hex = 0xFF",
        "octal = 0o17",
        "binary = 0b101",
        "negative = -7",
        "ratio = 2.5e3",
        "on = true",
        "off = false",
        "when = 1979-05-27T07:32:00Z",
        "day = 1979-05-27",
      ].join("\n"),
    );
    expect(plain(r.data)).toEqual({
      name: "example",
      literal: "C:\\Users\\dev",
      count: 1000,
      hex: 255,
      octal: 15,
      binary: 5,
      negative: -7,
      ratio: 2500,
      on: true,
      off: false,
      when: "1979-05-27T07:32:00Z",
      day: "1979-05-27",
    });
  });

  it("decodes escapes in basic strings and leaves literal strings alone", () => {
    const r = read(
      [
        `a = "tab${BACKSLASH}there"`,
        `b = "quote ${BACKSLASH}" inside"`,
        `c = "caf${BACKSLASH}u00e9"`,
        `d = 'caf${BACKSLASH}u00e9'`,
      ].join("\n"),
    );
    expect(r.data.a).toBe("tab\there");
    expect(r.data.b).toBe('quote " inside');
    expect(r.data.c).toBe(`caf${String.fromCharCode(0xe9)}`);
    expect(r.data.d).toBe(`caf${BACKSLASH}u00e9`);
  });

  it("reads multi-line strings", () => {
    const r = read(['a = """', "first", 'second"""', "b = '''", "raw \\n text", "'''"].join("\n"));
    expect(r.data.a).toBe("first\nsecond");
    expect(r.data.b).toBe("raw \\n text\n");
  });

  it("reads arrays and inline tables, also over several lines", () => {
    const r = read(
      [
        'args = ["-y", "example-mcp", # a comment',
        '  "--port", "8080",',
        "]",
        'headers = { Accept = "text/plain", "X-Trace" = "on" }',
        "nested = [[1, 2], [3]]",
      ].join("\n"),
    );
    expect(plain(r.data)).toEqual({
      args: ["-y", "example-mcp", "--port", "8080"],
      headers: { Accept: "text/plain", "X-Trace": "on" },
      nested: [[1, 2], [3]],
    });
  });
});

describe("parseToml: tables", () => {
  it("reads tables, dotted keys and quoted keys", () => {
    const r = read(
      [
        'approval_policy = "on-request"',
        "",
        "[sandbox_workspace_write]",
        "network_access = false",
        "",
        '[projects."/Users/dev/code"]',
        'trust_level = "trusted"',
        "",
        "[mcp_servers.tracker]",
        'url = "https://tracker.example.com/mcp"',
        'tools.search.approval_mode = "approve"',
      ].join("\n"),
    );
    expect(plain(r.data)).toEqual({
      approval_policy: "on-request",
      sandbox_workspace_write: { network_access: false },
      projects: { "/Users/dev/code": { trust_level: "trusted" } },
      mcp_servers: {
        tracker: {
          url: "https://tracker.example.com/mcp",
          tools: { search: { approval_mode: "approve" } },
        },
      },
    });
  });

  it("reads arrays of tables, including nested ones", () => {
    const r = read(
      [
        "[[hooks.PreToolUse]]",
        'matcher = "shell"',
        "[[hooks.PreToolUse.hooks]]",
        'type = "command"',
        'command = "./check.sh"',
        "[[hooks.PreToolUse.hooks]]",
        'type = "command"',
        'command = "./audit.sh"',
        "[[hooks.PreToolUse]]",
        'matcher = "edit"',
      ].join("\n"),
    );
    expect(plain(r.data)).toEqual({
      hooks: {
        PreToolUse: [
          {
            matcher: "shell",
            hooks: [
              { type: "command", command: "./check.sh" },
              { type: "command", command: "./audit.sh" },
            ],
          },
          { matcher: "edit" },
        ],
      },
    });
  });

  it("accepts a table defined after its sub-table", () => {
    const r = read(["[a.b]", "x = 1", "[a]", "y = 2"].join("\n"));
    expect(plain(r.data)).toEqual({ a: { b: { x: 1 }, y: 2 } });
  });
});

describe("parseToml: ambiguous or broken files are rejected, never guessed", () => {
  it.each([
    ["a key defined twice", "a = 1\na = 2"],
    ["a table defined twice", "[a]\nx = 1\n[a]\ny = 2"],
    ["a value turned into a table", "a = 1\n[a]\nb = 2"],
    ["a dotted key through a value", 'a = "x"\na.b = 1'],
    ["an inline table extended later", "a = { b = 1 }\n[a.c]\nd = 1"],
    ["a static array extended as an array of tables", "a = [1]\n[[a]]\nb = 1"],
    ["an unterminated string", 'a = "open'],
    ["a line break inside a basic string", 'a = "one\ntwo"'],
    ["an unknown escape", `a = "bad ${BACKSLASH}q escape"`],
    ["a missing value", "a ="],
    ["a missing equals sign", "a 1"],
    ["a bare word as a value", "a = yes"],
    ["a number with a leading zero", "a = 012"],
    ["an unterminated array", "a = [1, 2"],
    ["an unterminated table header", "[a"],
    ["text after a value", "a = 1 b = 2"],
  ])("rejects %s", (_name, text) => {
    const r = rejected(text);
    expect(r.line).toBeGreaterThan(0);
    expect(r.message.length).toBeGreaterThan(3);
  });

  it("reports the line of the problem", () => {
    expect(rejected('ok = 1\nalso = "fine"\nbroken = "open').line).toBe(3);
    expect(rejected("[a]\nx = 1\n\n[a]\n").line).toBe(4);
  });
});

describe("parseToml: untrusted input", () => {
  it("keeps __proto__ and constructor as ordinary keys and pollutes nothing", () => {
    const r = read(
      [
        "__proto__ = 1",
        "[constructor.prototype]",
        "polluted = true",
        '[mcp_servers."__proto__"]',
        'command = "x"',
      ].join("\n"),
    );
    expect(Object.getPrototypeOf(r.data)).toBeNull();
    expect(Object.keys(r.data).sort()).toEqual(["__proto__", "constructor", "mcp_servers"]);
    expect(({} as Record<string, unknown>).polluted).toBeUndefined();
    expect(Object.prototype.hasOwnProperty.call(Object.prototype, "polluted")).toBe(false);
    const servers = r.data.mcp_servers as Record<string, unknown>;
    expect(Object.getPrototypeOf(servers)).toBeNull();
    expect(Object.keys(servers)).toEqual(["__proto__"]);
  });

  it("rejects values nested deeper than the limit instead of overflowing the stack", () => {
    const deep = MAX_TOML_DEPTH + 200;
    expect(rejected(`a = ${"[".repeat(deep)}${"]".repeat(deep)}`).line).toBe(1);
    expect(rejected(`a = ${"{ b = ".repeat(deep)}1${" }".repeat(deep)}`).line).toBe(1);
    expect(rejected(`${Array.from({ length: deep }, () => "k").join(".")} = 1`).line).toBe(1);
    // 50,000 levels: far past any stack depth if the reader recursed without a limit.
    expect(parseToml(`a = ${"[".repeat(50_000)}`).ok).toBe(false);
  });

  it("accepts nesting up to the limit", () => {
    const depth = MAX_TOML_DEPTH - 1;
    expect(parseToml(`a = ${"[".repeat(depth)}${"]".repeat(depth)}`).ok).toBe(true);
  });

  it("never throws, whatever the input", () => {
    const hostile = [
      "",
      "\n\n\n",
      "=",
      "[",
      "[[",
      "]]",
      '"',
      "'''",
      '"""',
      "a = [",
      "a = {",
      "a.b.c.d.e = {",
      "[a.b",
      `a = "${BACKSLASH}`,
      `a = "${BACKSLASH}u12"`,
      `a = "${BACKSLASH}U0011FFFF"`,
      "a = 99999999999999999999999999999999999999",
      "a = 1e99999",
      "a = 0x",
      "a = +",
      String.fromCharCode(0),
      `a = "${String.fromCharCode(0)}"`,
      String.fromCharCode(0xd800),
      "a = 1979-13-45T99:99:99Z",
      "[ ]",
      "[a.]",
      "[.a]",
      "a..b = 1",
      "= 1",
    ];
    for (const text of hostile) expect(() => parseToml(text), JSON.stringify(text)).not.toThrow();
  });

  it("reads a file of 60,000 keys in bounded time", () => {
    const lines: string[] = [];
    for (let i = 0; i < 60_000; i++)
      lines.push(`key_${i} = "value number ${i} with some padding text"`);
    const started = Date.now();
    const r = read(lines.join("\n"));
    expect(Object.keys(r.data).length).toBe(60_000);
    expect(Date.now() - started).toBeLessThan(10_000);
  });
});

describe("parseToml: line positions", () => {
  const text = [
    "# comment", // 1
    'approval_policy = "never"', // 2
    "", // 3
    "[mcp_servers.tracker]", // 4
    'url = "http://tracker.example.com/mcp"', // 5
    'args = ["a",', // 6
    '  "b"]', // 7
    "", // 8
    "[mcp_servers.tracker.http_headers]", // 9
    'Authorization = "x"', // 10
    "", // 11
    "[[hooks.Stop]]", // 12
    "[[hooks.Stop.hooks]]", // 13
    'command = "./done.sh"', // 14
  ].join("\n");

  it("records the line of keys, tables and array items as JSON pointers", () => {
    const { lines } = read(text);
    expect(lines.get("/approval_policy")).toBe(2);
    expect(lines.get("/mcp_servers/tracker")).toBe(4);
    expect(lines.get("/mcp_servers/tracker/url")).toBe(5);
    expect(lines.get("/mcp_servers/tracker/args")).toBe(6);
    expect(lines.get("/mcp_servers/tracker/args/1")).toBe(7);
    expect(lines.get("/mcp_servers/tracker/http_headers/Authorization")).toBe(10);
    expect(lines.get("/hooks/Stop/0/hooks/0/command")).toBe(14);
  });

  it("gives the same result for Windows line endings and a byte-order mark", () => {
    const windows = String.fromCharCode(0xfeff) + text.replace(/\n/g, "\r\n");
    const a = read(text);
    const b = read(windows);
    expect(plain(b.data)).toEqual(plain(a.data));
    expect(b.lines.get("/mcp_servers/tracker/url")).toBe(5);
    expect(b.lines.get("/hooks/Stop/0/hooks/0/command")).toBe(14);
  });

  it("escapes slashes and tildes in pointer segments", () => {
    const { lines } = read('[projects."/Users/dev/~work"]\ntrust_level = "trusted"');
    expect(lines.get("/projects/~1Users~1dev~1~0work/trust_level")).toBe(2);
  });
});
