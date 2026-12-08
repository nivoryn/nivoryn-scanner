import { toPointer, type PathSegment } from "@nivoryn/rules";

/**
 * A small TOML reader for configuration files such as Codex CLI's config.toml.
 *
 * Why not a library: findings need the line of every key, the scanner ships with as few
 * dependencies as possible, and scanned files are untrusted, so the reader must be bounded and must
 * never touch a prototype. It reads TOML 1.0 plus the TOML 1.1 relaxations (line breaks and a
 * trailing comma in inline tables, the \e and \xHH escapes), so a file a real client accepts is not
 * turned away here. Where a file is ambiguous (a key or table defined twice) it is rejected, as real
 * clients do, instead of guessing which value wins.
 *
 * The table-redefinition rules follow the reference implementation in Python's standard library
 * (tomllib). Dates and times are returned as the text written in the file.
 */

/** Deepest nesting of arrays and inline tables in one value, and most parts in one dotted key. */
export const MAX_TOML_DEPTH = 64;
/** Most line positions kept for one file. Past it, a finding falls back to the line of its table. */
const MAX_TOML_POSITIONS = 100_000;

export type TomlOutcome =
  | {
      ok: true;
      /** Tables are objects without a prototype, so a key such as "__proto__" is ordinary data. */
      data: Record<string, unknown>;
      /** JSON pointer of each key, table and array item -> 1-based line where it is written. */
      lines: Map<string, number>;
    }
  | { ok: false; line: number; message: string };

class TomlError extends Error {
  constructor(
    message: string,
    readonly pos: number,
  ) {
    super(message);
  }
}

type Table = Record<string, unknown>;

const newTable = (): Table => Object.create(null) as Table;

function isTable(v: unknown): v is Table {
  return typeof v === "object" && v !== null && !Array.isArray(v);
}

const hasKey = (t: Table, k: string): boolean => Object.prototype.hasOwnProperty.call(t, k);

// Character classes -----------------------------------------------------------------------------

const isWs = (c: number): boolean => c === 0x20 || c === 0x09;
const isWsOrNewline = (c: number): boolean => c === 0x20 || c === 0x09 || c === 0x0a;
const isBareKeyChar = (c: number): boolean =>
  (c >= 0x61 && c <= 0x7a) || // a-z
  (c >= 0x41 && c <= 0x5a) || // A-Z
  (c >= 0x30 && c <= 0x39) || // 0-9
  c === 0x2d || // -
  c === 0x5f; // _
const isHexDigit = (c: number): boolean =>
  (c >= 0x30 && c <= 0x39) || (c >= 0x61 && c <= 0x66) || (c >= 0x41 && c <= 0x46);
/** ASCII control characters, which TOML does not allow raw in strings or comments (tab excepted). */
const isCtrl = (c: number): boolean => c < 0x20 || c === 0x7f;

const TIME = String.raw`([01][0-9]|2[0-3]):([0-5][0-9])(?::([0-5][0-9])(?:\.[0-9]+)?)?`;
const RE_DATETIME = new RegExp(
  String.raw`([0-9]{4})-(0[1-9]|1[0-2])-(0[1-9]|[12][0-9]|3[01])(?:[Tt ]${TIME}(?:[Zz]|[+-](?:[01][0-9]|2[0-3]):[0-5][0-9])?)?`,
  "y",
);
const RE_LOCALTIME = new RegExp(TIME, "y");
const RE_NUMBER =
  /0(?:x[0-9A-Fa-f](?:_?[0-9A-Fa-f])*|b[01](?:_?[01])*|o[0-7](?:_?[0-7])*)|[+-]?(?:0|[1-9](?:_?[0-9])*)((?:\.[0-9](?:_?[0-9])*)?(?:[eE][+-]?[0-9](?:_?[0-9])*)?)/y;

function daysInMonth(year: number, month: number): number {
  if (month === 2) return (year % 4 === 0 && year % 100 !== 0) || year % 400 === 0 ? 29 : 28;
  return [4, 6, 9, 11].includes(month) ? 30 : 31;
}

// Which key paths may still be opened or extended (the rules of tomllib, ported) ----------------

const FROZEN = 1; // an inline table or array: nothing may be added to it later
const EXPLICIT_NEST = 2; // a table opened by a [header] or by a dotted key in an earlier section

interface FlagNode {
  flags: number;
  recursive: number;
  nested: Map<string, FlagNode>;
}

class Flags {
  private root = new Map<string, FlagNode>();
  private pending: [string[], number][] = [];

  addPending(key: string[], flag: number): void {
    this.pending.push([key, flag]);
  }

  finalizePending(): void {
    for (const [key, flag] of this.pending) this.set(key, flag, false);
    this.pending = [];
  }

  unsetAll(key: string[]): void {
    let cont = this.root;
    for (let i = 0; i < key.length - 1; i++) {
      const node = cont.get(key[i]!);
      if (!node) return;
      cont = node.nested;
    }
    cont.delete(key[key.length - 1]!);
  }

  set(key: string[], flag: number, recursive: boolean): void {
    let cont = this.root;
    let node: FlagNode | undefined;
    for (let i = 0; i < key.length; i++) {
      node = cont.get(key[i]!);
      if (!node) {
        node = { flags: 0, recursive: 0, nested: new Map() };
        cont.set(key[i]!, node);
      }
      cont = node.nested;
    }
    if (!node) return;
    if (recursive) node.recursive |= flag;
    else node.flags |= flag;
  }

  is(key: string[], flag: number): boolean {
    if (key.length === 0) return false;
    let cont = this.root;
    for (let i = 0; i < key.length - 1; i++) {
      const node = cont.get(key[i]!);
      if (!node) return false;
      if (node.recursive & flag) return true;
      cont = node.nested;
    }
    const last = cont.get(key[key.length - 1]!);
    return !!last && ((last.flags | last.recursive) & flag) !== 0;
  }
}

// Parser ----------------------------------------------------------------------------------------

class Parser {
  private pos = 0;
  private readonly data = newTable();
  private readonly flags = new Flags();
  private readonly lines = new Map<string, number>();
  private readonly lineStarts: number[] = [0];
  /** Where the reader is inside the value being read, and the positions noted there so far. */
  private valuePath: PathSegment[] = [];
  private valuePositions: { path: PathSegment[]; pos: number }[] = [];
  private positionBudget = MAX_TOML_POSITIONS;

  constructor(private readonly src: string) {
    for (let i = 0; i < src.length; i++)
      if (src.charCodeAt(i) === 0x0a) this.lineStarts.push(i + 1);
  }

  lineOf(pos: number): number {
    let lo = 0;
    let hi = this.lineStarts.length - 1;
    while (lo < hi) {
      const mid = (lo + hi + 1) >> 1;
      if (this.lineStarts[mid]! <= pos) lo = mid;
      else hi = mid - 1;
    }
    return lo + 1;
  }

  parse(): { data: Table; lines: Map<string, number> } {
    const src = this.src;
    let header: string[] = [];
    let headerPath: PathSegment[] = [];
    for (;;) {
      this.skipWs();
      if (this.pos >= src.length) break;
      const c = src.charCodeAt(this.pos);
      if (c === 0x0a) {
        this.pos++;
        continue;
      }
      if (isBareKeyChar(c) || c === 0x22 || c === 0x27) {
        this.keyValueRule(header, headerPath);
        this.skipWs();
      } else if (c === 0x5b) {
        this.flags.finalizePending();
        const list = src.charCodeAt(this.pos + 1) === 0x5b;
        const start = this.pos;
        header = list ? this.createListRule() : this.createDictRule();
        headerPath = this.resolve(header);
        this.setLine(headerPath, start, true);
        this.skipWs();
      } else if (c !== 0x23) {
        throw new TomlError("Invalid statement", this.pos);
      }
      this.skipComment();
      if (this.pos >= src.length) break;
      if (src.charCodeAt(this.pos) !== 0x0a)
        throw new TomlError("Expected a line break or the end of the file", this.pos);
      this.pos++;
    }
    return { data: this.data, lines: this.lines };
  }

  // Statements ----------------------------------------------------------------------------------

  private keyValueRule(header: string[], headerPath: PathSegment[]): void {
    const keyPos = this.pos;
    const key = this.parseKeyThenEquals();
    this.valuePath = [];
    this.valuePositions = [];
    const value = this.parseValue(0);
    const stem = key[key.length - 1]!;
    const absParent = [...header, ...key.slice(0, -1)];
    for (let i = 1; i < key.length; i++) {
      const cont = [...header, ...key.slice(0, i)];
      if (this.flags.is(cont, EXPLICIT_NEST))
        throw new TomlError(`Table "${cont.join(".")}" is already defined`, keyPos);
      // Containers of a dotted key stay open for the rest of this section only.
      this.flags.addPending(cont, EXPLICIT_NEST);
    }
    if (this.flags.is(absParent, FROZEN))
      throw new TomlError(`"${absParent.join(".")}" cannot be extended`, keyPos);
    const nest = this.getOrCreateNest(absParent, keyPos);
    if (hasKey(nest, stem)) throw new TomlError(`Key "${stem}" is defined twice`, keyPos);
    if (typeof value === "object" && value !== null)
      this.flags.set([...header, ...key], FROZEN, true);
    nest[stem] = value;
    // Line of every part of the key, and of everything noted inside the value.
    const path = [...headerPath, ...key];
    for (let i = headerPath.length + 1; i <= path.length; i++)
      this.setLine(path.slice(0, i), keyPos, i === path.length);
    for (const p of this.valuePositions)
      this.lines.set(toPointer([...path, ...p.path]), this.lineOf(p.pos));
    this.valuePositions = [];
  }

  private setLine(path: PathSegment[], pos: number, overwrite: boolean): void {
    const pointer = toPointer(path);
    if (this.lines.has(pointer) ? !overwrite : this.positionBudget-- <= 0) return;
    this.lines.set(pointer, this.lineOf(pos));
  }

  /** Notes where the part of the value at `valuePath` is written. */
  private note(pos: number): void {
    if (this.positionBudget <= 0) return;
    this.positionBudget--;
    this.valuePositions.push({ path: this.valuePath.slice(), pos });
  }

  private createDictRule(): string[] {
    const start = this.pos;
    this.pos += 1;
    this.skipWs();
    const key = this.parseKey();
    if (this.flags.is(key, EXPLICIT_NEST) || this.flags.is(key, FROZEN))
      throw new TomlError(`Table "${key.join(".")}" is defined twice`, start);
    this.flags.set(key, EXPLICIT_NEST, false);
    this.getOrCreateNest(key, start);
    if (this.src.charCodeAt(this.pos) !== 0x5d)
      throw new TomlError('Expected "]" at the end of a table header', this.pos);
    this.pos += 1;
    return key;
  }

  private createListRule(): string[] {
    const start = this.pos;
    this.pos += 2;
    this.skipWs();
    const key = this.parseKey();
    if (this.flags.is(key, FROZEN))
      throw new TomlError(`"${key.join(".")}" cannot be extended`, start);
    // A new item: sub-tables of the previous item may be defined again under this one.
    this.flags.unsetAll(key);
    this.flags.set(key, EXPLICIT_NEST, false);
    const parent = this.getOrCreateNest(key.slice(0, -1), start);
    const last = key[key.length - 1]!;
    if (hasKey(parent, last)) {
      const list = parent[last];
      if (!Array.isArray(list))
        throw new TomlError(`"${key.join(".")}" is already defined as a value`, start);
      list.push(newTable());
    } else {
      parent[last] = [newTable()];
    }
    if (!this.src.startsWith("]]", this.pos))
      throw new TomlError('Expected "]]" at the end of an array-of-tables header', this.pos);
    this.pos += 2;
    return key;
  }

  /** The table at a key path, creating missing ones. An array of tables stands for its last item. */
  private getOrCreateNest(key: string[], errorPos: number): Table {
    let cont: Table = this.data;
    for (const k of key) {
      if (!hasKey(cont, k)) cont[k] = newTable();
      let next = cont[k];
      if (Array.isArray(next)) next = next[next.length - 1];
      if (!isTable(next))
        throw new TomlError(`"${key.join(".")}" is already defined as a value`, errorPos);
      cont = next;
    }
    return cont;
  }

  /** A header's key path as a path into the data, with the index of each array of tables. */
  private resolve(key: string[]): PathSegment[] {
    const out: PathSegment[] = [];
    let cont: unknown = this.data;
    for (const k of key) {
      out.push(k);
      cont = isTable(cont) ? cont[k] : undefined;
      if (Array.isArray(cont)) {
        out.push(cont.length - 1);
        cont = cont[cont.length - 1];
      }
    }
    return out;
  }

  // Keys ----------------------------------------------------------------------------------------

  private parseKeyThenEquals(): string[] {
    const key = this.parseKey();
    if (this.src.charCodeAt(this.pos) !== 0x3d)
      throw new TomlError('Expected "=" after a key', this.pos);
    this.pos += 1;
    this.skipWs();
    return key;
  }

  private parseKey(): string[] {
    const start = this.pos;
    const key = [this.parseKeyPart()];
    this.skipWs();
    while (this.src.charCodeAt(this.pos) === 0x2e) {
      this.pos += 1;
      this.skipWs();
      key.push(this.parseKeyPart());
      if (key.length > MAX_TOML_DEPTH)
        throw new TomlError(`A key has more than ${MAX_TOML_DEPTH} parts`, start);
      this.skipWs();
    }
    return key;
  }

  private parseKeyPart(): string {
    const c = this.src.charCodeAt(this.pos);
    if (isBareKeyChar(c)) {
      const start = this.pos;
      while (isBareKeyChar(this.src.charCodeAt(this.pos))) this.pos++;
      return this.src.slice(start, this.pos);
    }
    if (c === 0x27) return this.parseLiteralString();
    if (c === 0x22) {
      this.pos += 1;
      return this.parseBasicString(false);
    }
    throw new TomlError("Invalid character at the start of a key", this.pos);
  }

  // Values --------------------------------------------------------------------------------------

  private parseValue(depth: number): unknown {
    const src = this.src;
    const c = src.charCodeAt(this.pos);
    if (c === 0x22) {
      if (src.startsWith('"""', this.pos)) return this.parseMultilineString(false);
      this.pos += 1;
      return this.parseBasicString(false);
    }
    if (c === 0x27) {
      if (src.startsWith("'''", this.pos)) return this.parseMultilineString(true);
      return this.parseLiteralString();
    }
    if (c === 0x74 && src.startsWith("true", this.pos)) {
      this.pos += 4;
      return true;
    }
    if (c === 0x66 && src.startsWith("false", this.pos)) {
      this.pos += 5;
      return false;
    }
    if (c === 0x5b || c === 0x7b) {
      if (depth >= MAX_TOML_DEPTH)
        throw new TomlError(`Values are nested more than ${MAX_TOML_DEPTH} levels deep`, this.pos);
      return c === 0x5b ? this.parseArray(depth + 1) : this.parseInlineTable(depth + 1);
    }
    RE_DATETIME.lastIndex = this.pos;
    const date = RE_DATETIME.exec(src);
    if (date) {
      if (Number(date[3]) > daysInMonth(Number(date[1]), Number(date[2])))
        throw new TomlError("Invalid date", this.pos);
      this.pos = RE_DATETIME.lastIndex;
      return date[0];
    }
    RE_LOCALTIME.lastIndex = this.pos;
    const time = RE_LOCALTIME.exec(src);
    if (time) {
      this.pos = RE_LOCALTIME.lastIndex;
      return time[0];
    }
    RE_NUMBER.lastIndex = this.pos;
    const num = RE_NUMBER.exec(src);
    if (num) {
      this.pos = RE_NUMBER.lastIndex;
      return Number(num[0].replace(/_/g, ""));
    }
    const three = src.slice(this.pos, this.pos + 3);
    if (three === "inf" || three === "nan") {
      this.pos += 3;
      return three === "inf" ? Infinity : NaN;
    }
    const four = src.slice(this.pos, this.pos + 4);
    if (four === "+inf" || four === "-inf" || four === "+nan" || four === "-nan") {
      this.pos += 4;
      return four === "+inf" ? Infinity : four === "-inf" ? -Infinity : NaN;
    }
    throw new TomlError("Invalid value", this.pos);
  }

  private parseArray(depth: number): unknown[] {
    const items: unknown[] = [];
    this.pos += 1;
    this.skipCommentsAndArrayWs();
    if (this.src.charCodeAt(this.pos) === 0x5d) {
      this.pos += 1;
      return items;
    }
    for (;;) {
      this.valuePath.push(items.length);
      this.note(this.pos);
      items.push(this.parseValue(depth));
      this.valuePath.pop();
      this.skipCommentsAndArrayWs();
      const c = this.src.charCodeAt(this.pos);
      if (c === 0x5d) break;
      if (c !== 0x2c) throw new TomlError("Unclosed array", this.pos);
      this.pos += 1;
      this.skipCommentsAndArrayWs();
      if (this.src.charCodeAt(this.pos) === 0x5d) break;
    }
    this.pos += 1;
    return items;
  }

  private parseInlineTable(depth: number): Table {
    const table = newTable();
    const flags = new Flags();
    this.pos += 1;
    // TOML 1.1 allows line breaks, comments and a trailing comma here; TOML 1.0 files stay valid.
    this.skipCommentsAndArrayWs();
    if (this.src.charCodeAt(this.pos) === 0x7d) {
      this.pos += 1;
      return table;
    }
    for (;;) {
      const keyPos = this.pos;
      const key = this.parseKeyThenEquals();
      for (const k of key) this.valuePath.push(k);
      this.note(keyPos);
      const value = this.parseValue(depth);
      this.valuePath.length -= key.length;
      const stem = key[key.length - 1]!;
      if (flags.is(key, FROZEN))
        throw new TomlError(`"${key.join(".")}" cannot be extended`, keyPos);
      let nest = table;
      for (const k of key.slice(0, -1)) {
        if (!hasKey(nest, k)) nest[k] = newTable();
        const next = nest[k];
        if (!isTable(next))
          throw new TomlError(`"${key.join(".")}" is already defined as a value`, keyPos);
        nest = next;
      }
      if (hasKey(nest, stem)) throw new TomlError(`Key "${stem}" is defined twice`, keyPos);
      nest[stem] = value;
      this.skipCommentsAndArrayWs();
      const c = this.src.charCodeAt(this.pos);
      if (c === 0x7d) break;
      if (c !== 0x2c) throw new TomlError("Unclosed inline table", this.pos);
      if (typeof value === "object" && value !== null) flags.set(key, FROZEN, true);
      this.pos += 1;
      this.skipCommentsAndArrayWs();
      if (this.src.charCodeAt(this.pos) === 0x7d) break;
    }
    this.pos += 1;
    return table;
  }

  // Strings -------------------------------------------------------------------------------------

  /** Reads up to the closing quote(s); `pos` is just after the opening quote(s). */
  private parseBasicString(multiline: boolean): string {
    const src = this.src;
    let result = "";
    let start = this.pos;
    for (;;) {
      if (this.pos >= src.length) throw new TomlError("Unterminated string", this.pos);
      const c = src.charCodeAt(this.pos);
      if (c === 0x22) {
        if (!multiline) {
          result += src.slice(start, this.pos);
          this.pos += 1;
          return result;
        }
        if (src.startsWith('"""', this.pos)) {
          result += src.slice(start, this.pos);
          this.pos += 3;
          return result;
        }
        this.pos += 1;
        continue;
      }
      if (c === 0x5c) {
        result += src.slice(start, this.pos) + this.parseEscape(multiline);
        start = this.pos;
        continue;
      }
      if (isCtrl(c) && c !== 0x09 && !(multiline && c === 0x0a))
        throw new TomlError("Control character in a string", this.pos);
      this.pos += 1;
    }
  }

  private parseEscape(multiline: boolean): string {
    const src = this.src;
    const id = src.charAt(this.pos + 1);
    this.pos += 2;
    if (multiline && (id === " " || id === "\t" || id === "\n")) {
      // A backslash at the end of a line joins it to the next one.
      if (id !== "\n") {
        this.skipWs();
        if (this.pos >= src.length) return "";
        if (src.charCodeAt(this.pos) !== 0x0a)
          throw new TomlError('Unescaped "\\" in a string', this.pos);
        this.pos += 1;
      }
      while (isWsOrNewline(src.charCodeAt(this.pos))) this.pos++;
      return "";
    }
    switch (id) {
      case "b":
        return "\b";
      case "t":
        return "\t";
      case "n":
        return "\n";
      case "f":
        return "\f";
      case "r":
        return "\r";
      case "e":
        return "\u001b";
      case '"':
        return '"';
      case "\\":
        return "\\";
      case "x":
        return this.parseHexChar(2);
      case "u":
        return this.parseHexChar(4);
      case "U":
        return this.parseHexChar(8);
      default:
        throw new TomlError('Unescaped "\\" in a string', this.pos);
    }
  }

  private parseHexChar(length: number): string {
    const hex = this.src.slice(this.pos, this.pos + length);
    if (hex.length !== length || ![...hex].every((ch) => isHexDigit(ch.charCodeAt(0))))
      throw new TomlError("Invalid hexadecimal escape", this.pos);
    this.pos += length;
    const code = parseInt(hex, 16);
    if (code > 0x10ffff || (code >= 0xd800 && code <= 0xdfff))
      throw new TomlError("Escape is not a Unicode character", this.pos);
    return String.fromCodePoint(code);
  }

  private parseLiteralString(): string {
    this.pos += 1;
    const start = this.pos;
    const end = this.skipUntil("'", false, true);
    this.pos = end + 1;
    return this.src.slice(start, end);
  }

  private parseMultilineString(literal: boolean): string {
    const src = this.src;
    this.pos += 3;
    if (src.charCodeAt(this.pos) === 0x0a) this.pos += 1;
    let result: string;
    if (literal) {
      const start = this.pos;
      const end = this.skipUntil("'''", true, true);
      result = src.slice(start, end);
      this.pos = end + 3;
    } else {
      result = this.parseBasicString(true);
    }
    // One or two more quotes straight after the closing three belong to the string.
    const delim = literal ? "'" : '"';
    if (src.charAt(this.pos) !== delim) return result;
    this.pos += 1;
    if (src.charAt(this.pos) !== delim) return result + delim;
    this.pos += 1;
    return result + delim + delim;
  }

  // Skipping ------------------------------------------------------------------------------------

  private skipWs(): void {
    while (isWs(this.src.charCodeAt(this.pos))) this.pos++;
  }

  /** Index of `expect` from `pos`; control characters before it are an error. */
  private skipUntil(expect: string, allowNewline: boolean, errorOnEof: boolean): number {
    const src = this.src;
    let end = src.indexOf(expect, this.pos);
    if (end < 0) {
      if (errorOnEof) throw new TomlError(`Expected ${JSON.stringify(expect)}`, src.length);
      end = src.length;
    }
    for (let i = this.pos; i < end; i++) {
      const c = src.charCodeAt(i);
      if (isCtrl(c) && c !== 0x09 && !(allowNewline && c === 0x0a))
        throw new TomlError("Control character where text is expected", i);
    }
    return end;
  }

  private skipComment(): void {
    if (this.src.charCodeAt(this.pos) !== 0x23) return;
    this.pos += 1;
    this.pos = this.skipUntil("\n", false, false);
  }

  private skipCommentsAndArrayWs(): void {
    for (;;) {
      const before = this.pos;
      while (isWsOrNewline(this.src.charCodeAt(this.pos))) this.pos++;
      this.skipComment();
      if (this.pos === before) return;
    }
  }
}

/** Parse a TOML document. Never throws: a file that cannot be read is reported with its line. */
export function parseToml(text: string): TomlOutcome {
  // Line endings are normalised first (the line count does not change); a byte-order mark is skipped.
  const src = (text.charCodeAt(0) === 0xfeff ? text.slice(1) : text).replace(/\r\n/g, "\n");
  const parser = new Parser(src);
  try {
    const { data, lines } = parser.parse();
    return { ok: true, data, lines };
  } catch (err) {
    if (err instanceof TomlError)
      return {
        ok: false,
        line: parser.lineOf(Math.min(err.pos, src.length)),
        message: err.message,
      };
    // Anything else (for example a stack overflow on a hostile file) is still a parse failure.
    return { ok: false, line: 1, message: "The file could not be read as TOML" };
  }
}
