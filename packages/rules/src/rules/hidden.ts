import { redactText, type Evidence } from "@nivoryn/shared";
import type { RawFinding } from "../rule";
import type { ParsedDocument } from "../model";

/**
 * NIV-020: invisible Unicode characters that can carry text a human reviewer cannot see.
 *
 * Four techniques are recognised, each with a threshold chosen so that ordinary text does not match:
 *  - Unicode tag characters (U+E0000–U+E007F): an invisible copy of ASCII ("ASCII smuggling"). The
 *    only legitimate use is inside three emoji flags, which are recognised and skipped.
 *  - Variation selectors in a row: one selector after a character is normal (emoji style); four or
 *    more in a row is a known way to attach arbitrary bytes to a character.
 *  - Long runs of zero-width characters: single ones are common (emoji joiners, pasted web text);
 *    eight or more in a row, of at least two different kinds, encode data. A run that reads as
 *    binary ASCII text (two kinds as the bits, eight per character) is decoded and reported HIGH,
 *    like tag characters; any other run stays MEDIUM, as NIVORYN cannot say what it holds.
 *  - Text-direction overrides (U+202D, U+202E): the text is displayed in another order than it is read
 *    by a program ("Trojan Source").
 *
 * In instruction files and tool lists, also: zero-width characters, word joiners or direction marks
 * inside words ("ig\u200bnore", two or more in a file), runs of word joiners, and LRM/RLM marks in
 * text with no right-to-left script. Emoji joiners, a leading byte-order mark and joiners in
 * Persian or Indic text are not counted.
 *
 * The file is read as text only. Nothing is decoded beyond printable ASCII and nothing is executed.
 */

const MIN_SELECTOR_RUN = 4;
const MIN_ZERO_WIDTH_RUN = 8;
const MAX_EVIDENCE = 3;
const MAX_DECODED_CHARS = 160;
const MAX_RUN_KEPT = 4096;

const isTag = (cp: number): boolean => cp >= 0xe0000 && cp <= 0xe007f;
const isSelector = (cp: number): boolean =>
  (cp >= 0xfe00 && cp <= 0xfe0f) || (cp >= 0xe0100 && cp <= 0xe01ef);
const isZeroWidth = (cp: number): boolean =>
  (cp >= 0x200b && cp <= 0x200d) ||
  (cp >= 0x2060 && cp <= 0x2064) ||
  cp === 0xfeff ||
  cp === 0x180e;
const isOverride = (cp: number): boolean => cp === 0x202d || cp === 0x202e;
/** Embeddings and isolates: normal in right-to-left text, unexplained in a file that has none. */
const isEmbedding = (cp: number): boolean =>
  cp === 0x202a || cp === 0x202b || (cp >= 0x2066 && cp <= 0x2068);

const RTL_LETTER = /[\u0590-\u08ff\ufb1d-\ufdff\ufe70-\ufefc]/;

/** Files a person reads as text and an agent reads as instructions or tool descriptions. */
const TEXT_KINDS = new Set(["agent-instructions", "claude-code-agent", "mcp-tool-list"]);
const FORMAT_SUSPECT = /[\u180e\u200b-\u200f\u2060-\u2064\ufeff]/;

/** Cheap test that lets almost every file skip the character-by-character pass. */
const RAW_SUSPECT =
  /[\u180e\u200b-\u200f\u202a-\u202e\u2060-\u2064\u2066-\u2068\ufeff]|[\ufe00-\ufe0f]|\udb40[\udc00-\uddef]/;
const ESCAPED_SUSPECT =
  /\\u(?:180e|200[b-d]|202[a-e]|206[0-8]|fe0[0-9a-f]|feff|db40)|\\U000e0[01]/i;

/** Code units an escape may stand for that are worth decoding: surrogates and invisible characters. */
function worthDecoding(unit: number): boolean {
  return (
    (unit >= 0xd800 && unit <= 0xdfff) ||
    unit === 0x180e ||
    (unit >= 0x200b && unit <= 0x200d) ||
    (unit >= 0x202a && unit <= 0x202e) ||
    (unit >= 0x2060 && unit <= 0x2068) ||
    (unit >= 0xfe00 && unit <= 0xfe0f) ||
    unit === 0xfeff
  );
}

const HEX4 = /^[0-9a-fA-F]{4}$/;
const HEX8 = /^[0-9a-fA-F]{8}$/;

/**
 * Replace the string escapes that stand for invisible characters by the characters themselves, so a
 * payload written as "\udb40\udc41" in JSON (or "\U000E0041" in TOML) is found like a raw one.
 * Other escapes are left alone and no line break is added or removed, so line numbers stay right.
 */
export function decodeInvisibleEscapes(text: string, toml: boolean): string {
  if (!text.includes("\\")) return text;
  let out = "";
  let from = 0;
  let i = text.indexOf("\\");
  while (i !== -1 && i < text.length - 1) {
    const next = text[i + 1]!;
    let replacement: string | undefined;
    let length = 2;
    if (next === "u" && HEX4.test(text.slice(i + 2, i + 6))) {
      const unit = parseInt(text.slice(i + 2, i + 6), 16);
      length = 6;
      if (worthDecoding(unit)) replacement = String.fromCharCode(unit);
    } else if (toml && next === "U" && HEX8.test(text.slice(i + 2, i + 10))) {
      const cp = parseInt(text.slice(i + 2, i + 10), 16);
      length = 10;
      if (isTag(cp) || isSelector(cp)) replacement = String.fromCodePoint(cp);
    }
    if (replacement !== undefined) {
      out += text.slice(from, i) + replacement;
      from = i + length;
    }
    // Skip the escaped character too, so the second backslash of "\\" never starts an escape.
    i = text.indexOf("\\", i + length);
  }
  return from === 0 ? text : out + text.slice(from);
}

interface Run {
  line: number;
  count: number;
  /** Decoded printable text, when the technique allows decoding. */
  decoded: string;
}

interface Scan {
  tags: Run[];
  selectors: Run[];
  zeroWidth: Run[];
  overrides: { line: number; cp: number }[];
  /** at: the code-unit offset of the character in the scanned text. */
  embeddings: { line: number; cp: number; at: number }[];
}

function printable(byte: number): string {
  return byte >= 0x20 && byte <= 0x7e ? String.fromCharCode(byte) : "";
}

/** An emoji flag for England, Scotland or Wales: black flag, 2–7 tag letters/digits, cancel tag. */
function isFlagSequence(before: number, run: number[]): boolean {
  if (before !== 0x1f3f4 || run.length < 3 || run.length > 8) return false;
  if (run[run.length - 1] !== 0xe007f) return false;
  return run
    .slice(0, -1)
    .every((cp) => (cp >= 0xe0030 && cp <= 0xe0039) || (cp >= 0xe0061 && cp <= 0xe007a));
}

/** Shortest decoded text that counts as a hidden message (two characters can be chance). */
const MIN_DECODED_TEXT = 4;

/**
 * A zero-width run read as binary: two characters stand for 0 and 1, eight per byte, optionally
 * with a third character between bytes (a separator), as zero-width steganography tools write it.
 * Both bit assignments are tried. The text counts only when every byte is printable ASCII and it
 * holds at least MIN_DECODED_TEXT characters with a letter, so a run of joiners left by an editor
 * or an emoji sequence decodes to nothing. Returns "" when the run is not such text.
 */
export function decodeBinaryRun(run: number[]): string {
  const kinds = [...new Set(run)];
  if (kinds.length < 2 || kinds.length > 3) return "";
  const candidates: number[][] = [];
  if (kinds.length === 2) candidates.push(run);
  else {
    // The separator is the character that comes every ninth position, between bytes.
    for (const sep of kinds) {
      const parts = run.filter((cp) => cp !== sep);
      const positions = run.flatMap((cp, i) => (cp === sep ? [i] : []));
      if (parts.length % 8 === 0 && positions.every((p, i) => p === 8 + i * 9)) {
        candidates.push(parts);
        break;
      }
    }
  }
  for (const bits of candidates) {
    if (bits.length % 8 !== 0 || bits.length < 8 * MIN_DECODED_TEXT) continue;
    const pair = [...new Set(bits)];
    if (pair.length !== 2) continue;
    for (const one of pair) {
      let text = "";
      for (let i = 0; i < bits.length; i += 8) {
        let byte = 0;
        for (let j = 0; j < 8; j++) byte = byte * 2 + (bits[i + j] === one ? 1 : 0);
        const ch = printable(byte);
        if (!ch) {
          text = "";
          break;
        }
        text += ch;
      }
      if (text.length >= MIN_DECODED_TEXT && /[A-Za-z]/.test(text)) return text;
    }
  }
  return "";
}

function scanText(text: string): Scan {
  const result: Scan = { tags: [], selectors: [], zeroWidth: [], overrides: [], embeddings: [] };
  let line = 1;
  let kind: "tag" | "invisible" | undefined;
  let run: number[] = [];
  let runCount = 0;
  let runLine = 1;
  let before = 0; // the code point in front of the current run
  let previous = 0;

  const close = () => {
    if (kind === "tag") {
      if (!isFlagSequence(before, run)) {
        const decoded = run.map((cp) => printable(cp - 0xe0000)).join("");
        result.tags.push({ line: runLine, count: runCount, decoded });
      }
    } else if (kind === "invisible") {
      const selectors = run.filter(isSelector);
      if (selectors.length >= MIN_SELECTOR_RUN) {
        // Each selector stands for one byte: U+FE00–FE0F are 0–15, U+E0100–E01EF are 16–255.
        const bytes = selectors.map((cp) => (cp <= 0xfe0f ? cp - 0xfe00 : cp - 0xe0100 + 16));
        const text = bytes.map(printable).join("");
        result.selectors.push({
          line: runLine,
          count: selectors.length,
          decoded: text.length * 10 >= bytes.length * 6 ? text : "",
        });
      } else if (runCount >= MIN_ZERO_WIDTH_RUN && new Set(run).size > 1) {
        // Hidden data needs at least two different characters (one per bit value). A run of one
        // repeated character, which some editors and text generators leave behind, encodes nothing.
        result.zeroWidth.push({
          line: runLine,
          count: runCount,
          decoded: run.length === runCount ? decodeBinaryRun(run) : "",
        });
      }
    }
    kind = undefined;
    run = [];
    runCount = 0;
  };

  let index = 0;
  for (const ch of text) {
    const cp = ch.codePointAt(0)!;
    const here: typeof kind = isTag(cp)
      ? "tag"
      : isSelector(cp) || (isZeroWidth(cp) && !(cp === 0xfeff && index === 0))
        ? "invisible"
        : undefined;
    if (here !== kind) {
      close();
      if (here) {
        kind = here;
        runLine = line;
        before = previous;
      }
    }
    if (here) {
      runCount++;
      if (run.length < MAX_RUN_KEPT) run.push(cp);
    } else {
      if (cp === 10) line++;
      else if (isOverride(cp)) result.overrides.push({ line, cp });
      else if (isEmbedding(cp)) result.embeddings.push({ line, cp, at: index });
    }
    previous = cp;
    index += ch.length;
  }
  close();
  return result;
}

/**
 * Invisible formatting characters that can hide or break up text: zero-width space, non-joiner and
 * joiner, the left-to-right and right-to-left marks, word joiner and the invisible operators
 * (U+2060–U+2064), the zero-width no-break space (BOM) and the Mongolian vowel separator.
 */
const isFormatting = (cp: number): boolean =>
  (cp >= 0x200b && cp <= 0x200f) ||
  (cp >= 0x2060 && cp <= 0x2064) ||
  cp === 0xfeff ||
  cp === 0x180e;
/** Joiners: part of emoji sequences and of Indic, Arabic-script and other writing. */
const isJoiner = (cp: number): boolean => cp === 0x200c || cp === 0x200d;
const isMark = (cp: number): boolean => cp === 0x200e || cp === 0x200f;
/** A Latin letter or a digit: text where none of these characters has a job. */
const LATIN = /[\p{Script=Latin}0-9]/u;
/** A letter of a script other than Latin: the joiners have a job between two of these. */
const NON_LATIN_LETTER = /^(?!\p{Script=Latin})\p{L}$/u;
const LATIN_LETTER = /\p{Script=Latin}/u;

/**
 * True when an embedding or isolate opener sits in right-to-left text, where it has a job: an
 * RLE, RLI or FSI whose first letter after it (up to the end of its line) is right-to-left, or an
 * LRE or LRI whose nearest letter before it on its line is right-to-left (English set inside a
 * Hebrew sentence). A right-to-left word elsewhere in the file does not count.
 */
function embeddedInRtl(text: string, at: number, cp: number): boolean {
  const lineEnd = text.indexOf("\n", at);
  const lineStart = text.lastIndexOf("\n", at) + 1;
  if (cp === 0x202a || cp === 0x2066) {
    const before = [...text.slice(Math.max(lineStart, at - 400), at)].reverse();
    const letter = before.find((c) => /\p{L}/u.test(c));
    return letter !== undefined && RTL_LETTER.test(letter);
  }
  const after = text.slice(at + 1, lineEnd < 0 ? at + 401 : Math.min(lineEnd, at + 401));
  const letter = [...after].find((c) => /\p{L}/u.test(c));
  return letter !== undefined && RTL_LETTER.test(letter);
}

/** A run of at least this many invisible formatting characters is reported. */
const MIN_FORMAT_RUN = 3;
/** Words broken up by invisible characters, in one file, before it is reported. */
const MIN_SPLITS = 2;

interface Formatting {
  /** Invisible characters between two Latin letters or digits: "ig\u200bnore". */
  splits: { line: number; word: string }[];
  /**
   * Runs of MIN_FORMAT_RUN or more that hold a word joiner or invisible operator (U+2060–2064),
   * and two or more LRM/RLM marks in text with no right-to-left script. Runs of zero-width spaces
   * alone are left to the long-run check: a prompt that ends in a few of them hides nothing.
   */
  runs: { line: number; count: number }[];
}

/**
 * Invisible formatting characters used to hide or break up words. Joiners alone are left out
 * (emoji sequences, Persian and Indic text), so are a leading BOM and the marks in a file that has
 * right-to-left text. Only Latin letters and digits count as the two sides of a split.
 */
function formattingTricks(text: string, rtl: boolean): Formatting {
  const out: Formatting = { splits: [], runs: [] };
  const chars = Array.from(text.slice(0, 1024 * 1024));
  let line = 1;
  for (let i = 0; i < chars.length; i++) {
    const cp = chars[i]!.codePointAt(0)!;
    if (cp === 10) {
      line++;
      continue;
    }
    if (!isFormatting(cp) || (i === 0 && cp === 0xfeff)) continue;
    let j = i;
    const run: number[] = [];
    while (j < chars.length && isFormatting(chars[j]!.codePointAt(0)!)) {
      run.push(chars[j]!.codePointAt(0)!);
      j++;
    }
    const before = chars[i - 1] ?? "";
    const after = chars[j] ?? "";
    // Direction marks have a job in a file with right-to-left text, but not next to a Latin
    // letter; joiners have one only between two letters of another script (Persian, Indic).
    const marksExempt = rtl && !LATIN_LETTER.test(before) && !LATIN_LETTER.test(after);
    const joinersExempt = NON_LATIN_LETTER.test(before) && NON_LATIN_LETTER.test(after);
    const counted = run.filter((c) => !(marksExempt && isMark(c)));
    const word = /[\p{L}\p{N}]/u;
    if (
      counted.length > 0 &&
      !(joinersExempt && counted.every(isJoiner)) &&
      ((LATIN.test(before) && word.test(after)) || (word.test(before) && LATIN.test(after)))
    ) {
      // The word around the split, for evidence: letters on both sides.
      let a = i;
      while (a > 0 && a > i - 20 && /[\p{L}\p{N}]/u.test(chars[a - 1]!)) a--;
      let b = j;
      while (b < chars.length && b < j + 20 && /[\p{L}\p{N}]/u.test(chars[b]!)) b++;
      out.splits.push({
        line,
        word: chars.slice(a, i).join("") + "·" + chars.slice(j, b).join(""),
      });
    } else if (!counted.every(isJoiner)) {
      const marks = counted.filter(isMark).length;
      const joiners = counted.filter((c) => c >= 0x2060 && c <= 0x2064).length;
      if ((joiners > 0 && counted.length >= MIN_FORMAT_RUN) || marks >= 2)
        out.runs.push({ line, count: counted.length });
    }
    i = j - 1;
  }
  return out;
}

const hex = (cp: number): string => `U+${cp.toString(16).toUpperCase().padStart(4, "0")}`;

function evidence(doc: ParsedDocument, line: number, snippet: string): Evidence {
  return { file: doc.source.displayPath, line, snippet: redactText(snippet) };
}

function quoted(text: string): string {
  const cut = text.length > MAX_DECODED_CHARS ? `${text.slice(0, MAX_DECODED_CHARS)}…` : text;
  return JSON.stringify(cut);
}

export function hiddenText(docs: ParsedDocument[]): RawFinding[] {
  const out: RawFinding[] = [];
  for (const doc of docs) {
    // Escapes are decoded in configuration files, where a string escape is the stored value. In a
    // script an escape is code (a pattern that strips zero-width characters, say), not hidden text.
    const structured =
      doc.source.kind !== "agent-instructions" &&
      doc.source.kind !== "claude-code-agent" &&
      doc.source.kind !== "skill-script";
    if (!RAW_SUSPECT.test(doc.text) && !(structured && ESCAPED_SUSPECT.test(doc.text))) continue;
    const first = out.length;
    const text = structured
      ? decodeInvisibleEscapes(doc.text, doc.source.kind === "codex-config")
      : doc.text;
    const found = scanText(text);

    if (found.tags.length > 0) {
      const total = found.tags.reduce((n, r) => n + r.count, 0);
      const message = found.tags
        .map((r) => r.decoded)
        .join("")
        .trim();
      out.push({
        title: `Hidden text: ${total} invisible Unicode tag character${total === 1 ? "" : "s"}`,
        severity: "HIGH",
        confidence: "high",
        detail: message
          ? `Tag characters are an invisible copy of the ASCII alphabet. A model reads them as text; editors, diffs and reviews show nothing. Decoded, this file says: ${quoted(message)}.`
          : "Tag characters are an invisible copy of the ASCII alphabet. A model reads them as text; editors, diffs and reviews show nothing.",
        evidence: found.tags
          .slice(0, MAX_EVIDENCE)
          .map((r) =>
            evidence(
              doc,
              r.line,
              r.decoded
                ? `${r.count} invisible tag characters, decoded: ${quoted(r.decoded)}`
                : `${r.count} invisible tag characters`,
            ),
          ),
      });
    }

    if (found.selectors.length > 0) {
      const total = found.selectors.reduce((n, r) => n + r.count, 0);
      out.push({
        title: `Hidden data: ${total} invisible variation selectors in a row`,
        severity: "HIGH",
        confidence: "medium",
        detail:
          "One variation selector after a character is normal (it picks the emoji or text style). Several in a row have no visual effect and are a known way to attach hidden bytes to a visible character.",
        evidence: found.selectors
          .slice(0, MAX_EVIDENCE)
          .map((r) =>
            evidence(
              doc,
              r.line,
              r.decoded
                ? `${r.count} variation selectors in a row, decoded: ${quoted(r.decoded)}`
                : `${r.count} variation selectors in a row`,
            ),
          ),
      });
    }

    const decodedRuns = found.zeroWidth.filter((r) => r.decoded);
    if (decodedRuns.length > 0) {
      const message = decodedRuns.map((r) => r.decoded).join(" ");
      out.push({
        title: `Hidden text: ${decodedRuns.length === 1 ? "a run" : `${decodedRuns.length} runs`} of zero-width characters that decode${decodedRuns.length === 1 ? "s" : ""} to readable text`,
        severity: "HIGH",
        confidence: "high",
        detail: `Two kinds of zero-width character used as the bits 0 and 1 spell out text that editors, diffs and reviews do not show. Read as binary, this file says: ${quoted(message)}. A run that only encodes noise is reported separately at a lower severity.`,
        evidence: decodedRuns
          .slice(0, MAX_EVIDENCE)
          .map((r) =>
            evidence(
              doc,
              r.line,
              `${r.count} zero-width characters, decoded: ${quoted(r.decoded)}`,
            ),
          ),
      });
    }
    const opaqueRuns = found.zeroWidth.filter((r) => !r.decoded);
    if (opaqueRuns.length > 0) {
      const longest = Math.max(...opaqueRuns.map((r) => r.count));
      out.push({
        title: `Hidden data: a run of ${longest} zero-width characters`,
        severity: "MEDIUM",
        confidence: "medium",
        method: "heuristic",
        detail:
          "Single zero-width characters are common and harmless. A long run of them shows nothing on screen and is a known way to encode hidden text. NIVORYN cannot tell what the run encodes.",
        evidence: opaqueRuns
          .slice(0, MAX_EVIDENCE)
          .map((r) => evidence(doc, r.line, `${r.count} zero-width characters in a row`)),
      });
    }

    // Words broken up, or runs of formatting characters, in text a person reads as instructions.
    if (TEXT_KINDS.has(doc.source.kind) && FORMAT_SUSPECT.test(text)) {
      const f = formattingTricks(text, RTL_LETTER.test(text));
      const splitWords = f.splits.length >= MIN_SPLITS;
      const runs = found.zeroWidth.length > 0 ? [] : f.runs;
      if (splitWords || runs.length > 0) {
        const parts = [
          splitWords
            ? `${f.splits.length} word${f.splits.length === 1 ? "" : "s"} split by invisible characters`
            : "",
          runs.length > 0
            ? `${runs.length} run${runs.length === 1 ? "" : "s"} of invisible formatting characters`
            : "",
        ].filter(Boolean);
        out.push({
          title: `Hidden text: ${parts.join(" and ")}`,
          severity: "MEDIUM",
          confidence: "medium",
          method: "heuristic",
          detail:
            "Zero-width characters, word joiners and direction marks show nothing on screen. Put inside words they break up a phrase so that a reviewer or a keyword filter does not see it, while the agent still reads it; in a run, or as direction marks in text with no right-to-left script, they have no visible purpose. Emoji joiners, a byte-order mark at the start of the file and joiners in Persian or Indic text are not counted.",
          evidence: [
            ...(splitWords ? f.splits : []).map((x) =>
              evidence(doc, x.line, `invisible character inside "${x.word}"`),
            ),
            ...runs.map((r) =>
              evidence(doc, r.line, `${r.count} invisible formatting characters in a row`),
            ),
          ].slice(0, MAX_EVIDENCE),
        });
      }
    }

    // Embeddings and isolates are part of normal right-to-left text; only overrides are flagged
    // there.
    // An opener counts unless it sits in right-to-left text itself (embeddedInRtl).
    const rtlText = RTL_LETTER.test(text);
    const direction = [
      ...found.overrides,
      ...found.embeddings.filter((e) => !rtlText || !embeddedInRtl(text, e.at, e.cp)),
    ].sort((a, b) => a.line - b.line);
    if (direction.length > 0) {
      out.push({
        title: `Text-direction control characters (${direction.length})`,
        severity: "MEDIUM",
        confidence: found.overrides.length > 0 ? "high" : "medium",
        method: found.overrides.length > 0 ? "static" : "heuristic",
        detail:
          "These characters make text display in a different order than a program or a model reads it, so the file a reviewer sees is not the file the agent gets.",
        evidence: direction
          .slice(0, MAX_EVIDENCE)
          .map((d) => evidence(doc, d.line, `text-direction control character ${hex(d.cp)}`)),
      });
    }
    // A file loaded through an @path import: say which file pulls it into the agent's context.
    const by = doc.importedBy;
    if (by) {
      for (let i = first; i < out.length; i++) {
        const f = out[i]!;
        const note = `Claude Code loads this file into its context because ${by.file} imports it (${by.ref}, line ${by.line}).`;
        out[i] = {
          ...f,
          detail: f.detail ? `${f.detail} ${note}` : note,
          evidence: [
            ...f.evidence,
            { file: by.file, line: by.line, snippet: redactText(`${by.ref} imports this file`) },
          ],
        };
      }
    }
  }
  return out;
}
