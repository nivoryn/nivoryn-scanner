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
 *    eight or more in a row, of at least two different kinds, encode data.
 *  - Text-direction overrides (U+202D, U+202E): the text is displayed in another order than it is read
 *    by a program ("Trojan Source").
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

/** Cheap test that lets almost every file skip the character-by-character pass. */
const RAW_SUSPECT =
  /[\u180e\u200b-\u200d\u202a-\u202e\u2060-\u2064\u2066-\u2068\ufeff]|[\ufe00-\ufe0f]|\udb40[\udc00-\uddef]/;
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
  embeddings: { line: number; cp: number }[];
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
        result.zeroWidth.push({ line: runLine, count: runCount, decoded: "" });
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
      else if (isEmbedding(cp)) result.embeddings.push({ line, cp });
    }
    previous = cp;
    index += ch.length;
  }
  close();
  return result;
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
    const structured =
      doc.source.kind !== "agent-instructions" && doc.source.kind !== "claude-code-agent";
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

    if (found.zeroWidth.length > 0) {
      const longest = Math.max(...found.zeroWidth.map((r) => r.count));
      out.push({
        title: `Hidden data: a run of ${longest} zero-width characters`,
        severity: "MEDIUM",
        confidence: "medium",
        method: "heuristic",
        detail:
          "Single zero-width characters are common and harmless. A long run of them shows nothing on screen and is a known way to encode hidden text. NIVORYN cannot tell what the run encodes.",
        evidence: found.zeroWidth
          .slice(0, MAX_EVIDENCE)
          .map((r) => evidence(doc, r.line, `${r.count} zero-width characters in a row`)),
      });
    }

    // Embeddings and isolates are part of normal right-to-left text; only overrides are flagged
    // there.
    const direction = RTL_LETTER.test(text)
      ? found.overrides
      : [...found.overrides, ...found.embeddings].sort((a, b) => a.line - b.line);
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
