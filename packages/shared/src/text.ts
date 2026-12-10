/**
 * Text from scanned files, made safe to show anywhere a report goes: a terminal, a CI log, an HTML
 * page, a SARIF viewer. Invisible and direction-changing characters (bidi controls, zero-width
 * characters, Unicode tags, line and paragraph separators, unpaired surrogates, control bytes
 * other than tab and newline) are shown as visible <U+XXXX> markers, so two names cannot look
 * the same and a line cannot be displayed reversed. CI log commands are broken up, so text from a
 * file cannot hide or mask findings in a GitHub Actions log ("##[add-mask]", "::error::").
 */
const HIDDEN = /[\p{Cc}\p{Cf}\p{Zl}\p{Zp}\p{Cs}]/u;
const HIDDEN_RUN = /[\p{Cc}\p{Cf}\p{Zl}\p{Zp}\p{Cs}]+/gu;
const PICTOGRAPH = /[\p{Extended_Pictographic}️]$/u;
const hex = (ch: string) =>
  `U+${(ch.codePointAt(0) ?? 0).toString(16).toUpperCase().padStart(4, "0")}`;

export function neutralizeText(text: string): string {
  let out = text;
  if (HIDDEN.test(out)) {
    out = out.replace(HIDDEN_RUN, (run, offset: number, whole: string) => {
      const chars = [...run];
      // Keep tab and newline, and a zero-width joiner inside an emoji sequence.
      if (chars.every((c) => c === "\t" || c === "\n")) return run;
      if (run === "‍" && PICTOGRAPH.test(whole.slice(0, offset))) return run;
      const visible = chars.filter((c) => c !== "\t" && c !== "\n");
      if (visible.length <= 3)
        return chars.map((c) => (c === "\t" || c === "\n" ? c : `<${hex(c)}>`)).join("");
      return `<${hex(visible[0]!)} and ${visible.length - 1} more hidden characters>`;
    });
  }
  // GitHub Actions reads "##[command]" anywhere in a log line and "::command::" at its start.
  if (out.includes("##[")) out = out.split("##[").join("## [");
  if (/(^|\n)[ \t]*::/.test(out)) out = out.replace(/(^|\n)([ \t]*)::/g, "$1$2: :");
  return out;
}

/* eslint-disable no-control-regex */
/** ESC/CSI sequences: CSI (ESC [ or U+009B) … final byte, OSC (ESC ] or U+009D) … BEL/ST, other ESC x. */
const ANSI_SEQUENCE =
  /(?:\u001b\[|\u009b)[0-?]*[ -/]*[@-~]|(?:\u001b\]|\u009d)[^\u0007\u001b\u009c]{0,4096}(?:\u0007|\u001b\\|\u009c)?|\u001b[@-Z\\-_]?/g;
/* eslint-enable no-control-regex */
const INVISIBLE = /[\p{Cc}\p{Cf}\p{Zl}\p{Zp}\p{Cs}]/gu;

/**
 * A one-line label typed by a person (a client or agency name, a reason): terminal escape
 * sequences removed, other control, invisible and direction-changing characters removed,
 * whitespace collapsed and trimmed. Not HTML-escaped: escape it for HTML as well.
 */
export function plainText(text: string): string {
  return text
    .replace(ANSI_SEQUENCE, "")
    .replace(/\s+/g, " ")
    .replace(INVISIBLE, "")
    .replace(/\s+/g, " ")
    .trim();
}
