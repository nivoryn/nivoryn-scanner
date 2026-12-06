import type { Evidence, Finding } from "./types";

/**
 * Stable finding identities, shared by SARIF export (GitHub code scanning) and `--baseline`.
 * Browser-safe: no Node APIs, so the web app can bundle it.
 *
 * Changing anything here changes SARIF partialFingerprints["nivoryn/v1"], which makes GitHub close
 * every existing alert and reopen it as new, and makes every saved baseline stop matching.
 */

/** True for a project-relative display path (not "~/...", not absolute). */
export function isProjectPath(file: string): boolean {
  return !file.startsWith("~") && !file.startsWith("/") && !/^[A-Za-z]:[\\/]/.test(file);
}

/** The evidence a finding is located by: the first one in a project file, else the first one. */
export function primaryEvidence(finding: Pick<Finding, "evidence">): Evidence | undefined {
  return finding.evidence.find((e) => isProjectPath(e.file)) ?? finding.evidence[0];
}

/** FNV-1a 64-bit, hex. Stable across runs and platforms; no Node crypto needed. */
function fnv1a64(text: string): string {
  let h = 0xcbf29ce484222325n;
  for (const byte of new TextEncoder().encode(text)) {
    h ^= BigInt(byte);
    h = (h * 0x100000001b3n) & 0xffffffffffffffffn;
  }
  return h.toString(16).padStart(16, "0");
}

/**
 * Identity of a finding: rule, file, JSON pointer and title. The same finding in the same place
 * gets the same value on every run and platform. Equal to SARIF partialFingerprints["nivoryn/v1"]
 * (unchanged since 0.1.3) for findings in project files.
 */
export function findingFingerprint(
  finding: Pick<Finding, "ruleId" | "title" | "evidence">,
): string {
  const primary = primaryEvidence(finding);
  return fnv1a64(
    [finding.ruleId, primary?.file ?? "", primary?.pointer ?? "", finding.title].join("\u0000"),
  );
}

/**
 * Where a finding is, without its wording: rule, file and JSON pointer. Used to recognise a finding
 * whose title changed (for example after a scanner upgrade) as the same one. Undefined when the
 * finding has no pointer, because a file alone does not identify one finding.
 */
export function findingLocationKey(
  finding: Pick<Finding, "ruleId" | "evidence">,
): string | undefined {
  const primary = primaryEvidence(finding);
  if (!primary?.pointer) return undefined;
  return fnv1a64([finding.ruleId, primary.file, primary.pointer].join("\u0000"));
}
