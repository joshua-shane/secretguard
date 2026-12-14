/**
 * Suppression: inline directives and baseline acceptance.
 *
 * Inline form (same line or the line immediately above the match):
 *   secretguard:ignore <RULE_ID> [reason]
 *   secretguard:ignore all [reason]
 *
 * Baseline: .secretguard.baseline.json holds fingerprints of accepted
 * findings. A baseline match hides the finding from exit-code and output,
 * but the *counts* are surfaced so teams notice new items.
 */
import type { BaselineFile, Finding } from "./types.js";

export interface IgnoreDirective {
  ruleId: string; // exact id or "all"
  reason?: string;
  lineNo: number; // 1-based line the directive appeared on
  /**
   * True when the directive occupies the whole line. Such a directive means
   * "ignore the NEXT line"; a trailing comment on a code line means "ignore
   * THIS line". Conflating the two silently silences the line after every
   * inline suppression, which hides real secrets.
   */
  ownLine: boolean;
}

const DIRECTIVE_RE =
  /secretguard:ignore\s+(all|[A-Za-z0-9][A-Za-z0-9-]*)\s*(.*)$/;

/** Leading comment markers across the languages people commit secrets in. */
const COMMENT_HEAD_RE = /^\s*(\/\/|#|\*|\/\*|<!--|;|--)/;

export function parseDirective(line: string, lineNo: number): IgnoreDirective | null {
  const m = DIRECTIVE_RE.exec(line);
  if (!m) return null;
  return {
    ruleId: m[1].toLowerCase(),
    reason: m[2].trim() || undefined,
    lineNo,
    ownLine: COMMENT_HEAD_RE.test(line),
  };
}

/** True if a match on `lineNo` for `ruleId` is suppressed by directives. */
export function isInlineIgnored(
  directives: IgnoreDirective[],
  ruleId: string,
  lineNo: number
): boolean {
  const id = ruleId.toLowerCase();
  for (const d of directives) {
    const covers = d.ownLine
      ? d.lineNo === lineNo || d.lineNo === lineNo - 1
      : d.lineNo === lineNo;
    if (!covers) continue;
    if (d.ruleId === "all" || d.ruleId === id) return true;
  }
  return false;
}

export function collectIgnoreDirectives(text: string): IgnoreDirective[] {
  const out: IgnoreDirective[] = [];
  const lines = text.split(/\r?\n/);
  for (let i = 0; i < lines.length; i++) {
    const d = parseDirective(lines[i], i + 1);
    if (d) out.push(d);
  }
  return out;
}

/**
 * Remove findings covered by the baseline. Entries carrying an `expires` date
 * stop suppressing once that date has passed, so an accepted finding resurfaces
 * rather than disappearing permanently.
 *
 * Comparison is date-only and treats today as still valid: expiries mean "this
 * exception was agreed for a window", and revoking a day early just creates
 * noise people learn to ignore.
 */
export function applyBaseline<T extends Finding>(
  findings: T[],
  baseline: BaselineFile | null | undefined,
  now: Date = new Date()
): { kept: T[]; removed: number; expired: number } {
  if (!baseline || baseline.entries.length === 0) {
    return { kept: findings, removed: 0, expired: 0 };
  }
  const today = now.toISOString().slice(0, 10);
  const active = new Set<string>();
  let expired = 0;
  for (const e of baseline.entries) {
    if (e.expires && e.expires < today) {
      expired++;
      continue;
    }
    active.add(e.fingerprint);
  }
  const kept = findings.filter((f) => !f.fingerprint || !active.has(f.fingerprint));
  return { kept, removed: findings.length - kept.length, expired };
}
