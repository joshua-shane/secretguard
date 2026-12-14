/**
 * Core data model for secretguard.
 *
 * Every detector emits a Finding; nothing outside this module should
 * invent ad-hoc finding shapes.
 */

export type Severity = "critical" | "high" | "medium" | "low" | "info";
export type Confidence = "high" | "medium" | "low";

export const SEVERITY_ORDER: Record<Severity, number> = {
  critical: 5,
  high: 4,
  medium: 3,
  low: 2,
  info: 1,
};

export interface Finding {
  /** Rule id, e.g. "aws-access-key". Stable and never truncated in output. */
  id: string;
  /** Human-readable one-line title. */
  title: string;
  severity: Severity;
  confidence: Confidence;
  /** Repo-relative path with forward slashes. */
  file: string;
  line: number;
  column?: number;
  /** Always redacted: first 6 + last 4 characters of the matched secret. */
  snippet: string;
  /** Why this matters. */
  description: string;
  /** What the developer should do. */
  remediation: string;
  /** Vendor doc link. */
  referenceUrl: string;
  /** Optional match fingerprint used for baselining. */
  fingerprint?: string;
}

/** Context handed to a rule's optional validator. */
export interface ValidateContext {
  /** The full regex match text. */
  match: string;
  /** Named capture groups from the match, if any. */
  groups?: Record<string, string>;
  /** Entire source line containing the match. */
  line: string;
  /** 1-based line number. */
  lineNo: number;
  /** File path being scanned (repo-relative). */
  file: string;
  /**
   * Surrounding file content (preferably the whole text file) so validators
   * can check multi-line structures such as PEM bodies.
   */
  content?: string;
}

export interface Rule {
  id: string;
  title: string;
  severity: Severity;
  confidence: Confidence;
  description: string;
  remediation: string;
  referenceUrl: string;
  /** Global regex. Must not be able to hang (no nested quantifiers). */
  pattern: RegExp;
  /**
   * Optional structural validator. Return true if the match is a real
   * credential-shaped string. This is what separates secretguard from grep.
   */
  validate?: (ctx: ValidateContext) => boolean;
  /**
   * Capture group holding the credential itself, used for redaction,
   * fingerprinting and the false-positive gate. Defaults to group 1, falling
   * back to the whole match. Rules whose group 1 is context rather than the
   * secret (a URL scheme, a key name) must set this.
   */
  secretGroup?: number;
  /**
   * Optional regex matching a key name that must appear earlier on the same
   * line for the match to count (reduces noise for generic rules).
   */
  keyPattern?: RegExp;
  /**
   * When true, pattern runs against the whole file content (for structures
   * that span lines, like service-account JSON). line/column are derived
   * from the match offset.
   */
  multiline?: boolean;
  /**
   * File extensions (lowercase, with dot) this rule applies to. Empty or
   * undefined = all text files.
   */
  extensions?: string[];
}

/** Result after false-positive suppression has been applied. */
export interface ScanResult {
  findings: Finding[];
  /** Findings removed by inline ignores, baseline, or denylist (for --quiet off reporting). */
  suppressed: number;
  /**
   * Baseline entries whose expiry has passed. Their findings are re-reported,
   * so this is surfaced separately rather than folded into `suppressed`.
   */
  expiredBaseline: number;
  filesScanned: number;
  filesSkipped: number;
}

export interface ScanOptions {
  /** Absolute paths to scan. */
  roots: string[];
  /** Directory to compute repo-relative paths against. */
  baseDir: string;
  failOn: Severity;
  extraIgnores: string[];
  onlyRules?: string[];
  excludeRules?: string[];
  baseline?: BaselineFile;
  /**
   * Absolute path to the baseline file to load when `baseline` is not already
   * provided. Without this, `--baseline` is accepted and silently ignored, so a
   * CI job pointing at a committed baseline suppresses nothing.
   */
  baselineFile?: string;
  /** Max file size in bytes to scan. Larger files are skipped. */
  maxFileSize: number;
}

export interface BaselineEntry {
  fingerprint: string;
  id: string;
  file: string;
  reason?: string;
  addedAt?: string;
  /**
   * ISO date (YYYY-MM-DD) after which the entry stops suppressing. Without an
   * expiry a baseline is permanent: a credential that was accepted as
   * "known and rotating" stays hidden forever, including after the rotation
   * never happened. Absent means never expires, for backwards compatibility.
   */
  expires?: string;
}

export interface BaselineFile {
  version: 1;
  entries: BaselineEntry[];
}
