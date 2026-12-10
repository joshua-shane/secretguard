/**
 * Shannon entropy scoring + placeholder/denylist detection.
 *
 * Thresholds used by the generic high-entropy-assignment rule:
 *  - value length >= 16
 *  - Shannon entropy >= 3.5 bits/char (see README "Entropy rule")
 *  - mixed character classes required (see classCount)
 */

export function shannonEntropy(s: string): number {
  if (s.length === 0) return 0;
  const freq = new Map<string, number>();
  for (const ch of s) freq.set(ch, (freq.get(ch) ?? 0) + 1);
  let h = 0;
  for (const n of freq.values()) {
    const p = n / s.length;
    h -= p * Math.log2(p);
  }
  return h;
}

/** Number of distinct character classes present: lower, upper, digit, symbol. */
export function classCount(s: string): number {
  let lower = false;
  let upper = false;
  let digit = false;
  let symbol = false;
  for (const ch of s) {
    if (ch >= "a" && ch <= "z") lower = true;
    else if (ch >= "A" && ch <= "Z") upper = true;
    else if (ch >= "0" && ch <= "9") digit = true;
    else symbol = true;
  }
  return (
    (lower ? 1 : 0) + (upper ? 1 : 0) + (digit ? 1 : 0) + (symbol ? 1 : 0)
  );
}

export const MIN_ENTROPY = 3.5;
export const MIN_ENTROPY_LENGTH = 16;
export const MIN_CLASSES = 2;

/** True when a value is high-entropy enough to look like a real secret. */
export function isHighEntropy(value: string): boolean {
  if (value.length < MIN_ENTROPY_LENGTH) return false;
  if (classCount(value) < MIN_CLASSES) return false;
  return shannonEntropy(value) >= MIN_ENTROPY;
}

/**
 * Placeholder denylist. Matched case-insensitively against the *value*.
 * A value counts as a placeholder if it equals or contains one of these, or
 * matches one of the structural patterns (template syntax, env refs...).
 */
const PLACEHOLDER_LITERALS = [
  "changeme",
  "change_me",
  "change-me",
  "your_api_key",
  "your-api-key",
  "your_apikey",
  "yourapikey",
  "insert_",
  "xxxxx",
  "example",
  "dummy",
  "placeholder",
  "sample",
  "fake",
  "random",
  "todo",
  "asdf",
  "test",
  "demo",
  "secret",
  "password",
  "none",
  "null",
  "undefined",
  "replaceme",
  "notarealkey",
  "mykey",
  "apikey",
  "yourkey",
];

const PLACEHOLDER_PATTERNS: RegExp[] = [
  /^\$[{(]/, // ${...}, $(...)
  /^%[A-Za-z0-9_]+%$/, // %VAR%
  /^<[^>]+>$/, // <token>
  /^\{\{.+}}$/, // {{ mustache }}
  /^[{[]/, // {json...} or [array...
  /^"?\s*$/, // empty/whitespace
  /^sk-\.{3,}$/, // "sk-..." style docs shorthand
  /^x+$/i, // xxxx
  /^0+$/, // all zeros
  /^(.)\1+$/, // all same char
  // Docs words are delimited by _ . / as often as by spaces, and \b does not
  // fire next to an underscore — so match the separator classes explicitly.
  // This is what stops the value in a README or .env.example from being
  // reported as a leaked credential.
  /(^|[_\-./])(your|my|sample|example|dummy|fake|placeholder|insert|replace|todo|fixme|changeme|notreal|here|tbd)([_\-./]|$)/,
];

/** Literal-prefix patterns that indicate the secret was pulled from docs. */
const DOC_CONTEXT_PATTERNS: RegExp[] = [
  /\byour\b.*\b(key|token|secret)\b/i,
  /\bget (your )?(api |access )?(key|token) from\b/i,
  /\b(go|sign) up\b/i,
];

export function isPlaceholder(value: string): boolean {
  const v = value.trim().toLowerCase();
  if (v.length === 0) return true;
  for (const lit of PLACEHOLDER_LITERALS) {
    if (v === lit) return true;
  }
  for (const re of PLACEHOLDER_PATTERNS) {
    if (re.test(v)) return true;
  }
  return false;
}

/**
 * Full false-positive gate for a candidate value in a source line:
 * placeholders, process.env references, and obvious doc snippets.
 */
export function isFalsePositiveValue(value: string, line: string): boolean {
  if (isPlaceholder(value)) return true;
  // process.env.FOO / os.environ["FOO"] / $FOO style indirection.
  if (/process\.env\s*[.[]/.test(line)) return true;
  if (/os\.environ/.test(line)) return true;
  if (/System\.getenv/.test(line)) return true;
  // Value wrapped in an env-var reference: token=${TOKEN}
  if (/\$\{?[A-Z][A-Z0-9_]{2,}}?/.test(value)) return true;
  for (const re of DOC_CONTEXT_PATTERNS) {
    if (re.test(line)) return true;
  }
  return false;
}
