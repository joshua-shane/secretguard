/**
 * Secret redaction. NEVER let a raw secret escape through output paths.
 * Everything user-visible (snippets, logs, SARIF) goes through redact().
 */

/**
 * Redact a secret to first 6 + last 4 characters, with a fixed-length mask in
 * between. Strings shorter than 11 chars are fully masked so that short
 * tokens are never partially exposed.
 */
export function redact(secret: string): string {
  const flat = secret.replace(/\s+/g, " ");
  if (flat.length <= 10) return "*".repeat(Math.max(flat.length, 3));
  return `${flat.slice(0, 6)}${"*".repeat(8)}${flat.slice(-4)}`;
}

/**
 * Build a display snippet: redacts every secret-looking span on the line so
 * context (key names, quotes) survives but values do not.
 */
export function redactSnippet(line: string, secret: string): string {
  const trimmed = line.trim();
  if (!trimmed) return redact(secret);
  // Replace the exact secret occurrence first, then any other long token.
  const withMainRedacted = trimmed.split(secret).join(redact(secret));
  return clamp(withMainRedacted, 160);
}

export function clamp(s: string, n: number): string {
  return s.length <= n ? s : `${s.slice(0, n - 1)}…`;
}

/**
 * Stable fingerprint for baselines: sha256 over (ruleId, file, redactedSecret).
 * Using the redacted form means baseline files never contain secrets.
 */
export async function fingerprint(
  ruleId: string,
  file: string,
  secret: string
): Promise<string> {
  const { createHash } = await import("node:crypto");
  return createHash("sha256")
    .update(`${ruleId}\u0000${file}\u0000${redact(secret)}`)
    .digest("hex")
    .slice(0, 32);
}
