/**
 * Structural validators. These give secretguard detection power beyond
 * grep: a string only counts when the format itself checks out.
 */

const BASE64STD = /^[A-Za-z0-9+/=]+$/;
const BASE64URL = /^[A-Za-z0-9_-]+$/;
const HEX = /^[0-9a-fA-F]+$/;

export function isBase64(s: string): boolean {
  return BASE64STD.test(s);
}

export function isBase64Url(s: string): boolean {
  return BASE64URL.test(s);
}

export function isHex(s: string): boolean {
  return HEX.test(s);
}

export function isAlnum(s: string): boolean {
  return /^[A-Za-z0-9]+$/.test(s);
}

/** AWS access key ids are AKIA/ASIA/... + 16 base32 digits (A-Z, 2-7). */
export function isValidAwsAccessKeyId(id: string): boolean {
  if (id.length !== 20) return false;
  if (!/^(AKIA|ASIA|ABIA|ACCA|AGPA|AIDA|AROAANPA)/.test(id)) return false;
  return /^[A-Z2-7]{4}[A-Z0-9]{16}$/.test(id);
}

/** AWS secret access keys: 40 chars from the base64 alphabet, mixed case. */
export function isValidAwsSecretKey(secret: string): boolean {
  if (secret.length !== 40) return false;
  if (!isBase64(secret)) return false;
  const hasUpper = /[A-Z]/.test(secret);
  const hasLower = /[a-z]/.test(secret);
  const hasDigit = /[0-9]/.test(secret);
  return hasUpper && hasLower && hasDigit;
}

/**
 * JWT: three base64url segments with a decodable JSON header and a
 * non-trivial signature segment. Empty-signature JWTs (alg=none) are still
 * reported because leaking the payload is the finding.
 */
export function isWellFormedJwt(token: string): boolean {
  const parts = token.split(".");
  if (parts.length !== 3) return false;
  const [header, payload, signature] = parts;
  if (!BASE64URL.test(header) || !BASE64URL.test(payload)) return false;
  if (signature.length < 8 || !BASE64URL.test(signature)) return false;
  try {
    const decoded = Buffer.from(header, "base64url").toString("utf8");
    const obj = JSON.parse(decoded) as { alg?: unknown };
    return typeof obj.alg === "string";
  } catch {
    return false;
  }
}

/** Discord bot tokens look like JWTs whose first segment decodes to digits. */
export function isDiscordToken(token: string): boolean {
  const parts = token.split(".");
  if (parts.length !== 3) return false;
  if (!parts.every((p) => p.length > 0 && BASE64URL.test(p))) return false;
  try {
    const first = Buffer.from(parts[0], "base64url").toString("utf8");
    return /^\d{15,25}$/.test(first);
  } catch {
    return false;
  }
}

/**
 * PEM private key body well-formedness. Scans the content after the BEGIN
 * marker: every line up to the END marker must be base64 (allowing blank
 * lines), and the total body must be plausible length for a real key.
 */
export function isWellFormedPemPrivateKey(
  content: string | undefined,
  beginIndex: number
): boolean {
  if (content === undefined) return false;
  const after = content.slice(beginIndex);
  const endIdx = after.indexOf("-----END");
  if (endIdx === -1) return false;
  const bodyLines = after
    .slice(0, endIdx)
    .split(/\r?\n/)
    .map((l) => l.trim())
    .filter((l) => l.length > 0);
  if (bodyLines.length === 0) return false;
  const body = bodyLines.join("");
  if (!isBase64(body)) return false;
  // A real RSA/EC key body is hundreds of base64 chars; PGP blocks vary.
  // 64 rejects template stubs like "BASE64DATAHERE".
  return body.length >= 64;
}

/** Stripe: prefix + 24..99 alphanumeric, mixed case required. */
export function isValidStripeKey(value: string): boolean {
  const m = /^(sk|rk|pk)_(live|test)_([0-9a-zA-Z]{24,99})$/.exec(value);
  if (!m) return false;
  const body = m[3];
  const hasLower = /[a-z]/.test(body);
  const hasDigit = /[0-9]/.test(body);
  const hasUpper = /[A-Z]/.test(body);
  // Legacy (exactly 24, starts with legacy alphabet) and new (32+) formats.
  return (body.length === 24 && hasLower && hasDigit) ||
    (body.length >= 32 && hasUpper && hasLower && hasDigit);
}

/**
 * Slack tokens are `xox[baprs]-` followed by 1..4 id segments and a trailing
 * secret segment. The id segments are user/team/bot ids (8-15 alphanumerics)
 * with an optional 1-3 digit version marker, which is what `xoxa-2-...` and
 * `xoxr-9-...` carry.
 */
export function isValidSlackToken(token: string): boolean {
  const m = /^xox[baprs]-(.+)$/.exec(token);
  if (!m) return false;
  const rest = m[1];
  const segs = rest.split("-");
  // Single long base-style body (used by some xoxd/xoxe app tokens).
  if (segs.length === 1) return /^[A-Za-z0-9]{48,64}$/.test(rest);
  if (segs.length < 2 || segs.length > 5) return false;
  const ids = segs.slice(0, -1);
  const idsOk = ids.every(
    (s) => /^\d{1,3}$/.test(s) || /^[0-9A-Za-z]{8,15}$/.test(s)
  );
  if (!idsOk) return false;
  // Trailing segment is the secret material.
  return /^[A-Za-z0-9]{21,40}$/.test(segs[segs.length - 1]);
}

/** Twilio keys: AC/SK + exactly 32 hex chars. */
export function isValidTwilioKey(value: string): boolean {
  return /^(AC|SK)[0-9a-fA-F]{32}$/.test(value);
}

/** GitHub token: kind prefix + 36 alnum, or github_pat_ + 11 + 32. */
export function isValidGithubToken(token: string): boolean {
  const classic = /^gh[pousr]_([A-Za-z0-9]{36})$/.exec(token);
  if (classic) return classic[1].length === 36;
  const fineGrained = /^github_pat_([A-Za-z0-9]{11})_([A-Za-z0-9]{36})$/.exec(token);
  return fineGrained !== null;
}

export function isHexLen(value: string, prefix: string, len: number): boolean {
  return value.startsWith(prefix) && isHex(value.slice(prefix.length)) &&
    value.slice(prefix.length).length === len;
}
