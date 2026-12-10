/**
 * Format-level detectors: PEM private keys, JWTs, credential-bearing URLs.
 */
import type { Rule } from "../types.js";
import { isWellFormedJwt, isWellFormedPemPrivateKey } from "../validators.js";

const PEM_KINDS = "RSA |EC |DSA |OPENSSH |PGP |ENCRYPTED ";

export const formatRules: Rule[] = [
  {
    id: "private-key-pem",
    title: "Private key (PEM block)",
    severity: "critical",
    confidence: "high",
    description:
      "A BEGIN…PRIVATE KEY block is raw cryptographic key material (TLS, SSH, signing, PGP). Whoever has it is you.",
    remediation:
      "Treat the key as compromised: revoke/reissue the certificate or credential, regenerate the keypair, move storage to a KMS/secret manager, and purge the file from git history.",
    referenceUrl: "https://datatracker.ietf.org/doc/html/rfc7468",
    pattern: new RegExp(
      `(-----BEGIN (?:${PEM_KINDS})?PRIVATE KEY(?: BLOCK)?-----)`,
      "g"
    ),
    multiline: true,
    validate: ({ content, match }) => {
      if (content === undefined) return false;
      const idx = content.indexOf(match);
      if (idx === -1) return false;
      return isWellFormedPemPrivateKey(content, idx + match.length);
    },
  },
  {
    id: "jwt-token",
    title: "JSON Web Token",
    severity: "medium",
    confidence: "medium",
    description:
      "A structurally valid JWT (header.payload.signature) with a real signature segment. Signed session JWTs are bearer credentials; even expired ones leak PII from their payload and reveal signing algorithms.",
    remediation:
      "Remove from source, and if long-lived, rotate the signing key and revoke sessions. Use short-lived access tokens kept in memory/HttpOnly cookies.",
    referenceUrl: "https://datatracker.ietf.org/doc/html/rfc7519",
    pattern: /\b(eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{8,})\b/g,
    validate: ({ match }) => isWellFormedJwt(match),
  },
  {
    id: "url-with-credentials",
    title: "URL embedding username:password",
    severity: "high",
    confidence: "high",
    description:
      "scheme://user:password@host URLs put the password in plaintext everywhere the URL is logged, copied, or shown in process listings (databases, Redis, AMQP, git remotes).",
    remediation:
      "Move credentials into environment variables or a secret store; for git remotes use a credential manager instead of an in-URL password.",
    referenceUrl: "https://datatracker.ietf.org/doc/html/rfc3986#section-3.2.1",
    pattern:
      /\b([a-z][a-z0-9+.-]{1,15}):\/\/([^:/\s"@']+):([^/\s@"']{3,})@([A-Za-z0-9.-]+)/gi,
    // Group 1 is the scheme; the credential is the password in group 3. Without
    // this, every database URL would fingerprint and redact on "postgres".
    secretGroup: 3,
    validate: ({ groups }) => {
      const pass = groups?.[3] ?? "";
      // Skip ${VAR} / %25-encoded templating and trivially short values.
      if (pass.length < 3) return false;
      if (/[%${(<]/.test(pass)) return false;
      return true;
    },
  },
];
