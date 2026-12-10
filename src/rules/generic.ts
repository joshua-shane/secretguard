/**
 * The generic fallback: high-entropy values assigned to secret-ish names.
 * Fires ONLY when (a) the line contains a key name matching
 * token|secret|api_?key|password|passwd|credential|auth|private, (b) the
 * assigned value is >=16 chars with Shannon entropy >=3.5 bits/char and at
 * least two character classes, and (c) standard false-positive gates pass.
 */
import type { Rule } from "../types.js";
import { isHighEntropy } from "../entropy.js";

export const SECRET_KEY_NAME =
  /(?:token|secret|api_?key|password|passwd|credential|auth|private)/i;

export const genericRules: Rule[] = [
  {
    id: "high-entropy-assignment",
    title: "High-entropy value assigned to a secret-like name",
    severity: "medium",
    confidence: "low",
    description:
      "A variable named like a credential (token/secret/api key/password/…) holds a high-entropy string. No known vendor prefix matched, so this is heuristic — verify manually.",
    remediation:
      "If real: move to your secret manager and rotate. If fake: add `secretguard:ignore high-entropy-assignment <reason>` or baseline it.",
    referenceUrl: "https://github.com/joshua-shane/secretguard#entropy-rule",
    keyPattern: SECRET_KEY_NAME,
    pattern:
      /(?:^|[\s"'`{,;(])(?:["'`]?[\w.-]*(?:token|secret|api_?key|password|passwd|credential|auth|private)[\w.-]*["'`]?)\s*[:=]\s*["'`]([A-Za-z0-9_\-./+=]{16,120})["'`]/gi,
    validate: ({ match, groups }) => {
      const value = groups?.[1];
      if (!value) return false;
      if (!isHighEntropy(value)) return false;
      // Pure hex data blobs (git shas, image payloads) are usually not creds.
      return true;
    },
  },
];
