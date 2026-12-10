/**
 * Package-registry token detectors: npm, PyPI.
 */
import type { Rule } from "../types.js";
import { isBase64Url } from "../validators.js";

export const packageRules: Rule[] = [
  {
    id: "npm-token",
    title: "npm access token",
    severity: "high",
    confidence: "high",
    description:
      "npm tokens (npm_ / legacy _npm) publish packages under your name — the standard entry point for dependency-hijack malware campaigns.",
    remediation:
      "Revoke at npmjs.com → Access Tokens, use granular automation tokens scoped to single packages, and never store .npmrc auth lines in git.",
    referenceUrl: "https://docs.npmjs.com/about-access-tokens",
    pattern: /\b(npm_[A-Za-z0-9]{36}|_npm[A-Za-z0-9_-]{30,36})\b/g,
    validate: ({ match }) => {
      if (match.startsWith("npm_")) return match.length === 40;
      return isBase64Url(match.slice(1)) && match.length >= 31;
    },
  },
  {
    id: "pypi-upload-token",
    title: "PyPI upload token",
    severity: "high",
    confidence: "high",
    description:
      "pypi-AgEIcHlwaS5vcmc… tokens publish wheels to PyPI under your project — one leaked token becomes a supply-chain incident for every downstream install.",
    remediation:
      "Revoke on pypi.org → Account settings → API tokens, prefer Trusted Publishing (OIDC) from CI, and scope tokens per project.",
    referenceUrl: "https://docs.pypi.org/api/token/",
    pattern: /\b(pypi-AgEIcHlwaS5vcmc[A-Za-z0-9_-]{40,120})\b/g,
    validate: ({ match }) => match.length > 60 && isBase64Url(match.slice(19)),
  },
];
