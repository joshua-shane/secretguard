/**
 * Cloud provider detectors: AWS, GCP, GitHub, GitLab.
 */
import type { Rule } from "../types.js";
import {
  isValidAwsAccessKeyId,
  isValidAwsSecretKey,
  isValidGithubToken,
  isAlnum,
} from "../validators.js";

export const cloudRules: Rule[] = [
  {
    id: "aws-access-key-id",
    title: "AWS access key ID",
    severity: "critical",
    confidence: "high",
    description:
      "An AWS access key ID identifies an IAM principal. Paired with its 40-char secret it grants direct API access; key IDs alone still map the account.",
    remediation:
      "Rotate the key in the AWS IAM console, delete it from history, and switch to short-lived credentials (IAM roles, STS, OIDC).",
    referenceUrl: "https://docs.aws.amazon.com/IAM/latest/UserGuide/id_credentials_access-keys.html",
    pattern: /\b((?:AKIA|ASIA|ABIA|ACCA)[A-Z0-9]{16})\b/g,
    validate: ({ match }) => isValidAwsAccessKeyId(match),
  },
  {
    id: "aws-secret-access-key",
    title: "AWS secret access key (paired with key ID)",
    severity: "critical",
    confidence: "medium",
    description:
      "A 40-char base64-alphabet string assigned to an AWS-shaped key name. This is the format of an AWS secret access key — the half of the credential pair that grants actual access.",
    remediation:
      "Rotate the key pair in IAM, then remove both values from source and history.",
    referenceUrl: "https://docs.aws.amazon.com/IAM/latest/UserGuide/id_credentials_access-keys.html",
    pattern:
      /(?:aws.{0,20}?secret.{0,20}?(?:key|access)|secret[_-]?access[_-]?key|AWS_SECRET)\W{0,4}["'`]([A-Za-z0-9/+=]{40})["'`]/gi,
    validate: ({ groups }) =>
      groups ? isValidAwsSecretKey(groups[1] ?? "") : false,
  },
  {
    id: "gcp-api-key",
    title: "Google API key",
    severity: "high",
    confidence: "high",
    description:
      "Google API keys (AIza…) authenticate billable API calls. Unrestricted keys get abused for quota drain and Maps/Places billing fraud.",
    remediation:
      "Rotate in Google Cloud Console → APIs & Services → Credentials, and restrict the new key by API and IP/referrer.",
    referenceUrl: "https://cloud.google.com/docs/authentication/api-keys",
    pattern: /\b(AIza[0-9A-Za-z_-]{35})\b/g,
    validate: ({ match }) => match.length === 39,
  },
  {
    id: "gcp-service-account-key",
    title: "GCP service-account private key JSON",
    severity: "critical",
    confidence: "high",
    description:
      "A service-account JSON contains a full RSA private key plus the client email — anyone with this file can mint OAuth tokens as your service account.",
    remediation:
      "Delete the key in IAM & Admin → Service Accounts, and use Workload Identity Federation or ADC from a secret manager instead.",
    referenceUrl: "https://cloud.google.com/iam/docs/keys-create-delete",
    pattern:
      /"type"\s*:\s*"service_account"[\s\S]{0,400}?"private_key"\s*:\s*"-----BEGIN/g,
    multiline: true,
    extensions: [".json"],
  },
  {
    id: "github-token",
    title: "GitHub token",
    severity: "critical",
    confidence: "high",
    description:
      "ghp_/gho_/ghu_/ghs_/ghr_/github_pat_ tokens grant repo, org, or user access. Classic tokens are full-access by default; one leak can rewrite your source of truth.",
    remediation:
      "Revoke at Settings → Developer settings → Tokens, prefer fine-grained tokens with least privilege, and store them in a secret manager or GH Actions secrets.",
    referenceUrl: "https://docs.github.com/en/authentication/keeping-your-account-and-data-secure/about-authentication-to-github",
    pattern: /\b(gh[pousr]_[A-Za-z0-9]{36}|github_pat_[A-Za-z0-9_]{60,})\b/g,
    validate: ({ match }) => isValidGithubToken(match),
  },
  {
    id: "gitlab-personal-token",
    title: "GitLab personal access token",
    severity: "high",
    confidence: "high",
    description:
      "glpat- tokens authenticate to GitLab APIs and git-over-HTTPS. Depending on scopes they read private repos, push code, or manage pipelines.",
    remediation:
      "Revoke under User settings → Access Tokens, move the value into CI variables, and scope new tokens narrowly.",
    referenceUrl: "https://docs.gitlab.com/ee/user/profile/personal_access_tokens.html",
    pattern: /\b(glpat-[0-9a-zA-Z_-]{20})\b/g,
    validate: ({ match }) => match.length === 26 && isAlnum(match.slice(6).replace(/[_-]/g, "x")),
  },
];
