/**
 * AI/ML platform detectors: OpenAI, Anthropic, Hugging Face, Databricks.
 */
import type { Rule } from "../types.js";
import { isHex } from "../validators.js";

export const aiRules: Rule[] = [
  {
    id: "openai-api-key",
    title: "OpenAI API key",
    severity: "high",
    confidence: "high",
    description:
      "sk-/sk-proj- keys spend your organization's money directly and can read fine-tuned models and assistant data.",
    remediation:
      "Revoke in platform.openai.com → API keys, create a project-scoped key with limits, and load it from the environment.",
    referenceUrl: "https://platform.openai.com/docs/api-reference/api-keys",
    pattern: /\b(sk-(?:proj-)?[A-Za-z0-9_-]{20,})\b/g,
    validate: ({ match }) => {
      if (match.startsWith("sk-proj-")) {
        return match.length >= 40 && /[0-9]/.test(match);
      }
      const body = match.slice(3);
      return body.length >= 20 && body.length <= 60 && !body.includes("-") &&
        /[A-Z]/.test(body) && /[a-z]/.test(body) && /[0-9]/.test(body);
    },
  },
  {
    id: "anthropic-api-key",
    title: "Anthropic API key",
    severity: "high",
    confidence: "high",
    description:
      "sk-ant- keys bill your Anthropic console account and access Claude models and message history under org permissions.",
    remediation:
      "Rotate at console.anthropic.com → Settings → API Keys, and keep keys server-side only.",
    referenceUrl: "https://docs.anthropic.com/en/api/authentication",
    pattern: /\b(sk-ant-[A-Za-z0-9_-]{20,120})\b/g,
    validate: ({ match }) => {
      const body = match.slice(7);
      return body.length >= 80 || (body.length >= 20 && /[0-9]/.test(body));
    },
  },
  {
    id: "huggingface-token",
    title: "Hugging Face access token",
    severity: "medium",
    confidence: "high",
    description:
      "hf_ tokens write to private models/datasets and read gated resources; abuse poisons supply chains via model uploads.",
    remediation:
      "Revoke at huggingface.co → Settings → Access Tokens; use scoped, read-only tokens for CI.",
    referenceUrl: "https://huggingface.co/docs/hub/security-tokens",
    pattern: /\b(hf_[A-Za-z0-9]{34})\b/g,
    validate: ({ match }) => match.length === 37,
  },
  {
    id: "databricks-token",
    title: "Databricks personal access token",
    severity: "high",
    confidence: "high",
    description:
      "dapi- tokens run notebooks, jobs and cluster commands that read your lakehouse data — effectively remote code execution on your warehouse.",
    remediation:
      "Revoke in the Databricks workspace → User settings → Developer, and use OAuth/M2M tokens with scoped permissions.",
    referenceUrl: "https://docs.databricks.com/en/dev-tools/auth/pat.html",
    pattern: /\b(dapi[0-9a-fA-F]{32})\b/g,
    validate: ({ match }) => match.length === 36 && isHex(match.slice(4)),
  },
];
