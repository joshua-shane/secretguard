/**
 * Public library API — import secretguard programmatically.
 * The CLI (src/cli.ts) is a thin wrapper over these exports.
 */
export type {
  Finding,
  Rule,
  Severity,
  Confidence,
  ScanOptions,
  ScanResult,
  BaselineFile,
  ValidateContext,
} from "./types.js";
export { SEVERITY_ORDER } from "./types.js";
export { ALL_RULES, RULE_PACKS, rulesById } from "./rules/index.js";
export { scan, scanContent, sanitize } from "./engine.js";
export { scanDiffText, parseUnifiedDiff, readStagedDiff } from "./diff.js";
export { scanHistory } from "./history.js";
export { installHooks, findGitDir } from "./hooks.js";
export { loadBaseline, buildBaseline, writeBaseline } from "./baseline.js";
export { collectIgnoreDirectives, isInlineIgnored, applyBaseline } from "./suppress.js";
export { shannonEntropy, isHighEntropy, isPlaceholder, isFalsePositiveValue } from "./entropy.js";
export { redact, redactSnippet } from "./redact.js";
export { formatTable, formatJson, toSarif } from "./formatters.js";
export { loadConfig, validateConfig, type Config } from "./config.js";
export { walkFiles, isBinaryHead, DEFAULT_EXCLUDE_PATTERNS } from "./walk.js";
export { compileGlobs, globToRegExp } from "./glob.js";
export { version } from "./version.js";
