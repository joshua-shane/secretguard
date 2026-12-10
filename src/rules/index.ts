/**
 * Rule-pack registry. Adding a detector = append a Rule to one of the packs
 * (or create a new pack and spread it here). See CONTRIBUTING.md.
 */
import type { Rule } from "../types.js";
import { cloudRules } from "./cloud.js";
import { saasRules } from "./saas.js";
import { aiRules } from "./ai.js";
import { messagingRules } from "./messaging.js";
import { packageRules } from "./packages.js";
import { formatRules } from "./crypto.js";
import { genericRules } from "./generic.js";

export const RULE_PACKS = {
  cloud: cloudRules,
  saas: saasRules,
  ai: aiRules,
  messaging: messagingRules,
  packages: packageRules,
  formats: formatRules,
  generic: genericRules,
} as const;

export const ALL_RULES: Rule[] = Object.values(RULE_PACKS).flat();

/** Guard against duplicate ids at module-load time (tests assert this too). */
const seen = new Set<string>();
for (const rule of ALL_RULES) {
  if (seen.has(rule.id)) {
    throw new Error(`Duplicate rule id: ${rule.id}`);
  }
  seen.add(rule.id);
  // Every pattern must be global for consistent lastIndex handling.
  if (!rule.pattern.global) {
    throw new Error(`Rule ${rule.id}: pattern must have the /g flag`);
  }
}

export function rulesById(ids: string[]): Rule[] {
  return ALL_RULES.filter((r) => ids.includes(r.id));
}
