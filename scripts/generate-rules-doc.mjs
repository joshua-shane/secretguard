/**
 * Generates docs/RULES.md from the rule registry.
 *
 * The rules table is code output, not hand-written prose: a README that lists
 * a rule the binary does not implement is worse than no table at all.
 * Run with `npm run docs:rules` after adding or removing a detector.
 */
import fs from "node:fs";
import path from "node:path";
import { RULE_PACKS, ALL_RULES } from "../dist/rules/index.js";
import { version } from "../dist/version.js";

const heading = (pack) => pack[0].toUpperCase() + pack.slice(1);
const bySeverity = { critical: 0, high: 0, medium: 0, low: 0, info: 0 };
for (const r of ALL_RULES) bySeverity[r.severity]++;

let out = "";
out += "# Detector reference\n\n";
out += `Generated from the rule registry by \`npm run docs:rules\`. Do not edit by hand.\n\n`;
out += `Tool version: \`${version}\` · detectors: **${ALL_RULES.length}**\n\n`;
out +=
  `| Severity | Count |\n| --- | --- |\n` +
  Object.entries(bySeverity)
    .filter(([, n]) => n > 0)
    .map(([s, n]) => `| ${s} | ${n} |`)
    .join("\n") +
  "\n\n";

out += "## Packs\n\n";
for (const [pack, rules] of Object.entries(RULE_PACKS)) {
  out += `### ${heading(pack)} — ${rules.length} detectors\n\n`;
  out += "| Rule ID | Severity | Confidence | Detects | Reference |\n";
  out += "| --- | --- | --- | --- | --- |\n";
  for (const r of rules) {
    out +=
      `| \`${r.id}\` | ${r.severity} | ${r.confidence} | ${r.title} | ` +
      `[docs](${r.referenceUrl}) |\n`;
  }
  out += "\n";
  for (const r of rules) {
    out += `#### \`${r.id}\` — ${r.title}\n\n`;
    out += `**Severity:** ${r.severity} · **Confidence:** ${r.confidence}\n\n`;
    out += `${r.description}\n\n`;
    out += `**Remediation:** ${r.remediation}\n\n`;
    out += `**Suppress:** add \`secretguard:ignore ${r.id} <reason>\` on the line,\n`;
    out += `or run \`secretguard baseline\` to accept it for the whole repository.\n\n`;
  }
}

fs.mkdirSync("docs", { recursive: true });
fs.writeFileSync(path.join("docs", "RULES.md"), out, "utf8");
console.log(
  `docs/RULES.md written: ${ALL_RULES.length} detectors across ${Object.keys(RULE_PACKS).length} packs`
);
