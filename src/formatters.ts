/**
 * Output formatters: table (human), json (stable schema), sarif 2.1.0.
 * Table output NEVER truncates the rule id — column width adapts.
 */
import type { Finding, ScanResult, Severity } from "./types.js";
import { SEVERITY_ORDER } from "./types.js";
import { redact, clamp } from "./redact.js";
import { version } from "./version.js";

export interface FormatOptions {
  color: boolean;
  quiet: boolean;
}

const ANSI: Record<string, string> = {
  reset: "\u001b[0m",
  dim: "\u001b[2m",
  bold: "\u001b[1m",
  red: "\u001b[31m",
  yellow: "\u001b[33m",
  cyan: "\u001b[36m",
  gray: "\u001b[90m",
};

function sevColor(s: Severity, color: boolean): string {
  if (!color) return s;
  const c =
    s === "critical" || s === "high"
      ? ANSI.red
      : s === "medium"
        ? ANSI.yellow
        : ANSI.gray;
  return `${c}${s}${ANSI.reset}`;
}

export function formatTable(result: ScanResult, opts: FormatOptions): string {
  const { findings } = result;
  if (findings.length === 0) {
    return `No findings at or above the configured threshold. (${result.filesScanned} files scanned)`;
  }
  const idWidth = Math.max(2, ...findings.map((f) => f.id.length));
  const fileWidth = Math.min(
    48,
    Math.max(4, ...findings.map((f) => `${f.file}:${f.line}`.length))
  );
  const sevWidth = Math.max(...findings.map((f) => f.severity.length));
  const rows: string[] = [];
  rows.push(
    [
      pad("SEVERITY", sevWidth),
      pad("RULE", idWidth),
      pad("LOCATION", fileWidth),
      "MATCH",
    ].join("  ")
  );
  rows.push("─".repeat(sevWidth + idWidth + fileWidth + 47));
  for (const f of findings) {
    rows.push(
      [
        pad(sevColor(f.severity, opts.color), sevWidth + (opts.color ? sevColorLen(f.severity) : 0)),
        pad(f.id, idWidth),
        pad(clamp(`${f.file}:${f.line}`, fileWidth), fileWidth),
        redactSnippetCell(f),
      ].join("  ")
    );
  }
  if (!opts.quiet) {
    rows.push("");
    rows.push(
      `${findings.length} finding(s) · ${result.filesScanned} files scanned · ${result.suppressed} suppressed by baseline/ignore` +
      // An expired baseline must be visible: otherwise the operator sees a
      // shrinking suppressed count with no explanation of why entries stopped
      // applying.
      (result.expiredBaseline > 0
        ? ` · ${result.expiredBaseline} baseline entry(ies) EXPIRED and no longer suppress`
        : "")
    );
  }
  return rows.join("\n");
}

function redactSnippetCell(f: Finding): string {
  // Snippets are pre-redacted; defensive re-scrub of long tokens anyway.
  return clamp(f.snippet.length <= 12 ? redact(f.snippet) : f.snippet, 60);
}

function sevColorLen(s: Severity): number {
  return s === "critical" || s === "high" || s === "medium" || s === "low" || s === "info"
    ? 9
    : 0;
}

function pad(s: string, n: number): string {
  return s.length >= n ? s : s + " ".repeat(n - s.length);
}

export function formatJson(result: ScanResult): string {
  return JSON.stringify(
    {
      tool: "secretguard",
      version,
      summary: {
        findings: result.findings.length,
        suppressed: result.suppressed,
        expiredBaseline: result.expiredBaseline,
        filesScanned: result.filesScanned,
        filesSkipped: result.filesSkipped,
      },
      // Snippets are already redacted at match time in engine.scanContent.
      findings: result.findings.map((f) => ({ ...f })),
    },
    null,
    2
  ) + "\n";
}

/**
 * GitHub Actions workflow commands (`::level ...::message`).
 *
 * Annotations give inline PR feedback without the `security-events: write`
 * permission that SARIF upload requires, which matters on forks and on
 * repositories where code scanning is not enabled.
 *
 * Escaping is the substantive part of this format: an unescaped comma or colon
 * inside a property value is parsed as a property separator, silently truncating
 * or corrupting the annotation rather than failing loudly. Per the workflow
 * commands grammar, parameters escape `%`, CR, LF, `:` and `,`, while the
 * message escapes only `%`, CR and LF.
 */
const ANNOTATION_LEVEL: Record<Severity, "error" | "warning" | "notice"> = {
  critical: "error",
  high: "error",
  medium: "warning",
  low: "notice",
  info: "notice",
};

/** Escape a `key=value` parameter per the workflow-command grammar. */
export function escapeWorkflowProperty(value: string): string {
  return value
    .replace(/%/g, "%25")
    .replace(/\r/g, "%0D")
    .replace(/\n/g, "%0A")
    .replace(/:/g, "%3A")
    .replace(/,/g, "%2C");
}

/** Escape the message body, where `:` and `,` are not separators. */
export function escapeWorkflowMessage(value: string): string {
  return value
    .replace(/%/g, "%25")
    .replace(/\r/g, "%0D")
    .replace(/\n/g, "%0A");
}

export function formatAnnotations(result: ScanResult): string {
  return (
    result.findings
      .map((f) => {
        const level = ANNOTATION_LEVEL[f.severity];
        const params = [
          `file=${escapeWorkflowProperty(f.file)}`,
          `line=${f.line}`,
          `title=${escapeWorkflowProperty(`${f.id} (${f.severity})`)}`,
        ].join(",");
        const message = escapeWorkflowMessage(
          `${f.title} — ${f.description} Fix: ${f.remediation}`
        );
        return `::${level} ${params}::${message}`;
      })
      // Empty output is correct when nothing matched; Actions ignores it.
      .join("\n") + (result.findings.length ? "\n" : "")
  );
}

const SARIF_LEVEL: Record<Severity, "error" | "warning" | "note"> = {
  critical: "error",
  high: "error",
  medium: "warning",
  low: "note",
  info: "note",
};

const SECURITY_SEVERITY: Record<Severity, string> = {
  critical: "10.0",
  high: "8.0",
  medium: "5.0",
  low: "3.0",
  info: "1.0",
};

/**
 * SARIF 2.1.0 for GitHub code scanning. Rule metadata is emitted once per
 * run; results reference ruleId + partialFingerprint (baseline-compatible).
 */
export function toSarif(result: ScanResult, toolVersion = version): object {
  const rulesUsed = new Map<string, Finding>();
  for (const f of result.findings) {
    if (!rulesUsed.has(f.id)) rulesUsed.set(f.id, f);
  }
  const rules = [...rulesUsed.values()].map((f) => ({
    id: f.id,
    name: f.id.replace(/-([a-z])/g, (_m, c: string) => c.toUpperCase()),
    shortDescription: { text: f.title },
    fullDescription: { text: f.description },
    help: {
      text: `Remediation: ${f.remediation}`,
      markdown: `**Remediation:** ${f.remediation}`,
    },
    defaultConfiguration: { level: SARIF_LEVEL[f.severity] },
    properties: {
      "security-severity": SECURITY_SEVERITY[f.severity],
      tags: ["security", "secrets"],
    },
  }));
  const results = result.findings.map((f) => ({
    ruleId: f.id,
    ruleIndex: [...rulesUsed.keys()].indexOf(f.id),
    level: SARIF_LEVEL[f.severity],
    message: { text: `${f.title} — ${f.description}` },
    locations: [
      {
        physicalLocation: {
          artifactLocation: { uri: f.file, uriBaseId: "%SRCROOT%" },
          region: { startLine: f.line, startColumn: f.column ?? 1 },
        },
      },
    ],
    partialFingerprints: f.fingerprint
      ? { "secretguard/v1": f.fingerprint }
      : undefined,
    properties: {
      "secretguard": { severity: f.severity, confidence: f.confidence },
    },
  }));
  return {
    $schema: "https://json.schemastore.org/sarif-2.1.0.json",
    version: "2.1.0",
    runs: [
      {
        tool: {
          driver: {
            name: "secretguard",
            informationUri: "https://github.com/joshua-shane/secretguard",
            version: toolVersion,
            rules,
          },
        },
        results,
      },
    ],
  };
}

export function sortFindings(findings: Finding[]): Finding[] {
  return [...findings].sort(
    (a, b) =>
      SEVERITY_ORDER[b.severity] - SEVERITY_ORDER[a.severity] ||
      a.file.localeCompare(b.file) ||
      a.line - b.line
  );
}

void sortFindings;
