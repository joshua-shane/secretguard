/**
 * Scan engine: runs rules over file content, applies false-positive gates
 * (placeholder denylist, comment lines, env references), inline-ignore
 * directives, per-file dedup, and fingerprints.
 */
import { promises as fs } from "node:fs";
import * as path from "node:path";
import type { Finding, Rule, ScanOptions, ScanResult } from "./types.js";
import { ALL_RULES } from "./rules/index.js";
import { redact, redactSnippet, fingerprint } from "./redact.js";
import { isFalsePositiveValue } from "./entropy.js";
import { compileGlobs } from "./glob.js";
import { DEFAULT_EXCLUDE_PATTERNS, walkFiles, isBinaryHead, toRel } from "./walk.js";
import { collectIgnoreDirectives, isInlineIgnored } from "./suppress.js";
import { loadBaseline, BASELINE_FILE_NAME } from "./baseline.js";
import { applyBaseline } from "./suppress.js";

export interface RawFinding extends Finding {
  /** Unredacted secret — memory only, never serialized to any output. */
  secret?: string;
}

const COMMENT_RE = /^\s*(\/\/|#|\*|\/\*|\*\/|-->|;|--)/;
export function isCommentLine(line: string): boolean {
  return COMMENT_RE.test(line);
}

function lineIndex(content: string, offset: number): { line: number; column: number } {
  let line = 1;
  let lastNL = -1;
  for (let i = 0; i < offset; i++) {
    if (content.charCodeAt(i) === 10) {
      line++;
      lastNL = i;
    }
  }
  return { line, column: offset - lastNL };
}

/**
 * RegexpMatchArray carries numbered captures as indices and named captures
 * under `.groups`. Rules historically reached for `groups[1]`, so expose both
 * keyed the same way; a validator must never silently see `undefined` just
 * because an author used a numbered group.
 */
function captureGroups(m: RegExpExecArray): Record<string, string> {
  const out: Record<string, string> = {};
  for (let i = 1; i < m.length; i++) out[String(i)] = m[i] ?? "";
  if (m.groups) {
    for (const [name, value] of Object.entries(m.groups)) out[name] = value ?? "";
  }
  return out;
}

/**
 * Scan one text file's content. Suppression via inline directives is applied
 * here (needs per-line context); baseline is applied by scan().
 */
export async function scanContent(
  rel: string,
  content: string,
  opts: { rules?: Rule[]; applyIgnores?: boolean } = {}
): Promise<RawFinding[]> {
  const rules = opts.rules ?? ALL_RULES;
  const applyIgnores = opts.applyIgnores ?? true;
  const lines = content.split(/\r?\n/);
  const directives = applyIgnores ? collectIgnoreDirectives(content) : [];
  const out: RawFinding[] = [];
  const seen = new Set<string>();

  for (const rule of rules) {
    if (
      rule.extensions &&
      rule.extensions.length > 0 &&
      !rule.extensions.includes(path.extname(rel).toLowerCase())
    ) {
      continue;
    }
    const re = new RegExp(rule.pattern.source, rule.pattern.flags);
    const consider = (
      m: RegExpExecArray,
      line: string,
      lineNo: number,
      col: number
    ): void => {
      const secret = m[rule.secretGroup ?? 1] ?? m[0];
      if (isFalsePositiveValue(secret, line)) return;
      if (rule.keyPattern && !rule.keyPattern.test(line)) return;
      if (rule.validate) {
        const ok = rule.validate({
          match: m[0],
          groups: captureGroups(m),
          line,
          lineNo,
          file: rel,
          content,
        });
        if (!ok) return;
      }
      if (isCommentLine(line) && rule.confidence === "low") return;
      if (applyIgnores && isInlineIgnored(directives, rule.id, lineNo)) return;
      const key = `${rule.id}\u0000${redact(secret)}`;
      if (seen.has(key)) return;
      seen.add(key);
      out.push({
        id: rule.id,
        title: rule.title,
        severity: rule.severity,
        confidence: rule.confidence,
        file: rel,
        line: lineNo,
        column: col,
        snippet: redactSnippet(line || m[0], secret),
        secret,
        description: rule.description,
        remediation: rule.remediation,
        referenceUrl: rule.referenceUrl,
      });
    };

    if (rule.multiline) {
      re.lastIndex = 0;
      let m: RegExpExecArray | null;
      while ((m = re.exec(content)) !== null) {
        const pos = lineIndex(content, m.index);
        consider(m, lines[pos.line - 1] ?? "", pos.line, pos.column);
        if (m.index === re.lastIndex) re.lastIndex++;
      }
      continue;
    }
    for (let i = 0; i < lines.length; i++) {
      const line = lines[i];
      if (line.length > 4096) continue; // generated blobs: skip line
      re.lastIndex = 0;
      let m: RegExpExecArray | null;
      while ((m = re.exec(line)) !== null) {
        consider(m, line, i + 1, m.index + 1);
        if (m.index === re.lastIndex) re.lastIndex++;
      }
    }
  }

  // One credential on one line is one finding, even when a specific detector
  // and the generic entropy rule both claim it. Reporting it twice teaches
  // people to distrust the whole output.
  const sevRank: Record<string, number> = { critical: 5, high: 4, medium: 3, low: 2, info: 1 };
  const byLocation = new Map<string, RawFinding>();
  for (const f of out) {
    const key = [f.line, f.column ?? 0, redact(f.secret ?? f.snippet)].join("|");
    const prev = byLocation.get(key);
    if (!prev || sevRank[f.severity] > sevRank[prev.severity]) byLocation.set(key, f);
  }
  const deduped = [...byLocation.values()].sort(
    (a, b) => a.line - b.line || (a.column ?? 0) - (b.column ?? 0)
  );

  for (const f of deduped) {
    f.fingerprint = await fingerprint(f.id, f.file, f.secret ?? f.snippet);
  }
  return deduped;
}

/** Strip in-memory secrets from findings before they reach output layers. */
export function sanitize<T extends RawFinding>(findings: T[]): Finding[] {
  return findings.map((f) => {
    const { secret: _secret, ...rest } = f;
    return rest;
  });
}

async function scanFile(
  abs: string,
  rel: string,
  rules: Rule[]
): Promise<RawFinding[] | null> {
  let buf: Buffer;
  try {
    buf = await fs.readFile(abs);
  } catch {
    return null;
  }
  if (isBinaryHead(buf)) return null;
  return scanContent(rel, buf.toString("utf8"), { rules });
}

/** Full working-tree scan honoring ScanOptions. */
export async function scan(opts: ScanOptions): Promise<ScanResult> {
  const ignore = compileGlobs([
    ...DEFAULT_EXCLUDE_PATTERNS,
    ...opts.extraIgnores,
    BASELINE_FILE_NAME,
  ]);
  let rules = ALL_RULES;
  if (opts.onlyRules && opts.onlyRules.length > 0) {
    rules = rules.filter((r) => opts.onlyRules!.includes(r.id));
  }
  if (opts.excludeRules && opts.excludeRules.length > 0) {
    rules = rules.filter((r) => !opts.excludeRules!.includes(r.id));
  }

  let baseline = opts.baseline;
  if (baseline === undefined) {
    const from =
      opts.baselineFile ?? path.join(opts.baseDir, BASELINE_FILE_NAME);
    baseline = (await loadBaseline(from)) ?? undefined;
  }

  const raw: RawFinding[] = [];
  let filesScanned = 0;
  let filesSkipped = 0;

  for (const root of opts.roots) {
    const st = await fs.stat(root).catch(() => null);
    if (!st) continue;
    if (st.isFile()) {
      const rel = toRel(root, opts.baseDir);
      const res = await scanFile(root, rel, rules);
      if (res) raw.push(...res);
      filesScanned++;
      continue;
    }
    for await (const file of walkFiles(root, {
      baseDir: opts.baseDir,
      maxFileSize: opts.maxFileSize,
      ignore,
    })) {
      try {
        const res = await scanFile(file.abs, file.rel, rules);
        if (res) raw.push(...res);
        filesScanned++;
      } catch {
        filesSkipped++;
      }
    }
  }

  const { kept, removed, expired } = applyBaseline(raw, baseline);
  const findings = sanitize(kept) as Finding[];
  findings.sort(
    (a, b) =>
      a.file.localeCompare(b.file) || a.line - b.line || a.id.localeCompare(b.id)
  );
  return {
    findings,
    suppressed: removed,
    expiredBaseline: expired,
    filesScanned,
    filesSkipped,
  };
}
