/**
 * Unified-diff scanner for `scan-diff`. Reads `git diff --cached -U0`
 * output (or any unified diff on stdin) and scans only ADDED lines, so
 * findings map to staged changes exactly.
 */
import { spawnSync } from "node:child_process";
import { readFileSync } from "node:fs";
import * as path from "node:path";
import type { Finding, Rule } from "./types.js";
import { scanContent, sanitize, type RawFinding } from "./engine.js";

export interface DiffScanResult {
  findings: Finding[];
  raw: RawFinding[];
  files: number;
}

interface HunkFile {
  rel: string;
  added: Map<number, string>; // newFileLine -> text
}

/** Parse unified diff text into per-file added lines with new-side numbers. */
export function parseUnifiedDiff(diff: string): HunkFile[] {
  const files: HunkFile[] = [];
  let current: HunkFile | null = null;
  let newLine = 0;

  for (const line of diff.split(/\r?\n/)) {
    if (line.startsWith("diff --git ")) {
      current = null;
      continue;
    }
    const plus = /^\+\+\+ (?:b\/)?(.+)$/.exec(line);
    if (plus) {
      const name = plus[1].trim();
      if (name === "/dev/null") {
        current = null;
      } else {
        current = { rel: name, added: new Map() };
        files.push(current);
      }
      continue;
    }
    const hunk = /^@@ -\d+(?:,\d+)? \+(\d+)(?:,\d+)? @@/.exec(line);
    if (hunk) {
      newLine = Number(hunk[1]);
      continue;
    }
    if (!current) continue;
    if (line.startsWith("+") && !line.startsWith("+++")) {
      current.added.set(newLine, line.slice(1));
      newLine++;
    } else if (line.startsWith("-") || line.startsWith("\\")) {
      // deletions and "\ No newline" don't consume new-side numbers
      continue;
    } else {
      newLine++; // context line
    }
  }
  return files;
}

/**
 * Reconstruct a pseudo-file from ONLY the added lines of one hunk file,
 * preserving line numbers so findings point at the staged content.
 */
function addedLinesToText(hf: HunkFile): string {
  if (hf.added.size === 0) return "";
  const max = Math.max(...hf.added.keys());
  const arr = new Array<string>(max).fill("");
  for (const [n, text] of hf.added) arr[n - 1] = text;
  return arr.join("\n");
}

export async function scanDiffText(
  diff: string,
  baseDir: string,
  rules?: Rule[]
): Promise<DiffScanResult> {
  const parsed = parseUnifiedDiff(diff);
  const raw: RawFinding[] = [];
  for (const hf of parsed) {
    const text = addedLinesToText(hf);
    if (!text) continue;
    const rel = path.relative(baseDir, path.resolve(baseDir, hf.rel)).split(path.sep).join("/");
    const findings = await scanContent(hf.rel || rel, text, { rules });
    // Keep secrets but re-map is already correct (line numbers preserved).
    raw.push(...findings);
  }
  return {
    findings: sanitize(raw),
    raw,
    files: parsed.length,
  };
}

/** Get staged diff via git; returns null when git/repo unavailable. */
export function readStagedDiff(cwd: string): string | null {
  const res = spawnSync(
    "git",
    ["diff", "--cached", "-U0", "--no-color", "--find-renames"],
    { cwd, encoding: "utf8", maxBuffer: 64 * 1024 * 1024, windowsHide: true }
  );
  if (res.status !== 0) return null;
  return res.stdout;
}

/** stdin content for piping a diff into scan-diff in CI. */
export function readStdinSync(): string {
  try {
    return readFileSync(0, "utf8");
  } catch {
    return "";
  }
}
