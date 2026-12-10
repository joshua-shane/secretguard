/**
 * Working-tree walker. Skips .git, binary files, oversize files, and
 * directories that cannot contain matches.
 */
import { promises as fs } from "node:fs";
import * as path from "node:path";
import type { GlobMatcher } from "./glob.js";

export const DEFAULT_SKIP_DIRS = new Set([
  ".git",
  "node_modules",
  ".cache",
  "dist",
  "build",
  "coverage",
  "__pycache__",
]);

export interface WalkOptions {
  baseDir: string;
  maxFileSize: number;
  ignore: GlobMatcher;
}

export interface WalkedFile {
  /** Absolute path. */
  abs: string;
  /** Repo-relative posix path. */
  rel: string;
}

export function isBinaryHead(buf: Buffer): boolean {
  const n = Math.min(buf.length, 8000);
  for (let i = 0; i < n; i++) {
    if (buf[i] === 0x00) return true;
  }
  return false;
}

/** Default vendor/test exclusions applied to every scan (see README). */
export const DEFAULT_EXCLUDE_PATTERNS = [
  "**/vendor/**",
  "**/node_modules/**",
  "**/__tests__/**",
  "**/testdata/**",
  "*.min.js",
  "*.bundle.js",
];

/**
 * True when the *relative posix path* is excluded as vendor/test material.
 * Deliberately narrow: leaking a secret in a test fixture is still often a
 * real leak (copy-paste habit), so only obvious generated/vendored trees are
 * excluded by default.
 */
export function isExcludedPath(rel: string): boolean {
  if (/(^|\/)vendor\//.test(rel)) return true;
  if (/(^|\/)node_modules\//.test(rel)) return true;
  if (/(^|\/)__tests__\//.test(rel)) return true;
  if (/(^|\/)testdata\//.test(rel)) return true;
  if (/\.(min|bundle)\.js$/.test(rel)) return true;
  return false;
}

export async function* walkFiles(
  root: string,
  opts: WalkOptions
): AsyncGenerator<WalkedFile> {
  const stack: string[] = [root];
  while (stack.length > 0) {
    const dir = stack.pop()!;
    let entries: import("node:fs").Dirent[];
    try {
      entries = await fs.readdir(dir, { withFileTypes: true });
    } catch {
      continue; // unreadable dirs are skipped silently
    }
    for (const ent of entries) {
      const abs = path.join(dir, ent.name);
      const rel = toRel(abs, opts.baseDir);
      if (ent.isDirectory()) {
        if (DEFAULT_SKIP_DIRS.has(ent.name)) continue;
        if (opts.ignore.matches(rel) || !opts.ignore.mayContain(rel)) continue;
        if (isExcludedPath(rel)) continue;
        stack.push(abs);
      } else if (ent.isFile()) {
        if (opts.ignore.matches(rel)) continue;
        if (isExcludedPath(rel)) continue;
        let st: import("node:fs").Stats;
        try {
          st = await fs.stat(abs);
        } catch {
          continue;
        }
        if (st.size > opts.maxFileSize || st.size === 0) continue;
        yield { abs, rel };
      }
      // symlinks/fifos skipped — never follow out of the tree
    }
  }
}

export function toRel(abs: string, baseDir: string): string {
  const r = path.relative(baseDir, abs);
  return r.split(path.sep).join("/");
}
