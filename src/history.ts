/**
 * Git history scanner via `git rev-list --all` + `git cat-file --batch`.
 *
 * Bounded cost (documented in README):
 *  - only blob objects are requested (rev-list --objects filtered by
 *    cat-file --batch-check type),
 *  - blobs larger than maxFileSize are skipped without decompressing bodies
 *    beyond the batch protocol's chunk,
 *  - --since limits commit dates,
 *  - --max-blobs hard-caps work (default 50 000).
 */
import { spawn } from "node:child_process";
import type { Finding, Rule } from "./types.js";
import { scanContent, sanitize, type RawFinding } from "./engine.js";

export interface HistoryOptions {
  cwd: string;
  since?: string; // git --since date string
  maxBlobs: number;
  maxFileSize: number;
  rules?: Rule[];
  onProgress?: (scanned: number, found: number) => void;
}

function run(cmd: string, args: string[], cwd: string): Promise<string> {
  return new Promise((resolve, reject) => {
    const child = spawn(cmd, args, { cwd, windowsHide: true });
    let out = "";
    let err = "";
    child.stdout.on("data", (d: Buffer) => (out += d.toString("utf8")));
    child.stderr.on("data", (d: Buffer) => (err += d.toString("utf8")));
    child.on("error", reject);
    child.on("close", (code) =>
      code === 0 ? resolve(out) : reject(new Error(err || `${cmd} exited ${code}`))
    );
  });
}

export async function scanHistory(opts: HistoryOptions): Promise<Finding[]> {
  const revListArgs = ["rev-list", "--objects", "--all"];
  if (opts.since) revListArgs.push(`--since=${opts.since}`);
  const objects = await run("git", revListArgs, opts.cwd);

  // "<sha> <path>" lines; tree/commit lines have no path.
  const wanted = new Map<string, string>();
  for (const line of objects.split("\n")) {
    const sp = line.indexOf(" ");
    if (sp === -1) continue;
    const sha = line.slice(0, sp);
    const name = line.slice(sp + 1);
    if (/^[0-9a-f]{40}$/.test(sha) || /^[0-9a-f]{64}$/.test(sha)) {
      wanted.set(sha, name);
    }
  }

  // Filter to blobs + size bound using one batch-check call (stdin-driven).
  const shas = [...wanted.keys()];
  const sizes = await batchCheck(shas, opts.cwd);
  const keep = new Set<string>();
  for (const [sha, size] of sizes) {
    if (size >= 0 && size <= opts.maxFileSize) keep.add(sha);
  }

  const results: RawFinding[] = [];
  let scanned = 0;
  for (const sha of keep) {
    if (scanned >= opts.maxBlobs) break;
    const name = wanted.get(sha) ?? sha;
    let content: string;
    try {
      content = await run("git", ["cat-file", "blob", sha], opts.cwd);
    } catch {
      continue;
    }
    scanned++;
    if (content.includes("\u0000")) continue; // binary
    const findings = await scanContent(`history:${name}`, content, {
      rules: opts.rules,
      applyIgnores: false,
    });
    if (findings.length > 0) {
      for (const f of findings) f.title = `${f.title} (in git history)`;
      results.push(...findings);
    }
    opts.onProgress?.(scanned, results.length);
  }
  return sanitize(results);
}

function batchCheck(
  shas: string[],
  cwd: string
): Promise<Map<string, number>> {
  return new Promise((resolve) => {
    const child = spawn(
      "git",
      ["cat-file", "--batch-check=%(objectname) %(objecttype) %(objectsize)"],
      { cwd, windowsHide: true }
    );
    const out = new Map<string, number>();
    let buf = "";
    child.stdout.on("data", (d: Buffer) => {
      buf += d.toString("utf8");
      let nl: number;
      while ((nl = buf.indexOf("\n")) !== -1) {
        const line = buf.slice(0, nl);
        buf = buf.slice(nl + 1);
        const [sha, type, size] = line.split(" ");
        if (type === "blob") out.set(sha, Number(size));
      }
    });
    child.on("error", () => resolve(out));
    child.on("close", () => resolve(out));
    child.stdin.write(shas.join("\n") + "\n");
    child.stdin.end();
  });
}
