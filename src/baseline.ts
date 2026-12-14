/**
 * Baseline file handling: .secretguard.baseline.json
 * Contains only fingerprints + metadata, never secret material.
 */
import { promises as fs } from "node:fs";
import * as path from "node:path";
import type { BaselineFile, Finding } from "./types.js";

export const BASELINE_FILE_NAME = ".secretguard.baseline.json";

export async function loadBaseline(
  file: string
): Promise<BaselineFile | null> {
  try {
    const raw = await fs.readFile(file, "utf8");
    const parsed = JSON.parse(raw) as BaselineFile;
    if (parsed.version !== 1 || !Array.isArray(parsed.entries)) {
      throw new Error(`Invalid baseline schema in ${file}`);
    }
    return parsed;
  } catch (err: unknown) {
    const e = err as NodeJS.ErrnoException;
    if (e.code === "ENOENT") return null;
    throw err;
  }
}

export function buildBaseline(
  findings: Finding[],
  opts: { expiresDays?: number; reason?: string; now?: Date } = {}
): BaselineFile {
  const now = opts.now ?? new Date();
  let expires: string | undefined;
  if (opts.expiresDays !== undefined) {
    if (!Number.isInteger(opts.expiresDays) || opts.expiresDays <= 0) {
      throw new Error("expiresDays must be a positive integer");
    }
    const d = new Date(now.getTime() + opts.expiresDays * 86400000);
    expires = d.toISOString().slice(0, 10);
  }
  return {
    version: 1,
    entries: findings
      .filter((f) => f.fingerprint)
      .map((f) => ({
        fingerprint: f.fingerprint!,
        id: f.id,
        file: f.file,
        reason: opts.reason ?? "accepted via `secretguard baseline`",
        addedAt: now.toISOString().slice(0, 10),
        ...(expires ? { expires } : {}),
      }))
      .sort((a, b) =>
        `${a.file}:${a.id}`.localeCompare(`${b.file}:${b.id}`)
      ),
  };
}

/**
 * Write (merging into) the baseline file.
 *
 * Merging is not a convenience: `scan` returns findings that are NOT already
 * baselined, so overwriting the file with those results deletes every previously
 * accepted entry. Running `secretguard baseline` twice therefore produced an
 * empty baseline and silently re-exposed nothing — the guard appeared to work
 * while having forgotten everything. Existing entries are preserved by
 * fingerprint, keeping their original reason, addedAt and expiry.
 */
export async function writeBaseline(
  baseDir: string,
  findings: Finding[],
  opts: { expiresDays?: number; reason?: string; now?: Date; file?: string } = {}
): Promise<string> {
  const target = opts.file ?? path.join(baseDir, BASELINE_FILE_NAME);
  const existing = (await loadBaseline(target)) ?? { version: 1 as const, entries: [] };
  const fresh = buildBaseline(findings, opts);
  const byFingerprint = new Map<string, BaselineFile["entries"][number]>();
  for (const e of existing.entries) byFingerprint.set(e.fingerprint, e);
  for (const e of fresh.entries) {
    if (!byFingerprint.has(e.fingerprint)) byFingerprint.set(e.fingerprint, e);
  }
  const merged: BaselineFile = {
    version: 1,
    entries: [...byFingerprint.values()].sort((a, b) =>
      `${a.file}:${a.id}`.localeCompare(`${b.file}:${b.id}`)
    ),
  };
  // An explicit --baseline may name a directory that a fresh clone does not have
  // yet; creating it beats crashing with a bare ENOENT.
  await fs.mkdir(path.dirname(target), { recursive: true });
  await fs.writeFile(target, JSON.stringify(merged, null, 2) + "\n", "utf8");
  return target;
}
