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

export function buildBaseline(findings: Finding[]): BaselineFile {
  return {
    version: 1,
    entries: findings
      .filter((f) => f.fingerprint)
      .map((f) => ({
        fingerprint: f.fingerprint!,
        id: f.id,
        file: f.file,
        reason: "accepted via `secretguard baseline`",
        addedAt: new Date().toISOString().slice(0, 10),
      }))
      .sort((a, b) =>
        `${a.file}:${a.id}`.localeCompare(`${b.file}:${b.id}`)
      ),
  };
}

export async function writeBaseline(
  baseDir: string,
  findings: Finding[]
): Promise<string> {
  const target = path.join(baseDir, BASELINE_FILE_NAME);
  const data = buildBaseline(findings);
  await fs.writeFile(target, JSON.stringify(data, null, 2) + "\n", "utf8");
  return target;
}
