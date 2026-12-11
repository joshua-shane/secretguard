/**
 * Config file support: --config <file>, or auto-loaded
 * .secretguard.json / secretguard.config.json from the scan root.
 */
import { promises as fs } from "node:fs";
import * as path from "node:path";
import type { Severity } from "./types.js";

export interface Config {
  failOn?: Severity;
  ignore?: string[];
  onlyRules?: string[];
  excludeRules?: string[];
  maxFileSize?: number;
  baseline?: string;
  format?: "table" | "json" | "sarif" | "annotations";
}

const SEVERITIES = new Set(["critical", "high", "medium", "low", "info"]);
const FORMATS = new Set(["table", "json", "sarif", "annotations"]);

export async function loadConfig(
  explicitPath: string | undefined,
  baseDir: string
): Promise<Config> {
  const candidates = explicitPath
    ? [explicitPath]
    : [
        path.join(baseDir, ".secretguard.json"),
        path.join(baseDir, "secretguard.config.json"),
      ];
  for (const c of candidates) {
    try {
      const raw = await fs.readFile(c, "utf8");
      const parsed = JSON.parse(raw) as Config;
      validateConfig(parsed, c);
      return parsed;
    } catch (err: unknown) {
      const e = err as NodeJS.ErrnoException;
      if (e.code === "ENOENT" && !explicitPath) continue;
      throw new Error(
        `Bad config ${c}: ${err instanceof Error ? err.message : String(err)}`
      );
    }
  }
  return {};
}

export function validateConfig(cfg: Config, where: string): void {
  if (cfg.failOn !== undefined && !SEVERITIES.has(cfg.failOn)) {
    throw new Error(`${where}: failOn must be one of critical|high|medium|low|info`);
  }
  if (cfg.format !== undefined && !FORMATS.has(cfg.format)) {
    // Without this, an unknown format silently produced table output, so a
    // configuration intended for SARIF upload would emit human text instead.
    throw new Error(
      `${where}: format must be one of table|json|sarif|annotations, got "${cfg.format}"`
    );
  }
  if (cfg.maxFileSize !== undefined && cfg.maxFileSize <= 0) {
    throw new Error(`${where}: maxFileSize must be positive`);
  }
  for (const key of ["ignore", "onlyRules", "excludeRules"] as const) {
    const v = cfg[key];
    if (v !== undefined && !Array.isArray(v)) {
      throw new Error(`${where}: ${key} must be an array of strings`);
    }
  }
}
