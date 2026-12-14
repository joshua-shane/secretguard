#!/usr/bin/env node
/**
 * secretguard CLI.
 * Exit codes: 0 = clean, 1 = findings at/above --fail-on, 2 = usage/internal.
 */
import * as path from "node:path";
import { promises as fs } from "node:fs";
import { spawnSync } from "node:child_process";
import type { Severity } from "./types.js";
import { SEVERITY_ORDER } from "./types.js";
import { scan } from "./engine.js";
import { ALL_RULES } from "./rules/index.js";
import { scanDiffText, readStagedDiff, readStdinSync } from "./diff.js";
import { scanHistory } from "./history.js";
import { installHooks, findGitDir } from "./hooks.js";
import { writeBaseline, loadBaseline, BASELINE_FILE_NAME } from "./baseline.js";
import { loadConfig, type Config } from "./config.js";
import { formatTable, formatJson, toSarif, formatAnnotations } from "./formatters.js";
import { version } from "./version.js";

const USAGE = `secretguard ${version} — find secrets before they ship

Usage:
  secretguard scan [path...]        Scan a working tree (default: .)
  secretguard scan-diff [--stdin]   Scan staged changes (or a unified diff on stdin)
  secretguard scan-history          Scan git history (bounded: --since, --max-blobs)
  secretguard install-hook          Write .git/hooks/pre-commit (+ .ps1) running scan-diff
  secretguard baseline [path...]    Write .secretguard.baseline.json from current findings

Global flags:
  --help, -h            This text
  --version             Print version
  --json                Shorthand for --format json
  --format <f>          table | json | sarif | annotations  (default table)
  --fail-on <severity>  critical|high|medium|low|info  (default: high)
  --config <file>       JSON config (default: .secretguard.json if present)
  --ignore <glob>       Extra ignore glob (repeatable)
  --only-rule <id>      Run only this rule (repeatable)
  --exclude-rule <id>   Skip this rule (repeatable)
  --quiet, -q           No summary line / progress
  --no-color            Disable ANSI colors
  --max-file-size <b>   Skip files larger than N bytes (default 1048576)
  --since <date>        scan-history: only commits after this date (git --since)
  --max-blobs <n>       scan-history: hard cap on blobs read (default 50000)
  --stdin               scan-diff: read the unified diff from stdin
  --baseline <file>     Override baseline file location
  --expires-days <n>    baseline: entries stop suppressing after n days
  --reason <text>       baseline: why these findings are accepted
  --output <file>       Write formatted output to a file instead of stdout

Exit codes: 0 clean · 1 findings at/above threshold · 2 usage/internal error
`;

interface CliArgs {
  command: string;
  paths: string[];
  format: "table" | "json" | "sarif" | "annotations";
  failOn: Severity;
  config?: string;
  ignore: string[];
  onlyRules: string[];
  excludeRules: string[];
  quiet: boolean;
  color: boolean;
  maxFileSize: number;
  /** Days until newly written baseline entries expire (baseline command). */
  expiresDays?: number;
  /** Reason recorded against newly written baseline entries. */
  reason?: string;
  since?: string;
  maxBlobs: number;
  stdin: boolean;
  baselineFile?: string;
  output?: string;
  help: boolean;
  printVersion: boolean;
}

const VALID_SEVERITIES = new Set(Object.keys(SEVERITY_ORDER));

export function parseArgs(argv: string[]): CliArgs {
  const args: CliArgs = {
    command: "scan",
    paths: [],
    format: "table",
    failOn: "high",
    ignore: [],
    onlyRules: [],
    excludeRules: [],
    quiet: false,
    color: true,
    maxFileSize: 1024 * 1024,
    maxBlobs: 50000,
    stdin: false,
    help: false,
    printVersion: false,
  };
  const commands = new Set([
    "scan",
    "scan-diff",
    "scan-history",
    "install-hook",
    "baseline",
  ]);
  let first = true;
  const take = (i: number, name: string): string => {
    const v = argv[i + 1];
    if (v === undefined) throw new UsageError(`--${name} requires a value`);
    return v;
  };
  for (let i = 0; i < argv.length; i++) {
    const a = argv[i];
    if (first && commands.has(a)) {
      args.command = a;
      first = false;
      continue;
    }
    first = false;
    switch (a) {
      case "--help":
      case "-h":
        args.help = true;
        break;
      case "--version":
        args.printVersion = true;
        break;
      case "--json":
        args.format = "json";
        break;
      case "--format": {
        const v = take(i, "format");
        if (v !== "table" && v !== "json" && v !== "sarif" && v !== "annotations") {
          throw new UsageError(`--format must be table|json|sarif|annotations, got "${v}"`);
        }
        args.format = v;
        i++;
        break;
      }
      case "--fail-on": {
        const v = take(i, "fail-on") as Severity;
        if (!VALID_SEVERITIES.has(v)) {
          throw new UsageError(`--fail-on must be critical|high|medium|low|info, got "${v}"`);
        }
        args.failOn = v;
        i++;
        break;
      }
      case "--config":
        args.config = take(i, "config");
        i++;
        break;
      case "--ignore":
        args.ignore.push(take(i, "ignore"));
        i++;
        break;
      case "--only-rule":
        args.onlyRules.push(take(i, "only-rule"));
        i++;
        break;
      case "--exclude-rule":
        args.excludeRules.push(take(i, "exclude-rule"));
        i++;
        break;
      case "--quiet":
      case "-q":
        args.quiet = true;
        break;
      case "--no-color":
        args.color = false;
        break;
      case "--max-file-size":
        args.maxFileSize = Number(take(i, "max-file-size"));
        if (!Number.isFinite(args.maxFileSize) || args.maxFileSize <= 0) {
          throw new UsageError("--max-file-size must be a positive byte count");
        }
        i++;
        break;
      case "--expires-days": {
        const v = Number(take(i, "expires-days"));
        if (!Number.isInteger(v) || v <= 0) {
          throw new UsageError("--expires-days must be a positive whole number of days");
        }
        args.expiresDays = v;
        i++;
        break;
      }
      case "--reason":
        args.reason = take(i, "reason");
        if (!args.reason || args.reason.trim().length === 0) {
          throw new UsageError("--reason must not be empty");
        }
        i++;
        break;
      case "--since":
        args.since = take(i, "since");
        i++;
        break;
      case "--max-blobs":
        args.maxBlobs = Number(take(i, "max-blobs"));
        if (!Number.isFinite(args.maxBlobs) || args.maxBlobs <= 0) {
          throw new UsageError("--max-blobs must be positive");
        }
        i++;
        break;
      case "--stdin":
        args.stdin = true;
        break;
      case "--baseline":
        args.baselineFile = take(i, "baseline");
        i++;
        break;
      case "--output":
        args.output = take(i, "output");
        i++;
        break;
      default:
        if (a.startsWith("--")) throw new UsageError(`Unknown flag: ${a}`);
        args.paths.push(a);
    }
  }
  return args;
}

export class UsageError extends Error {}

function mergeConfig(args: CliArgs, cfg: Config): CliArgs {
  return {
    ...args,
    failOn: args.failOn === "high" && cfg.failOn ? cfg.failOn : args.failOn,
    ignore: [...args.ignore, ...(cfg.ignore ?? [])],
    onlyRules: args.onlyRules.length ? args.onlyRules : cfg.onlyRules ?? [],
    excludeRules: args.excludeRules.length
      ? args.excludeRules
      : cfg.excludeRules ?? [],
    maxFileSize:
      args.maxFileSize === 1024 * 1024 && cfg.maxFileSize
        ? cfg.maxFileSize
        : args.maxFileSize,
    format: args.format === "table" && cfg.format ? cfg.format : args.format,
    baselineFile: args.baselineFile ?? cfg.baseline,
  };
}

async function resolveBaseDir(p: string): Promise<string> {
  return path.resolve(p);
}

function repoRel(baseDir: string, abs: string): string {
  return path.relative(baseDir, abs).split(path.sep).join("/");
}

export async function main(argv: string[]): Promise<number> {
  let args: CliArgs;
  try {
    args = parseArgs(argv);
  } catch (err) {
    if (err instanceof UsageError) {
      process.stderr.write(`error: ${err.message}\n\n${USAGE}`);
      return 2;
    }
    throw err;
  }
  if (args.help) {
    process.stdout.write(USAGE);
    return 0;
  }
  if (args.printVersion) {
    process.stdout.write(`secretguard ${version}\n`);
    return 0;
  }

  try {
    return await run(args);
  } catch (err) {
    process.stderr.write(`secretguard: ${err instanceof Error ? err.message : String(err)}\n`);
    return 2;
  }
}

async function run(args: CliArgs): Promise<number> {
  const baseDir = await resolveBaseDir(args.paths[0] ?? ".");
  const cfg = await loadConfig(args.config, baseDir);
  args = mergeConfig(args, cfg);
  const scanPaths =
    args.paths.length > 0 ? args.paths.map((p) => path.resolve(p)) : [baseDir];

  let emit: (text: string) => void = (t) => process.stdout.write(t + "\n");
  let outBuf = "";
  const sink = (t: string): void => {
    outBuf += t + "\n";
  };

  if (args.command === "install-hook") {
    const gitDir = await findGitDir(baseDir);
    if (!gitDir) {
      process.stderr.write(
        "secretguard: no .git directory found from " + baseDir + "\n"
      );
      return 2;
    }
    const res = await installHooks(gitDir);
    emit(
      `Installed ${repoRel(baseDir, res.shPath)} and ${repoRel(baseDir, res.psPath)}` +
        (res.backedUp ? " (existing hook backed up to pre-commit.secretguard-local.bak)" : "")
    );
    return 0;
  }

  let result;
  if (args.command === "scan" || args.command === "baseline") {
    const baselineOverride =
      args.command === "baseline" ? null : undefined;
    // Resolved against the invocation directory, like --output, so the same
    // relative path means the same file to both commands.
    const baselineFile = args.baselineFile
      ? path.resolve(process.cwd(), args.baselineFile)
      : undefined;
    result = await scan({
      roots: scanPaths,
      baseDir,
      failOn: args.failOn,
      extraIgnores: args.ignore,
      onlyRules: args.onlyRules,
      excludeRules: args.excludeRules,
      maxFileSize: args.maxFileSize,
      baseline: baselineOverride ?? undefined,
      baselineFile,
    });
    if (args.command === "baseline") {
      const target = await writeBaseline(baseDir, result.findings, {
        expiresDays: args.expiresDays,
        reason: args.reason,
        file: baselineFile,
      });
      // Report the resolved path, not a name relative to the scan target: the
      // old message claimed ".secretguard.baseline.json" while writing into the
      // scanned directory, which sent people looking in the wrong place.
      const shown = path.relative(process.cwd(), target) || target;
      const existing = await loadBaseline(target);
      emit(
        `Baseline now holds ${existing?.entries.length ?? 0} fingerprint(s) ` +
          `(+${result.findings.length} new) in ${shown}` +
          (args.expiresDays ? ` · expires after ${args.expiresDays} day(s)` : " · never expires")
      );
      return 0;
    }
  } else if (args.command === "scan-diff") {
    const diff = args.stdin
      ? readStdinSync()
      : (readStagedDiff(baseDir) ?? "");
    if (!args.stdin && !diff) {
      emit("No staged changes.");
      return 0;
    }
    const rules = filterRules(args);
    const ds = await scanDiffText(diff, baseDir, rules);
    result = {
      findings: ds.findings,
      suppressed: 0,
      expiredBaseline: 0,
      filesScanned: ds.files,
      filesSkipped: 0,
    };
  } else if (args.command === "scan-history") {
    const findings = await scanHistory({
      cwd: baseDir,
      since: args.since,
      maxBlobs: args.maxBlobs,
      maxFileSize: args.maxFileSize,
      rules: filterRules(args),
      onProgress: args.quiet
        ? undefined
        : (n, f) => {
            process.stderr.write(`\rscanned ${n} blobs, ${f} findings   `);
          },
    });
    if (!args.quiet) process.stderr.write("\n");
    result = {
      findings,
      suppressed: 0,
      expiredBaseline: 0,
      filesScanned: 0,
      filesSkipped: 0,
    };
  } else {
    process.stderr.write(`Unknown command: ${args.command}\n\n${USAGE}`);
    return 2;
  }

  const threshold = SEVERITY_ORDER[args.failOn];
  const blocking = result.findings.filter(
    (f) => SEVERITY_ORDER[f.severity] >= threshold
  );

  if (args.output) {
    emit = (t: string): void => {
      outBuf += t + "\n";
    };
  }

  if (args.format === "json") {
    emit(formatJson(result).trimEnd());
  } else if (args.format === "sarif") {
    emit(JSON.stringify(toSarif(result), null, 2));
  } else if (args.format === "annotations") {
    const ann = formatAnnotations(result).trimEnd();
    if (ann) emit(ann);
  } else {
    const table = formatTable(result, { color: args.color, quiet: args.quiet });
    emit(table);
  }

  if (args.output) {
    await fs.writeFile(args.output, outBuf, "utf8");
  }

  return blocking.length > 0 ? 1 : 0;
}

function filterRules(args: CliArgs): import("./types.js").Rule[] | undefined {
  if (!args.onlyRules.length && !args.excludeRules.length) return undefined;
  return ALL_RULES.filter(
    (r) =>
      (args.onlyRules.length === 0 || args.onlyRules.includes(r.id)) &&
      !args.excludeRules.includes(r.id)
  );
}

const invokedDirectly =
  process.argv[1] !== undefined &&
  path.basename(process.argv[1]).replace(/\.(js|ts|cjs|mjs)$/, "") === "cli";

if (invokedDirectly) {
  main(process.argv.slice(2))
    .then((code) => process.exit(code))
    .catch((err) => {
      process.stderr.write(`secretguard: fatal: ${String(err)}\n`);
      process.exit(2);
    });
}
