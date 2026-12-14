/**
 * Baseline expiry and merge behaviour.
 *
 * Two defects motivated this file:
 *  1. baseline entries never expired, so an "accepted, rotating" credential was
 *     hidden permanently by default;
 *  2. `baseline` wrote only the findings the current scan returned, and scan
 *     excludes already-baselined items — so running the command twice replaced a
 *     41-entry baseline with an empty one. Silent destruction of the operator's
 *     accepted-findings file.
 */
import { test } from "node:test";
import assert from "node:assert/strict";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { spawnSync } from "node:child_process";
import { applyBaseline } from "../dist/suppress.js";
import { buildBaseline, loadBaseline, writeBaseline, BASELINE_FILE_NAME } from "../dist/baseline.js";
import { scan } from "../dist/engine.js";
import { secrets } from "../scripts/fixture-values.mjs";

const CLI = path.resolve("dist/cli.js");
const tmps = [];
function tmp() {
  const d = fs.mkdtempSync(path.join(os.tmpdir(), "sg-expiry-"));
  tmps.push(d);
  return d;
}
process.on("exit", () => tmps.forEach((d) => fs.rmSync(d, { recursive: true, force: true })));

const finding = (fp) => ({
  id: "github-token",
  title: "t",
  severity: "critical",
  confidence: "high",
  file: "a.js",
  line: 1,
  snippet: "ghp_xx",
  description: "d",
  remediation: "r",
  referenceUrl: "https://example.com",
  fingerprint: fp,
});

test("an unexpired entry suppresses; an expired one lets the finding resurface", () => {
  const f = finding("fp-1");
  const future = { version: 1, entries: [{ fingerprint: "fp-1", id: "github-token", file: "a.js", expires: "2099-01-01" }] };
  const past = { version: 1, entries: [{ fingerprint: "fp-1", id: "github-token", file: "a.js", expires: "2000-01-01" }] };

  assert.equal(applyBaseline([f], future, new Date("2026-06-01")).kept.length, 0, "still valid");
  const expiredRun = applyBaseline([f], past, new Date("2026-06-01"));
  assert.equal(expiredRun.kept.length, 1, "expired entry must stop suppressing");
  assert.equal(expiredRun.expired, 1, "expiry must be counted, not silent");
});

test("an entry expiring today is still honoured (no early revocation)", () => {
  const f = finding("fp-2");
  const same = { version: 1, entries: [{ fingerprint: "fp-2", id: "github-token", file: "a.js", expires: "2026-06-01" }] };
  assert.equal(applyBaseline([f], same, new Date("2026-06-01T12:00:00Z")).kept.length, 0);
});

test("entries without an expiry keep suppressing (backwards compatible)", () => {
  const f = finding("fp-3");
  const r = applyBaseline([f], { version: 1, entries: [{ fingerprint: "fp-3", id: "github-token", file: "a.js" }] }, new Date("2099-01-01"));
  assert.equal(r.kept.length, 0);
  assert.equal(r.expired, 0);
});

test("buildBaseline stamps expiry only when asked", () => {
  const f = finding("fp-4");
  const now = new Date("2026-06-01T00:00:00Z");
  assert.equal(buildBaseline([f], { now }).entries[0].expires, undefined, "default never expires");
  assert.equal(buildBaseline([f], { now, expiresDays: 30 }).entries[0].expires, "2026-07-01");
  assert.throws(() => buildBaseline([f], { now, expiresDays: 0 }), /positive integer/);
  assert.throws(() => buildBaseline([f], { now, expiresDays: -5 }), /positive integer/);
});

test("regression: writing the baseline twice does not empty it", async () => {
  const dir = tmp();
  fs.writeFileSync(path.join(dir, "leak.js"), `const t = "${secrets.githubToken}";\n`, "utf8");
  const opts = { roots: [dir], baseDir: dir, failOn: "info", extraIgnores: [], maxFileSize: 1024 * 1024 };

  const first = await scan(opts);
  await writeBaseline(dir, first.findings);
  const afterFirst = await loadBaseline(path.join(dir, BASELINE_FILE_NAME));
  assert.ok(afterFirst.entries.length >= 1);

  // Second run: scan now suppresses everything, so a naive overwrite would write
  // an empty file and destroy the operator's baseline.
  const second = await scan(opts);
  assert.equal(second.findings.length, 0, "precondition: existing baseline suppresses all");
  await writeBaseline(dir, second.findings);
  const afterSecond = await loadBaseline(path.join(dir, BASELINE_FILE_NAME));
  assert.equal(afterSecond.entries.length, afterFirst.entries.length, "baseline must not shrink");
});

test("merge preserves the original reason and expiry of existing entries", async () => {
  const dir = tmp();
  const target = path.join(dir, BASELINE_FILE_NAME);
  await writeBaseline(dir, [finding("fp-keep")], { expiresDays: 10, reason: "rotation ticket SEC-1" });
  const stored = await loadBaseline(target);
  const original = stored.entries.find((e) => e.fingerprint === "fp-keep");
  assert.equal(original.reason, "rotation ticket SEC-1");
  assert.ok(original.expires, "expiry stamped");

  // Re-writing with a different policy must not rewrite the existing entry.
  await writeBaseline(dir, [finding("fp-keep"), finding("fp-new")]);
  const merged = await loadBaseline(target);
  const kept = merged.entries.find((e) => e.fingerprint === "fp-keep");
  assert.equal(kept.reason, "rotation ticket SEC-1", "existing metadata preserved");
  assert.equal(merged.entries.length, 2);
});

test("CLI wires the flags and rejects nonsense", () => {
  const dir = tmp();
  fs.writeFileSync(path.join(dir, "leak.js"), `const t = "${secrets.githubToken}";\n`, "utf8");
  const ok = spawnSync(process.execPath, [CLI, "baseline", dir, "--expires-days", "14", "--reason", "SEC-99 rotation", "--quiet"], { encoding: "utf8" });
  assert.equal(ok.status, 0, ok.stdout + ok.stderr);
  assert.match(ok.stdout, /expires after 14 day/);
  const stored = JSON.parse(fs.readFileSync(path.join(dir, BASELINE_FILE_NAME), "utf8"));
  assert.ok(stored.entries.every((e) => e.expires && e.reason === "SEC-99 rotation"));
  assert.match(stored.entries[0].expires, /^\d{4}-\d{2}-\d{2}$/);

  for (const bad of [["--expires-days", "0"], ["--expires-days", "-3"], ["--expires-days", "abc"]]) {
    const r = spawnSync(process.execPath, [CLI, "baseline", dir, ...bad], { encoding: "utf8" });
    assert.equal(r.status, 2, `${bad.join(" ")} must be a usage error`);
  }
  const emptyReason = spawnSync(process.execPath, [CLI, "baseline", dir, "--reason", " "], { encoding: "utf8" });
  assert.equal(emptyReason.status, 2, "blank reason must be rejected");
});

test("--baseline actually selects the file for both writing and scanning", async () => {
  const dir = tmp();
  fs.writeFileSync(path.join(dir, "leak.js"), `const t = "${secrets.githubToken}";\n`, "utf8");
  const custom = path.join(dir, "ci", "team-baseline.json");
  fs.mkdirSync(path.dirname(custom), { recursive: true });

  // The flag used to be parsed, documented, and then dropped on the floor.
  const opts = { roots: [dir], baseDir: dir, failOn: "info", extraIgnores: [], maxFileSize: 1024 * 1024 };
  const before = await scan(opts);
  assert.equal(before.findings.length, 1, "precondition: one finding to baseline");

  const written = await writeBaseline(dir, before.findings, { file: custom });
  assert.equal(written, custom, "writeBaseline must honour an explicit target");
  assert.equal(fs.existsSync(path.join(dir, BASELINE_FILE_NAME)), false, "must not also write the default file");

  const suppressed = await scan({ ...opts, baselineFile: custom });
  assert.equal(suppressed.findings.length, 0, "custom baseline must suppress its entries");
  assert.equal(suppressed.suppressed, 1);

  const unsupplied = await scan(opts);
  assert.equal(unsupplied.findings.length, 1, "ignoring the default location proves the path was read");
});

test("a missing --baseline file scans clean rather than erroring", async () => {
  const dir = tmp();
  fs.writeFileSync(path.join(dir, "leak.js"), `const t = "${secrets.githubToken}";\n`, "utf8");
  const r = await scan({
    roots: [dir],
    baseDir: dir,
    failOn: "info",
    extraIgnores: [],
    maxFileSize: 1024 * 1024,
    baselineFile: path.join(dir, "does-not-exist.json"),
  });
  assert.ok(r.findings.length >= 1);
});

test("CLI: baseline written to a custom path is honoured by a later scan", () => {
  const dir = tmp();
  fs.writeFileSync(path.join(dir, "leak.js"), `const t = "${secrets.githubToken}";\n`, "utf8");
  const rel = path.join("ci", "shared.json");

  const mk = spawnSync(
    process.execPath,
    [CLI, "baseline", dir, "--baseline", rel, "--reason", "SEC-200 accepted", "--quiet"],
    { cwd: dir, encoding: "utf8" }
  );
  assert.equal(mk.status, 0, mk.stdout + mk.stderr);
  assert.ok(fs.existsSync(path.join(dir, rel)), "flag path resolved against the invocation cwd");
  assert.match(mk.stdout, /shared\.json/, "message must name the file it actually wrote");

  const gated = spawnSync(
    process.execPath,
    [CLI, "scan", dir, "--baseline", rel, "--fail-on", "info", "--json"],
    { cwd: dir, encoding: "utf8" }
  );
  assert.equal(gated.status, 0, "baselined finding must not fail the gate");
  assert.equal(JSON.parse(gated.stdout).summary.findings, 0);

  const ungated = spawnSync(process.execPath, [CLI, "scan", dir, "--fail-on", "info", "--json"], {
    cwd: dir,
    encoding: "utf8",
  });
  assert.equal(ungated.status, 1, "without the flag the finding is reported again");
});

test("expired entries are reported in table and JSON output", async () => {
  const dir = tmp();
  fs.writeFileSync(path.join(dir, "leak.js"), `const t = "${secrets.githubToken}";\n`, "utf8");
  // Write a baseline that has already expired.
  const now = new Date();
  const past = new Date(now.getTime() - 86400000 * 3).toISOString().slice(0, 10);
  const first = await scan({ roots: [dir], baseDir: dir, failOn: "info", extraIgnores: [], maxFileSize: 1024 * 1024 });
  const file = buildBaseline(first.findings, { now, expiresDays: 1 });
  file.entries = file.entries.map((e) => ({ ...e, expires: past }));
  fs.writeFileSync(path.join(dir, BASELINE_FILE_NAME), JSON.stringify(file, null, 2), "utf8");

  const after = await scan({ roots: [dir], baseDir: dir, failOn: "info", extraIgnores: [], maxFileSize: 1024 * 1024 });
  assert.ok(after.findings.length >= 1, "expired baseline must re-report findings");
  assert.equal(after.expiredBaseline, file.entries.length);

  const json = JSON.parse(spawnSync(process.execPath, [CLI, "scan", dir, "--fail-on", "info", "--json"], { encoding: "utf8" }).stdout);
  assert.equal(json.summary.expiredBaseline, file.entries.length, "JSON must expose the count");
});
