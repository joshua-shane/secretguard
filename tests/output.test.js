/**
 * Output-layer guarantees: a scanner that leaks the secret it found is worse
 * than no scanner at all. These assert redaction holds in every format.
 */
import { test } from "node:test";
import assert from "node:assert/strict";
import fs from "node:fs";
import path from "node:path";
import { scan } from "../dist/engine.js";
import { formatTable, formatJson, toSarif } from "../dist/formatters.js";
import { redact } from "../dist/redact.js";
import { secrets } from "../scripts/fixture-values.mjs";

const SECRET = secrets.githubToken;

async function scanLeaky() {
  return scan({
    roots: [path.resolve("examples/leaky")],
    baseDir: path.resolve("."),
    failOn: "info",
    extraIgnores: [],
    maxFileSize: 1024 * 1024,
  });
}

test("redact keeps only a short, non-reproducible prefix and suffix", () => {
  const r = redact(SECRET);
  // Derived from the secret rather than hardcoded, so renaming a fixture value
  // cannot quietly turn this assertion into a no-op.
  assert.ok(r.includes(SECRET.slice(0, 6)), "prefix retained for triage");
  assert.ok(r.includes(SECRET.slice(-4)), "suffix retained for triage");
  assert.ok(!r.includes(SECRET), "full secret must never survive redaction");
  assert.ok(r.length < SECRET.length, "redacted form must be shorter");
});

test("no output format ever contains a raw secret", async () => {
  const result = await scanLeaky();
  assert.ok(result.findings.length >= 20, `expected many findings, got ${result.findings.length}`);
  const sanitized = JSON.parse(formatJson(result));
  for (const [label, payload] of [
    ["table", formatTable(result, { color: false, quiet: false })],
    ["json", JSON.stringify(sanitized)],
    ["sarif", JSON.stringify(toSarif(result))],
  ]) {
    const leak = result.findings
      .map((f) => f.fingerprint)
      .filter(Boolean);
    assert.ok(leak.length > 0, "fingerprints should be present for baselining");
    for (const secret of [SECRET, secrets.awsSecretKey, "Tr0ub4dor3xKpQ7mNz"]) {
      assert.ok(!payload.includes(secret), `${label} leaked the literal ${secret.slice(0, 6)}…`);
    }
    assert.ok(
      sanitized.findings.every((f) => !Object.keys(f).includes("secret")),
      "json findings must not carry a secret field"
    );
  }
});

test("sarif 2.1.0 document is well formed for GitHub code scanning", async () => {
  const result = await scanLeaky();
  const sarif = toSarif(result);
  assert.equal(sarif.version, "2.1.0");
  assert.match(sarif.$schema, /sarif-2\.1\.0/);
  const run = sarif.runs[0];
  assert.equal(run.tool.driver.name, "secretguard");
  assert.ok(run.tool.driver.rules.length > 20, "rules must be emitted once each");
  for (const rule of run.tool.driver.rules) {
    assert.ok(rule.id, "rule id");
    assert.ok(rule.shortDescription?.text, "shortDescription");
    assert.ok(rule.help?.text, "help text so the finding is explainable");
    assert.ok(["error", "warning", "note"].includes(rule.defaultConfiguration.level));
  }
  for (const achievement of run.results) {
    assert.ok(achievement.ruleId, "result must reference a rule");
    assert.equal(typeof achievement.locations[0].physicalLocation.region.startLine, "number");
    const uri = achievement.locations[0].physicalLocation.artifactLocation.uri;
    assert.ok(!uri.startsWith("/") && !uri.includes(":\\"), `uri must be relative: ${uri}`);
    assert.ok(!uri.includes(".."), "uri must not escape the repo root");
  }
});

test("fingerprints are stable per (rule, file, secret) and differ across secrets", async () => {
  const a = await scan({
    roots: [path.resolve("examples/leaky")],
    baseDir: path.resolve("."),
    failOn: "info",
    extraIgnores: [],
    maxFileSize: 1024 * 1024,
  });
  const b = await scan({
    roots: [path.resolve("examples/leaky")],
    baseDir: path.resolve("."),
    failOn: "info",
    extraIgnores: [],
    maxFileSize: 1024 * 1024,
  });
  assert.deepEqual(
    a.findings.map((f) => f.fingerprint),
    b.findings.map((f) => f.fingerprint)
  );
  const distinct = new Set(a.findings.map((f) => f.fingerprint));
  assert.equal(distinct.size, a.findings.length, "each finding needs a unique fingerprint");
});
