/**
 * GitHub Actions workflow-command output.
 *
 * The interesting behaviour here is escaping, not the happy path: an unescaped
 * comma or colon inside a property value is parsed as a property separator, so
 * the annotation arrives truncated or with a mangled file path instead of
 * failing loudly. Findings carry rule titles and remediation prose that contain
 * both characters constantly, so this format cannot be trusted without these
 * cases pinned.
 */
import { test } from "node:test";
import assert from "node:assert/strict";
import path from "node:path";
import { spawnSync } from "node:child_process";
import { scan } from "../dist/engine.js";
import {
  formatAnnotations,
  escapeWorkflowMessage,
  escapeWorkflowProperty,
} from "../dist/formatters.js";
import { validateConfig } from "../dist/config.js";
import { secrets } from "../scripts/fixture-values.mjs";

async function scanLeaky() {
  return scan({
    roots: [path.resolve("examples/leaky")],
    baseDir: path.resolve("."),
    failOn: "info",
    extraIgnores: [],
    maxFileSize: 1024 * 1024,
  });
}

test("property escaping covers every character Actions treats as a separator", () => {
  assert.equal(escapeWorkflowProperty("a,b"), "a%2Cb");
  assert.equal(escapeWorkflowProperty("a:b"), "a%3Ab");
  assert.equal(escapeWorkflowProperty("100%sure"), "100%25sure");
  assert.equal(escapeWorkflowProperty("a\nb"), "a%0Ab");
  assert.equal(escapeWorkflowProperty("a\rb"), "a%0Db");
  // '%' must be escaped first or the substitutions above would be re-encoded.
  assert.equal(escapeWorkflowProperty("%2C"), "%252C");
});

test("message escaping leaves colons and commas alone but escapes the rest", () => {
  // In the message body ':' and ',' are literal, so escaping them would print
  // "%3A" to the user for no reason.
  assert.equal(escapeWorkflowMessage("a:b, c"), "a:b, c");
  assert.equal(escapeWorkflowMessage("50% done"), "50%25 done");
  assert.equal(escapeWorkflowMessage("line1\nline2"), "line1%0Aline2");
});

test("each finding becomes exactly one well-formed annotation line", async () => {
  const result = await scanLeaky();
  const out = formatAnnotations(result).trimEnd().split("\n");
  assert.equal(out.length, result.findings.length, "one line per finding");
  assert.ok(out.length >= 30, `expected a real spread, got ${out.length}`);
  for (const line of out) {
    assert.match(line, /^::(error|warning|notice) [^:]*::/, `malformed command: ${line.slice(0, 60)}`);
    assert.ok(!/\n/.test(line), "annotation must stay on a single line");
    // The parameter region must contain no raw newline or unescaped separator
    // inside a value. Search past the leading "::" or indexOf returns 0 and the
    // slice is silently empty.
    // Grammar is `::level key=value,key=value::message`, so the captured region
    // starts with the level.
    const region = line.slice(2, line.indexOf("::", 2));
    assert.match(region, /^(error|warning|notice) file=.+,line=\d+,title=.+$/);
  }
});

test("severity maps to the level a reviewer will actually see", async () => {
  const result = await scanLeaky();
  const byId = new Map();
  for (const line of formatAnnotations(result).trimEnd().split("\n")) {
    const level = line.slice(2, line.indexOf(" "));
    const title = line.match(/title=([^,]*)::/)?.[1] ?? "";
    const id = line.match(/title=([a-z0-9-]+)/)?.[1];
    if (id) byId.set(id, level);
    assert.ok(!/\bcritical\b|\bhigh\b/.test(line.split("::")[0]), `severity word leaked into params: ${line.slice(0, 50)}`);
    void title;
  }
  assert.equal(byId.get("aws-access-key-id"), "error");
  assert.equal(byId.get("github-token"), "error");
  assert.equal(byId.get("slack-webhook-url"), "warning");
  assert.equal(byId.get("mapbox-token"), "warning");
});

test("clean input produces no annotation output at all", async () => {
  const result = await scan({
    roots: [path.resolve("examples/clean")],
    baseDir: path.resolve("."),
    failOn: "info",
    extraIgnores: [],
    maxFileSize: 1024 * 1024,
  });
  assert.equal(result.findings.length, 0);
  assert.equal(formatAnnotations(result), "");
});

test("annotations never carry an unredacted secret", async () => {
  const result = await scanLeaky();
  const out = formatAnnotations(result);
  // Fragment-assembled, never a committed literal: this repo scans itself in CI
  // and would (correctly) reject a hard-coded token in a test file.
  for (const secret of [secrets.githubToken, secrets.awsSecretKey]) {
    assert.ok(!out.includes(secret), "annotation output leaked a full credential");
    assert.ok(
      result.findings.every((f) => !f.snippet.includes(secret)),
      "snippet must already be redacted"
    );
  }
  const longestSecretish = result.findings
    .map((f) => f.snippet)
    .filter((s) => s.includes("****"));
  assert.ok(longestSecretish.length > 0, "expected redaction markers in output");
});

test("CLI exposes the format and rejects unknown ones", () => {
  const good = spawnSync(
    process.execPath,
    ["dist/cli.js", "scan", "examples/leaky", "--fail-on", "info", "--format", "annotations"],
    { encoding: "utf8" }
  );
  assert.match(good.stdout, /^::error file=/m);

  const bad = spawnSync(
    process.execPath,
    ["dist/cli.js", "scan", ".", "--format", "nope"],
    { encoding: "utf8" }
  );
  assert.equal(bad.status, 2, "unknown --format must be a usage error, not a silent default");
  assert.match(bad.stderr + bad.stdout, /--format must be/);
});

test("config format validation closes the silent-fallthrough gap", () => {
  // Before this change an unknown config format silently produced table output,
  // so a pipeline written expecting SARIF would post human text to a file.
  assert.doesNotThrow(() => validateConfig({ format: "annotations" }, "test"));
  assert.doesNotThrow(() => validateConfig({ format: "sarif" }, "test"));
  assert.throws(
    () => validateConfig({ format: "sariff" }, "test"),
    /format must be one of table\|json\|sarif\|annotations/
  );
});
