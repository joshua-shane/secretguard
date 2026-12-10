/**
 * Regression tests for defects found while verifying v0.1.0 by hand.
 * Each of these shipped broken in a way that produced NO output rather than an
 * error, which is the dangerous failure mode for a scanner: a rule that never
 * fires looks identical to code that is clean.
 */
import { test } from "node:test";
import assert from "node:assert/strict";
import { ALL_RULES } from "../dist/rules/index.js";
import { scanContent } from "../dist/engine.js";
import { isValidSlackToken } from "../dist/validators.js";
import { secrets, serviceAccountJson } from "../scripts/fixture-values.mjs";

const run = async (ruleId, content, file = "src/app.js") => {
  const rule = ALL_RULES.find((r) => r.id === ruleId);
  assert.ok(rule, `rule ${ruleId} must exist`);
  return scanContent(file, content, { rules: [rule], applyIgnores: false });
};

test("regression: validators can read numbered capture groups", async () => {
  // The engine used to pass RegExpExecArray.groups, which is undefined unless
  // a pattern declares named groups. No pattern did, so every validator that
  // reached for groups[N] silently returned false.
  const hits = await run(
    "aws-secret-access-key",
    `AWS_SECRET_ACCESS_KEY="${secrets.awsSecretKey}"\n`
  );
  assert.equal(hits.length, 1, "aws-secret-access-key must fire");
  assert.ok(
    typeof hits[0].secret === "string" && hits[0].secret.length === 40,
    "the numbered capture group must reach the validator"
  );
  assert.notEqual(hits[0].snippet, hits[0].secret, "stored snippet must be redacted");
});

test("regression: url-with-credentials fingerprints the password, not the scheme", async () => {
  const hits = await run(
    "url-with-credentials",
    `const url = "${secrets.databaseUrl}";\n`
  );
  assert.equal(hits.length, 1);
  // Group 1 is "postgres"; the rule sets secretGroup 3 so the redacted
  // snippet must be built around the password.
  assert.ok(!hits[0].snippet.includes("Tr0ub4dor3xKpQ7mNz"), "password must be redacted");
  assert.ok(hits[0].snippet.includes("postgres"), "scheme may remain visible");
});

test("regression: two database URLs do not collapse into one finding", async () => {
  // If secretGroup were unset, both lines would fingerprint as "scheme + postgres"
  // and the engine's dedup pass would swallow the second credential.
  const hits = await run(
    "url-with-credentials",
    [
      `const a = "${secrets.databaseUrlFirst}";`,
      `const b = "${secrets.databaseUrlSecond}";`,
    ].join("\n") + "\n"
  );
  assert.equal(hits.length, 2, "distinct credentials must stay distinct");
});

test("regression: high-entropy-assignment fires on a real key/value pair", async () => {
  const hits = await run(
    "high-entropy-assignment",
    `const api_token = "${secrets.highEntropyValue}";\n`
  );
  assert.equal(hits.length, 1);
  assert.equal(hits[0].id, "high-entropy-assignment");
});

test("regression: databricks validator length matches the pattern", async () => {
  // The validator demanded 37 characters while the pattern yields exactly 36.
  const hits = await run("databricks-token", `DATABRICKS=${secrets.databricksKey}\n`);
  assert.equal(hits.length, 1, "databricks token must fire");
});

test("regression: gcp service-account JSON spans multiple lines", async () => {
  // The pattern contains [\s\S]{0,400} but the rule did not set multiline, so
  // the engine scanned line-by-line and a real service-account file — where
  // "type" and "private_key" are on different lines — never matched.
  const json = serviceAccountJson();
  const hits = await run("gcp-service-account-key", json, "svc.json");
  assert.equal(hits.length, 1, "multi-line service account key must fire");
});

test("standard Slack token shapes validate", async () => {
  // xoxb-<bot-id>-<team-id>-<secret> is the shape Slack actually issues; the
  // original validator only accepted 4-segment all-digit and 2-segment forms.
  assert.equal(isValidSlackToken(secrets.slackBotToken), true, "3-segment bot token");
  assert.equal(isValidSlackToken(secrets.slackUserToken), true, "4-segment user token");
  assert.equal(isValidSlackToken(secrets.slackAppToken), true, "app token with a 1-digit version segment");
  assert.equal(isValidSlackToken(secrets.slackLegacyFourSegment), true, "4-segment bot token");
  // Must still reject junk that merely starts with xoxb-.
  assert.equal(isValidSlackToken("xoxb-short"), false);
  assert.equal(isValidSlackToken("xoxb-1-2-3"), false);
  // Built in pieces so no contiguous Slack-shaped token is committed; this
  // still assembles to a token whose secret segment is too short to be valid.
  assert.equal(
    isValidSlackToken(["xoxb-", "1234567890121", "-", "2345678901234", "-tooshort"].join("")),
    false
  );
});

test("every rule is reachable: registry shape is self-consistent", () => {
  const ids = new Set();
  for (const r of ALL_RULES) {
    assert.match(r.id, /^[a-z0-9-]+$/, `${r.id}: id must be kebab-case`);
    assert.ok(!ids.has(r.id), `duplicate rule id: ${r.id}`);
    ids.add(r.id);
    assert.ok(r.pattern.flags.includes("g"), `${r.id}: pattern needs /g`);
    assert.ok(["critical", "high", "medium", "low", "info"].includes(r.severity));
    assert.ok(r.remediation.length > 20, `${r.id}: remediation text too thin`);
    assert.match(r.referenceUrl, /^https:\/\//, `${r.id}: reference must be https`);
  }
});
