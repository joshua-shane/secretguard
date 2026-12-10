/**
 * Contract tests for the synthetic fixture values.
 *
 * scripts/fixture-values.mjs assembles each credential from fragments so that
 * no credential-shaped literal is ever committed. The cost of that choice is
 * that you can no longer read a value and confirm it matches the provider's
 * format. So the format is asserted here instead: exact length, exact alphabet,
 * exact segment structure.
 *
 * Without this file, a fragment typo produces a fixture that silently stops
 * exercising its detector, and the coverage test in false-positives.test.js
 * would be the only signal — after the fact.
 */
import { test } from "node:test";
import assert from "node:assert/strict";
import { secrets, pemFile, serviceAccountJson } from "../scripts/fixture-values.mjs";

const B64URL = /^[A-Za-z0-9_-]+$/;
const HEX = /^[0-9a-f]+$/;
const B64STD = /^[A-Za-z0-9+/]+$/;

test("cloud credential shapes", () => {
  assert.match(secrets.awsAccessKeyId, /^(AKIA|ASIA)[A-Z0-9]{16}$/, "AWS key id: prefix + 16");
  assert.equal(secrets.awsAccessKeyId.length, 20);
  assert.match(secrets.awsSecretKey, B64STD, "AWS secret: base64 alphabet only");
  assert.equal(secrets.awsSecretKey.length, 40, "AWS secret must be exactly 40 characters");
  assert.ok(/[A-Z]/.test(secrets.awsSecretKey) && /[a-z]/.test(secrets.awsSecretKey) && /[0-9]/.test(secrets.awsSecretKey), "AWS secret needs all three classes");
  assert.match(secrets.gcpApiKey, /^AIza[0-9A-Za-z_-]{35}$/);
});

test("version-control token shapes", () => {
  assert.match(secrets.githubToken, /^ghp_[A-Za-z0-9]{36}$/);
  // The variants are used by suppression tests to prove that two different
  // secrets on adjacent lines stay two separate findings. They must actually
  // differ from the base token, or dedup collapses them and the test lies.
  const all = [
    secrets.githubToken,
    secrets.githubTokenAlt,
    secrets.githubTokenThird,
    secrets.githubTokenFourth,
  ];
  assert.equal(new Set(all).size, all.length, "github token variants must be distinct");
  for (const t of all) assert.match(t, /^ghp_[A-Za-z0-9]{36}$/);
  assert.match(secrets.gitlabToken, /^glpat-[0-9a-zA-Z_-]{20}$/);
  assert.match(secrets.gitlabTokenAlt, /^glpat-[0-9a-zA-Z_-]{20}$/);
  assert.notEqual(secrets.gitlabToken, secrets.gitlabTokenAlt);
});

test("messaging token shapes", () => {
  assert.match(secrets.slackBotToken, /^xoxb-\d{10,13}-\d{10,13}-[A-Za-z0-9]{21,40}$/);
  assert.match(secrets.slackUserToken, /^xoxp-\d{10,13}-\d{10,13}-\d{10,13}-[A-Za-z0-9]{21,40}$/);
  assert.match(secrets.slackAppToken, /^xoxa-\d{1,3}-[0-9A-Za-z]{8,15}-[0-9A-Za-z]{8,15}-[A-Za-z0-9]{21,40}$/);
  assert.match(secrets.slackAppLevel, /^xapp-[0-9A-Za-z_-]{40,60}$/);
  assert.match(secrets.slackWebhook, /^https:\/\/hooks\.slack\.com\/services\/T[0-9A-Z]{8,11}\/B[0-9A-Z]{8,11}\/[0-9A-Za-z]{20,40}$/);
  assert.match(secrets.discordWebhook, /^https:\/\/discord\.com\/api\/webhooks\/\d{17,20}\/[A-Za-z0-9_-]{50,70}$/);
  assert.match(secrets.telegramToken, /^\d{8,10}:AA[A-Za-z0-9_-]{33}$/);

  // Discord: three base64url segments whose first decodes to a snowflake.
  const parts = secrets.discordToken.split(".");
  assert.equal(parts.length, 3);
  assert.ok(parts.every((p) => B64URL.test(p)), "discord segments must be base64url");
  assert.match(Buffer.from(parts[0], "base64url").toString("utf8"), /^\d{15,25}$/, "first segment must decode to a snowflake");
});

test("SaaS and AI key shapes", () => {
  assert.equal(secrets.stripeKey.slice(8).length, 24, "stripe body must be 24 chars");
  assert.notEqual(secrets.stripeKey, secrets.stripeKeyAlt, "stripe fixtures must differ");
  assert.match(secrets.twilioKey, /^AC[0-9a-f]{32}$/);
  assert.match(secrets.sendgridKey, /^SG\.[A-Za-z0-9_-]{20,100}\.[A-Za-z0-9_-]{30,80}$/);
  assert.match(secrets.mailgunKey, /^key-[0-9a-zA-Z]{32,40}$/);
  assert.match(secrets.atlassianToken, /^[0-9a-f]{24}$/, "atlassian token must be exactly 24 hex");
  assert.match(secrets.linearKey, /^li_api_[A-Za-z0-9]{32}$/);
  assert.match(secrets.notionKey, /^secret_[A-Za-z0-9_-]{22,64}$/);
  assert.match(secrets.mapboxKey, /^[psk]k\.[A-Za-z0-9_-]{20,}\.[A-Za-z0-9_-]{10,}$/);
  assert.match(secrets.googleOauthSecret, /^GOCSPX-[0-9A-Za-z_-]{28}$/);
  assert.match(secrets.shopifyKey, /^shpat_[0-9a-f]{32}$/);
  assert.match(secrets.openaiKey, /^sk-(?:proj-)?[A-Za-z0-9_-]{20,}$/);
  assert.match(secrets.anthropicKey, /^sk-ant-[A-Za-z0-9_-]{20,120}$/);
  assert.match(secrets.huggingfaceKey, /^hf_[A-Za-z0-9]{34}$/);
  // The Databricks validator checks an exact length; a fragment typo here was
  // historically enough to make the rule unreachable.
  assert.equal(secrets.databricksKey.length, 36, "databricks: dapi + 32 hex = 36");
  assert.match(secrets.databricksKey, /^dapi[0-9a-f]{32}$/);
  assert.match(secrets.npmToken, /^npm_[A-Za-z0-9]{36}$/);
  assert.match(secrets.pypiToken, /^pypi-AgEIcHlwaS5vcmc[A-Za-z0-9_-]{40,120}$/);
});

test("structural fixture shapes", () => {
  const segments = secrets.jwt.split(".");
  assert.equal(segments.length, 3, "JWT needs header.payload.signature");
  assert.deepEqual(
    JSON.parse(Buffer.from(segments[0], "base64url").toString("utf8")).alg,
    "HS256",
    "JWT header must decode to JSON with an alg"
  );
  assert.ok(segments[2].length >= 8);

  for (const url of [secrets.databaseUrl, secrets.redisUrl, secrets.httpBasicUrl]) {
    assert.match(
      url,
      /^[a-z][a-z0-9+.-]{1,15}:\/\/[^:/\s@]+:[^/\s@]{3,}@[A-Za-z0-9.-]+(:\d+)?(\/.*)?$/,
      `malformed credential URL: ${url}`
    );
  }
  assert.notEqual(secrets.databaseUrlFirst, secrets.databaseUrlSecond);
  assert.ok(secrets.highEntropyValue.length >= 16 && /[A-Z]/.test(secrets.highEntropyValue) && /[0-9]/.test(secrets.highEntropyValue));
});

test("generated key material is structurally parseable", () => {
  const pem = pemFile();
  // Assembled rather than written out, so no PEM block header exists as a
  // contiguous literal in a tracked file.
  const header = ["-----BEGIN ", "OPENSSH PRIVATE KEY", "-----"].join("");
  const footer = ["-----END ", "OPENSSH PRIVATE KEY", "-----"].join("");
  assert.ok(pem.startsWith(header) && pem.includes(footer), "PEM must be delimited");
  const body = pem.slice(header.length, pem.indexOf(footer)).trim().split(/\r?\n/);
  assert.ok(body.length >= 4, "PEM body needs realistic length");
  for (const line of body) {
    assert.match(line, B64STD, `PEM body line is not pure base64: ${line}`);
    assert.equal(line.length, 64, "PEM body lines are 64 characters in real keys");
  }

  const svc = JSON.parse(serviceAccountJson());
  assert.equal(svc.type, "service_account");
  assert.ok(svc.private_key.includes(["-----BEGIN ", "PRIVATE KEY", "-----"].join("")));
  // The detector only searches 400 characters between the two keys.
  const gap = svc.private_key.length;
  assert.ok(gap > 0);
  const raw = serviceAccountJson();
  assert.ok(
    raw.indexOf('"private_key"') - raw.indexOf("service_account") < 400,
    "type and private_key must fall inside the rule's 400-character window"
  );
});
