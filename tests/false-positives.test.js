/**
 * False-positive behaviour is the property that decides whether a team keeps
 * the hook installed. These tests assert what must NOT be reported.
 */
import { test } from "node:test";
import assert from "node:assert/strict";
import fs from "node:fs";
import path from "node:path";
import { ALL_RULES } from "../dist/rules/index.js";
import { scanContent } from "../dist/engine.js";
import { isPlaceholder, isHighEntropy, shannonEntropy } from "../dist/entropy.js";
import { isCommentLine } from "../dist/engine.js";

const walk = (dir) =>
  fs.readdirSync(dir, { withFileTypes: true }).flatMap((e) => {
    const p = path.join(dir, e.name);
    return e.isDirectory() ? walk(p) : [p];
  });

test("clean examples produce zero findings across the whole rule pack", async () => {
  const files = walk(path.join("examples", "clean"));
  assert.ok(files.length >= 3, "clean fixtures must exist");
  for (const f of files) {
    const hits = await scanContent(
      path.relative(process.cwd(), f).split(path.sep).join("/"),
      fs.readFileSync(f, "utf8")
    );
    assert.deepEqual(
      hits.map((h) => `${h.id}@${h.line}`),
      [],
      `${f} must produce no findings`
    );
  }
});

test("leaky examples make every detector fire at least once", async () => {
  const files = walk(path.join("examples", "leaky"));
  const seen = new Set();
  for (const f of files) {
    for (const h of await scanContent(path.basename(f), fs.readFileSync(f, "utf8"), {
      applyIgnores: false,
    })) {
      seen.add(h.id);
    }
  }
  const missing = ALL_RULES.map((r) => r.id).filter((id) => !seen.has(id));
  assert.deepEqual(missing, [], `unexercised rules: ${missing.join(", ")}`);
});

test("placeholders are refused even when they are format-exact", async () => {
  for (const v of [
    "your_api_key_here",
    "changeme",
    "xxxxxxxxxxxxxxxxxxxx",
    "PLACEHOLDER",
    "dummy-value-1234567890",
    "example-token-value",
  ]) {
    assert.equal(isPlaceholder(v), true, `${v} must be treated as a placeholder`);
  }
});

test("environment references are not secrets", async () => {
  const hits = await scanContent(
    "src/db.ts",
    [
      'const DATABASE_URL = process.env["DATABASE_URL"];',
      'const AWS_ACCESS_KEY_ID = "${aws_access_key_id}";',
      'export const STRIPE_SECRET_KEY = env.STRIPE_KEY;',
    ].join("\n") + "\n",
    { rules: [ALL_RULES.find((r) => r.id === "url-with-credentials")] }
  );
  assert.equal(hits.length, 0, "runtime references must not be reported");
});

test("low-confidence rules do not fire inside comments", async () => {
  assert.equal(isCommentLine("  // token = abcdef"), true);
  assert.equal(isCommentLine("# AWS_SECRET=x"), true);
  const lowRules = ALL_RULES.filter((r) => r.confidence === "low");
  for (const r of lowRules) {
    const sample = fs
      .readdirSync("examples/leaky")
      .map((f) => ["examples/leaky/" + f, fs.readFileSync("examples/leaky/" + f, "utf8")])
      .find(([, t]) => new RegExp(r.pattern.source, r.pattern.flags.replace("g", "")).test(t));
    if (!sample) continue;
    const [, text] = sample;
    const line = text.split(/\r?\n/).find((l) => new RegExp(r.pattern.source).test(l));
    const inComment = await scanContent("x.js", `// ${line}\n`, { rules: [r] });
    assert.equal(inComment.length, 0, `${r.id}: low-confidence match in a comment must drop`);
  }
});

test("entropy primitives behave as documented", () => {
  assert.ok(shannonEntropy("AAAAAAAAAA") < 0.01, "repeated char has no entropy");
  assert.ok(shannonEntropy("9ZmNpQ2sTvW7yB4cD6eXgH1iJ3kL5mN") > 4, "mixed credential is high entropy");
  assert.equal(isHighEntropy("aaaaaaaaaaaaaaaa"), false, "single-class string is not high entropy");
  assert.equal(isHighEntropy("Short1"), false, "below minimum length is not high entropy");
});

test("generated one-line blobs are skipped rather than reported", async () => {
  // A single 400x-repeated line exceeds the engine's per-line cap, which exists
  // precisely so minified bundles and data URIs cannot flood a scan.
  const minified = 'var bundle="function a(){return 1}";'.repeat(400);
  assert.ok(minified.length > 4096, "fixture must exceed the per-line cap");
  const hits = await scanContent("app.min.js", minified);
  assert.equal(hits.length, 0, `minified bundle produced ${hits.length} findings`);
});
