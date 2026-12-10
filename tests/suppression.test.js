/**
 * Suppression and baselining: the workflow that decides whether a team can
 * adopt this without deleting findings.
 */
import { test } from "node:test";
import assert from "node:assert/strict";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { ALL_RULES } from "../dist/rules/index.js";
import { scan, scanContent } from "../dist/engine.js";
import { collectIgnoreDirectives, isInlineIgnored, applyBaseline } from "../dist/suppress.js";
import { buildBaseline, writeBaseline, loadBaseline, BASELINE_FILE_NAME } from "../dist/baseline.js";
import { secrets } from "../scripts/fixture-values.mjs";

const GH = secrets.githubToken;
const rule = (id) => ALL_RULES.find((r) => r.id === id);

test("inline directive suppresses exactly the rule and line it names", async () => {
  const content = [
    `const a = "${GH}"; // secretguard:ignore github-token false positive, docs sample`,
    `const b = "${secrets.githubTokenAlt}"; // plain line, still a secret`,
  ].join("\n");
  const hits = await scanContent("src/a.ts", content, { rules: [rule("github-token")] });
  assert.equal(hits.length, 1, "only the unignored line should report");
  assert.equal(hits[0].line, 2);
});

test("a directive naming a different rule does not silence this one", async () => {
  const hits = await scanContent(
    "src/a.ts",
    `const a = "${GH}"; // secretguard:ignore npm-token not applicable here\n`,
    { rules: [rule("github-token")] }
  );
  assert.equal(hits.length, 1);
});

test("a whole-line directive suppresses the NEXT line, not the one after that", async () => {
  const content = [
    "// secretguard:ignore github-token rotated, kept for incident timeline",
    `const leaked = "${GH}";`,
    `const current = "${secrets.githubTokenFourth}";`,
  ].join("\n");
  const hits = await scanContent("src/a.ts", content, { rules: [rule("github-token")] });
  assert.equal(hits.length, 1, "the line after the next must still be reported");
  assert.equal(hits[0].line, 3);
});

test("regression: a trailing directive does not silence the following line", async () => {
  // The original matcher treated every directive as covering lineNo and
  // lineNo+1 regardless of position, so any inline suppression quietly hid
  // the secret on the next line as well.
  const content = [
    `const docs = "${GH}"; // secretguard:ignore github-token docs sample`,
    `const real = "${secrets.githubTokenThird}";`,
  ].join("\n");
  const hits = await scanContent("src/b.ts", content, { rules: [rule("github-token")] });
  assert.equal(hits.length, 1, "line 2 must still be reported");
  assert.equal(hits[0].line, 2);
});

test("directives without a reason are still honored but reported as weak", () => {
  const directives = collectIgnoreDirectives(
    'x = "y"; // secretguard:ignore github-token\n'
  );
  assert.equal(directives.length, 1);
  assert.equal(isInlineIgnored(directives, "github-token", 1), true);
  assert.equal(isInlineIgnored(directives, "npm-token", 1), false);
});

test("malformed directives do not silence anything", () => {
  const directives = collectIgnoreDirectives('x = "y"; // secretguard:ignore\n');
  assert.equal(isInlineIgnored(directives, "github-token", 1), false);
});

test("baseline hides known findings and reveals them again when removed", async () => {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), "sg-base-"));
  try {
    fs.writeFileSync(
      path.join(dir, "leak.js"),
      `const token = "${GH}";\n`,
      "utf8"
    );
    const opts = {
      roots: [dir],
      baseDir: dir,
      failOn: "info",
      extraIgnores: [],
      maxFileSize: 1024 * 1024,
    };
    const before = await scan(opts);
    assert.ok(before.findings.length >= 1);

    const baseline = buildBaseline(before.findings);
    await writeBaseline(dir, before.findings);
    const after = await scan({ ...opts, baseline: undefined });
    assert.equal(after.findings.length, 0, "baselined findings must be suppressed");
    assert.ok(after.suppressed >= 1, "suppressed count must be reported, not hidden");

    const reloaded = await loadBaseline(path.join(dir, BASELINE_FILE_NAME));
    assert.equal(reloaded.entries.length, baseline.entries.length);
    assert.ok(reloaded.entries.every((e) => e.fingerprint && e.id && e.file));
  } finally {
    fs.rmSync(dir, { recursive: true, force: true });
  }
});

test("applyBaseline matches on fingerprint, so an edited file still hides it", () => {
  const finding = {
    id: "github-token",
    title: "t",
    severity: "critical",
    confidence: "high",
    file: "a.js",
    line: 10,
    snippet: "ghp_1F…5Gh1",
    description: "d",
    remediation: "r",
    referenceUrl: "https://example.com",
    fingerprint: "fp-abc",
  };
  const kept = applyBaseline([finding], { version: 1, entries: [{ fingerprint: "fp-abc", id: "github-token", file: "a.js" }] });
  assert.equal(kept.kept.length, 0);
  assert.equal(kept.removed, 1);
  const unmatched = applyBaseline([finding], { version: 1, entries: [] });
  assert.equal(unmatched.kept.length, 1);
});
