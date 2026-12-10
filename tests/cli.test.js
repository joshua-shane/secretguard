/**
 * End-to-end CLI behaviour: exit codes, flags and the pre-commit path.
 * These spawn the real binary, so they catch wiring mistakes unit tests miss.
 */
import { test } from "node:test";
import assert from "node:assert/strict";
import { execFileSync } from "node:child_process";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { secrets } from "../scripts/fixture-values.mjs";

const CLI = path.resolve("dist/cli.js");

function run(args, opts = {}) {
  try {
    const stdout = execFileSync(process.execPath, [CLI, ...args], {
      encoding: "utf8",
      stdio: ["pipe", "pipe", "pipe"],
      ...opts,
    });
    return { code: 0, stdout, stderr: "" };
  } catch (err) {
    return {
      code: err.status ?? 2,
      stdout: err.stdout ?? "",
      stderr: err.stderr ?? "",
    };
  }
}

test("--help exits 0 and documents every command", () => {
  const r = run(["--help"]);
  assert.equal(r.code, 0);
  for (const c of ["scan", "scan-diff", "scan-history", "install-hook", "baseline"]) {
    assert.match(r.stdout, new RegExp(c), `help must mention ${c}`);
  }
  assert.match(r.stdout, /Exit codes/);
});

test("--version prints the tool name and a semver", () => {
  const r = run(["--version"]);
  assert.equal(r.code, 0);
  assert.match(r.stdout.trim(), /^(secretguard )?\d+\.\d+\.\d+$/);
});

test("scan on clean fixtures exits 0", () => {
  const r = run(["scan", "examples/clean", "--fail-on", "info"]);
  assert.equal(r.code, 0, r.stdout + r.stderr);
});

test("scan on leaky fixtures exits 1 and names the rules", () => {
  const r = run(["scan", "examples/leaky", "--fail-on", "info"]);
  assert.equal(r.code, 1);
  assert.match(r.stdout, /github-token/);
  assert.match(r.stdout, /aws-secret-access-key/);
});

test("--fail-on gates by severity", () => {
  const only = run(["scan", "examples/leaky", "--only-rule", "slack-webhook-url", "--fail-on", "info"]);
  assert.equal(only.code, 1, "medium finding should trip an info threshold");
  const strict = run(["scan", "examples/leaky", "--only-rule", "slack-webhook-url", "--fail-on", "critical"]);
  assert.equal(strict.code, 0, "medium finding must not trip a critical threshold");
});

test("--json emits the documented finding schema in full", () => {
  const r = run(["scan", "examples/leaky", "--json", "--fail-on", "info"]);
  const doc = JSON.parse(r.stdout);
  assert.ok(Array.isArray(doc.findings) && doc.findings.length > 0);
  for (const f of doc.findings) {
    for (const key of ["id", "title", "severity", "confidence", "file", "line", "snippet", "description", "remediation", "referenceUrl", "fingerprint"]) {
      assert.ok(key in f, `finding ${f.id} missing ${key}`);
    }
    assert.ok(!path.isAbsolute(f.file), "file must be repo-relative");
    assert.ok(!/\.\./.test(f.file), "file must not traverse upward");
  }
  assert.equal(typeof doc.summary.filesScanned, "number");
  assert.equal(doc.summary.findings, doc.findings.length);
  assert.equal(doc.tool, "secretguard");
});

test("--format sarif writes a parseable 2.1.0 document", () => {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), "sg-cli-"));
  try {
    const out = path.join(dir, "results.sarif");
    const r = run(["scan", "examples/leaky", "--format", "sarif", "--fail-on", "info", "--output", out]);
    assert.equal(r.code, 1);
    const sarif = JSON.parse(fs.readFileSync(out, "utf8"));
    assert.equal(sarif.version, "2.1.0");
    assert.ok(sarif.runs[0].results.length > 0);
  } finally {
    fs.rmSync(dir, { recursive: true, force: true });
  }
});

test("--exclude-rule removes only that rule", () => {
  const withAll = JSON.parse(run(["scan", "examples/leaky", "--json", "--fail-on", "info"]).stdout);
  const without = JSON.parse(
    run(["scan", "examples/leaky", "--json", "--fail-on", "info", "--exclude-rule", "github-token"]).stdout
  );
  assert.ok(withAll.findings.some((f) => f.id === "github-token"));
  assert.ok(!without.findings.some((f) => f.id === "github-token"));
  assert.ok(without.findings.length < withAll.findings.length);
});

test("scan-diff reads a unified diff from stdin and flags added lines only", () => {
  const diff = [
    "diff --git a/config.js b/config.js",
    "--- a/config.js",
    "+++ b/config.js",
    "@@ -0,0 +1,2 @@",
    `+const token = "${secrets.githubToken}";`,
    "+// context line, deliberately outside the additions above",
  ].join("\n");
  const r = run(["scan-diff", "--stdin", "--json", "--fail-on", "info"], { input: diff });
  assert.equal(r.code, 1, r.stdout + r.stderr);
  const doc = JSON.parse(r.stdout);
  assert.ok(doc.findings.length >= 1);
  assert.equal(doc.findings[0].file, "config.js");
});

test("unknown flags fail with exit code 2, not a stack trace", () => {
  const r = run(["scan", "--nonsense"]);
  assert.equal(r.code, 2);
  assert.match(r.stderr + r.stdout, /Unknown flag/);
  assert.ok(!/at .*\.js:\d+/.test(r.stderr), "must not print a raw stack");
});

test("install-hook writes both sh and powershell hooks", () => {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), "sg-hook-"));
  try {
    fs.mkdirSync(path.join(dir, ".git"), { recursive: true });
    const r = run(["install-hook"], { cwd: dir });
    assert.equal(r.code, 0, r.stdout + r.stderr);
    const sh = path.join(dir, ".git", "hooks", "pre-commit");
    const ps = path.join(dir, ".git", "hooks", "pre-commit.ps1");
    assert.ok(fs.existsSync(sh), "sh hook must be written");
    assert.ok(fs.existsSync(ps), "powershell hook must be written");
    assert.match(fs.readFileSync(sh, "utf8"), /scan-diff/);
    assert.match(fs.readFileSync(ps, "utf8"), /scan-diff/);
  } finally {
    fs.rmSync(dir, { recursive: true, force: true });
  }
});
