# secretguard

Find credentials in your code before they reach a commit. Zero runtime
dependencies, format-validated detection, SARIF output for GitHub code
scanning, and pre-commit hooks that work natively on Windows and POSIX shells.

![CI](https://github.com/joshua-shane/secretguard/actions/workflows/ci.yml/badge.svg)
[![License: MIT](https://img.shields.io/badge/License-MIT-yellow.svg)](LICENSE)

> **32 detectors** · 6 critical, 15 high, 11 medium · **55 passing tests** ·
> **0 runtime dependencies**

---

## What it does

`secretguard` scans source files, staged diffs, or git history for credential
shapes and reports them with the context a developer needs to act: which rule
fired, why it matters, and what to do about it.

It is **not grep with a pattern file**. Most detectors run a structural
validator after the regex matches, so a 40-character string only counts as an
AWS secret access key when the alphabet, length, and character classes all
check out, and a JWT only counts when its header decodes to JSON with an `alg`
field. That is what keeps the output trustworthy enough to leave switched on.

- `scan` — walk a working tree
- `scan-diff` — check staged changes, or a unified diff on stdin
- `scan-history` — walk git blobs, with a bounded cost
- `install-hook` — write `.git/hooks/pre-commit` as both `sh` and `.ps1`
- `baseline` — accept existing findings so you can adopt the tool on a dirty repo

Findings never contain the secret. Every snippet is reduced to its first 6 and
last 4 characters (`AKIAQ7********2RVT`), so scanner output is safe to paste
into a ticket, a PR, or a chat.

## What it does not do

Honest limits, because a security tool that oversells itself gets switched off:

- **No live validation.** secretguard never calls AWS, GitHub, or Slack to check
  whether a credential is real and active. It cannot tell you a key still works.
- **It cannot see a secret that is already gone.** `scan-history` reads existing
  blobs; a credential rewritten by `git filter-repo` or pushed only to a fork
  will not appear.
- **The entropy rule will produce false positives** on minified JavaScript,
  base64-encoded images, and long hex identifiers. Every other detector is
  format-specific and does not have this problem.
- **Detection breadth is bounded by the pattern list.** A credential type with no
  detector — a niche SaaS key, an internal token format — is invisible here.
  Adding it is deliberately cheap; see [CONTRIBUTING.md](CONTRIBUTING.md).
- **Not a DLP product or a compliance scanner.** No policy engine, no dashboard,
  no attestation reports.
- **Not a replacement for rotation.** If secretguard finds something in history,
  the credential is burned. Deleting the commit does not un-leak it.

## Install

```bash
git clone https://github.com/joshua-shane/secretguard && cd secretguard
npm install
npm run build
npm link            # puts `secretguard` on your PATH
```

Requiring Node 20+ and no other binaries is the point: the same command works on
Windows, macOS, and Linux CI runners without a container or a downloaded release.

## Quickstart

Generate the synthetic fixtures first — they are built at run time rather than
committed, so no credential-shaped string ever enters git history:

```bash
npm run fixtures    # writes examples/leaky/, which is gitignored
```

Scan a directory. This is real output from `examples/leaky`, which contains
synthetic format-exact credentials:

```bash
$ secretguard scan examples/leaky --fail-on info
SEVERITY  RULE                     LOCATION                MATCH
───────────────────────────────────────────────────────────────────────────
critical  aws-access-key-id        .env.deploy:5           AWS_ACCESS_KEY_ID=AKIAQ7********2RVT
critical  aws-secret-access-key    .env.deploy:6           AWS_SECRET_ACCESS_KEY="k3Jd9m********M4Jp"
high      gcp-api-key              .env.deploy:8           GCP_API_KEY=AIzaSy********J6kL
critical  github-token             .env.deploy:10          GITHUB_TOKEN=ghp_1F********5Gh1
high      gitlab-personal-token    .env.deploy:11          GITLAB_TOKEN=glpat-********cD6e
high      slack-token              .env.deploy:13          SLACK_BOT_TOKEN=xoxb-1********UvWx
...

40 findings (6 critical) · threshold: info
```

And the same binary against realistic clean code, `examples/clean`:

```bash
$ secretguard scan examples/clean --fail-on info
No findings at or above the configured threshold. (3 files scanned)
```

`examples/clean` exists specifically because naive scanners light up on it: a
`package-lock.json` full of base64 `integrity` hashes, a Kubernetes manifest
referencing `secretKeyRef` by name, `process.env` reads, and documentation that
spells out `AWS_ACCESS_KEY_ID=<your-access-key-id>`. Zero findings there is a
tested property, not a hope — see `tests/false-positives.test.js`.

## Commands

| Command | Purpose |
| --- | --- |
| `scan [path...]` | Scan a working tree (default: `.`) |
| `scan-diff [--stdin]` | Scan staged changes, or a unified diff on stdin |
| `scan-history` | Scan git blobs. Bound it with `--since` and `--max-blobs` |
| `install-hook` | Write `.git/hooks/pre-commit` (`sh` + `.ps1`) |
| `baseline [path...]` | Write `.secretguard.baseline.json` from current findings |

## Flags

| Flag | Values | Default | Notes |
| --- | --- | --- | --- |
| `--format` | `table`, `json`, `sarif`, `annotations` | `table` | `--json` is shorthand for `--format json`; `annotations` emits GitHub Actions workflow commands |
| `--fail-on` | `critical`, `high`, `medium`, `low`, `info` | `high` | Only findings at/above this severity affect the exit code |
| `--config` | path | `.secretguard.json` | Also reads `secretguard.config.json` |
| `--ignore` | glob (repeatable) | — | Added to the built-in excludes |
| `--only-rule` | rule id (repeatable) | — | |
| `--exclude-rule` | rule id (repeatable) | — | |
| `--max-file-size` | bytes | `1048576` | Larger files are skipped and counted in `filesSkipped` |
| `--since` | date | — | `scan-history` only |
| `--max-blobs` | int | `50000` | `scan-history` cost cap |
| `--baseline` | path | `.secretguard.baseline.json` | `scan` reads and `baseline` writes this file; resolved against the current directory, and parent directories are created |
| `--expires-days <n>` | positive integer | none (never expires) | `baseline` only: entries stop suppressing after n days |
| `--reason <text>` | non-empty string | generic text | `baseline` only: recorded against newly added entries |
| `--output` | path | stdout | Writes the formatted report to a file |
| `--quiet`, `--no-color`, `--help`, `--version` | — | | |

### Config file

```json
{
  "failOn": "high",
  "ignore": ["**/fixtures/**", "**/*.snap"],
  "excludeRules": ["high-entropy-assignment"],
  "maxFileSize": 524288,
  "format": "table"
}
```

## Detectors

The full reference — every rule, its severity, confidence, why it matters, and
its remediation — lives in **[docs/RULES.md](docs/RULES.md)**, and that file is
**generated from the rule registry** by `npm run docs:rules`. A rule cannot be
documented without existing, and cannot exist without a remediation string.

| Pack | Detectors | Covers |
| --- | --- | --- |
| Cloud | 6 | AWS access/secret keys, GCP API keys, GCP service-account JSON |
| SaaS | 12 | Stripe, Twilio, SendGrid, Mailgun, Atlassian, Linear, Notion, Mapbox, Google OAuth, Shopify, GitLab |
| AI | 4 | OpenAI, Anthropic, Hugging Face, Databricks |
| Messaging | 4 | Slack bot/user/app tokens, Slack webhooks, Discord, Telegram |
| Packages | 2 | npm, PyPI upload |
| Formats | 3 | PEM private keys, JWTs, `user:pass@host` URLs |
| Generic | 1 | Shannon-entropy assignment (`token = "<random>"`) |

## Exit codes

| Code | Meaning |
| --- | --- |
| `0` | No findings at or above `--fail-on` |
| `1` | Findings at or above the threshold — the build should fail |
| `2` | Usage error or internal failure — **not** a clean result |

`2` matters: a scanner that exits `0` when it crashed tells your CI the code is
clean when it was never scanned.

## GitHub Actions

Publishing SARIF puts findings inline on the diff, with the rule's remediation
text as the annotation.

```yaml
name: secrets
on:
  pull_request:
jobs:
  secretguard:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
        with:
          fetch-depth: 0
      - uses: actions/setup-node@v4
        with:
          node-version: 20
      - run: npm install -g git+https://github.com/joshua-shane/secretguard.git
      - run: secretguard scan-diff --format sarif --output results.sarif --fail-on high
        continue-on-error: true
      - uses: github/codeql-action/upload-sarif@v3
        with:
          sarif_file: results.sarif
```

For a plain gate without code scanning, drop the SARIF step and run
`secretguard scan . --fail-on critical` — exit code `1` fails the job.

### Annotations without the SARIF permission

Uploading SARIF needs `security-events: write`, which is unavailable on forks
from protected branches and on repositories where code scanning is off.
`--format annotations` emits GitHub Actions workflow commands instead, giving
inline PR annotations with only `contents: read`:

```yaml
      - run: secretguard scan-diff --format annotations --fail-on high
```

Each finding prints one `::error file=…,line=…,title=…::message` line; critical
and high map to `error`, medium to `warning`, low and info to `notice`. Values
are escaped per the workflow-command grammar, so a comma or colon in a rule
title cannot truncate the annotation.

## Suppressing findings

Two mechanisms, for two different situations.

**Inline**, for a case a reviewer should see and question:

```js
// secretguard:ignore github-token expired test fixture, rotated 2026-03-01
const fixture = "ghp_…";
```

A directive on its **own line** applies to the **next** line. A directive in a
**trailing comment** applies only to **its own** line. Keeping those separate is
deliberate: an earlier version let a trailing comment also silence the following
line, which hid real secrets.

**Baseline**, for adopting the tool on a repository that already has findings:

```bash
secretguard baseline . --expires-days 90 --reason "SEC-118 rotation programme"
```

The baseline stores fingerprints (rule + file + secret), never the secret
itself, so it is safe to commit. Suppressed findings are counted in the summary
rather than vanishing silently — `40 findings · 3 suppressed`. Do not use it to
accept a live credential; rotate first, then baseline the residue.

Pass `--expires-days` and entries stop suppressing on their own. A baseline with
no expiry is a permanent exemption, and in practice "we are rotating this" turns
into nobody remembering why it was accepted. Expired entries are counted and
reported (`· 2 baseline entry(ies) EXPIRED and no longer suppress`) in the table
summary and in the JSON `summary` object rather than quietly dropping out, so a
shrinking suppressed count is always explained. Omitting `--expires-days` keeps
entries valid indefinitely, which is the right choice for a genuinely false
positive.

`baseline` merges into the existing file instead of replacing it: entries keep
their original reason, `addedAt` and expiry, and only new fingerprints are
appended. Re-running the command is safe and idempotent.

## Development

```bash
npm install
npm run build       # tsc → dist/
npm test            # 55 tests, node:test, fully offline
npm run typecheck
npm run docs:rules  # regenerate docs/RULES.md from the registry
```

Layout: detectors in `src/rules/*` (data + optional validator), matching in
`src/engine.ts`, false-positive gates in `src/entropy.ts` and `src/suppress.ts`,
output shapes in `src/formatters.ts`. Adding a detector is one object in one
array — [CONTRIBUTING.md](CONTRIBUTING.md) walks it through, including the two
fixtures every new rule must ship with.

### Why the leaky fixtures are generated, not committed

A detector is only tested if its fixture is *format-exact*: a GitHub token that
is 35 characters instead of 36 exercises nothing. But committing
credential-shaped literals to a public repository is a bad trade, even when
every value is fabricated — GitHub's Push Protection correctly refuses such a
push, downstream users copy fixtures into real config, and a secret scanner
whose own repository trips secret scanners is hard to trust.

So `scripts/fixture-values.mjs` holds every synthetic value as fragments that are
joined at run time, `scripts/make-fixtures.mjs` writes them into the gitignored
`examples/leaky/`, and `tests/fixtures-contract.test.js` asserts the assembled
length and alphabet of each one. Format-exactness is verified by test rather
than by eye, which is the stronger guarantee anyway.

The cost is that a fragment typo is no longer visible at a glance. That is
precisely what the contract test exists to catch — it found two of them while
this scheme was being written.

## How it compares

All three of these are excellent, widely used tools. The differences are
practical, not qualitative:

| Tool | Difference for secretguard |
| --- | --- |
| [gitleaks](https://github.com/gitleaks/gitleaks) | Go binary, per-release download. secretguard installs from npm with no platform-specific artifact, which matters in Windows-heavy teams and air-gapped CI |
| [detect-secrets](https://github.com/Yelp/detect-secrets) | Python-based, and its baseline design is the direct inspiration for `secretguard baseline`. Requires a Python runtime on the scanning host |
| [trufflehog](https://github.com/trufflesecurity/trufflehog) | Actively verifies credentials against provider APIs, which is a far stronger signal — and requires network egress and provider calls. secretguard runs fully offline by design and therefore cannot claim verification |

If you need verified findings, use trufflehog. If you need a scanner that a
Node shop can `npm install`, drop into a pre-commit hook, and read the source of
in an afternoon, this is that tool.

## License

MIT — see [LICENSE](LICENSE).
