# Changelog

All notable changes to this project are documented here. The format follows
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and this project
adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [0.1.0] - 2026-12-10

First release.

### Added

- **32 detectors** across 7 packs: cloud (AWS, GCP), SaaS (Stripe, Twilio,
  SendGrid, Mailgun, Atlassian, Linear, Notion, Mapbox, Google OAuth, Shopify,
  GitLab), AI (OpenAI, Anthropic, Hugging Face, Databricks), messaging (Slack,
  Discord, Telegram), package registries (npm, PyPI), structural formats (PEM
  private keys, JWTs, credential-bearing URLs), and a Shannon-entropy
  assignment rule.
- **Structural validators** on format-specific rules, so a match must satisfy
  the credential's real alphabet, length, and segment structure — not just a
  prefix.
- `scan` (working tree), `scan-diff` (staged changes or stdin), and
  `scan-history` (bounded git blob walk via `--since` / `--max-blobs`).
- `install-hook` writing both a POSIX `sh` and a PowerShell `pre-commit` hook.
- **SARIF 2.1.0 output** for GitHub code scanning, with rule help text carried
  through as the annotation.
- **Baselining** (`baseline` command) keyed on fingerprints, storing no secret
  material, so the tool can be adopted on a repository that already has
  findings.
- **Inline suppression** directives with distinct own-line (`ignore the next
  line`) and trailing (`ignore this line`) semantics.
- **Redaction everywhere**: no output format can emit a full credential;
  snippets retain only the first 6 and last 4 characters.
- Per-credential deduplication so one secret on one line is reported once, even
  when a specific detector and the entropy rule both match it.
- Generated detector reference: `docs/RULES.md` is produced from the rule
  registry by `npm run docs:rules`, and CI fails if it is stale.
- 38 tests (Node's built-in runner, fully offline), including `examples/clean`
  fixtures asserting zero false positives and `examples/leaky` fixtures
  asserting every detector fires.
- Zero runtime dependencies; TypeScript compiled to ESM.

### Known limitations

- Credentials are never validated against provider APIs, so secretguard cannot
  confirm a key is live.
- The entropy rule false-positives on minified JavaScript, base64 images, and
  long hex identifiers.
- Detection breadth is bounded by the pattern list; unlisted token formats are
  invisible.

[0.1.0]: https://github.com/joshua-shane/secretguard/releases/tag/v0.1.0
