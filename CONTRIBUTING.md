# Contributing

## Adding a detector

One detector is one object in one array in `src/rules/`. Rules are data plus an
optional validator, so most additions do not touch the engine at all.

```ts
{
  id: "acme-api-key",
  title: "Acme API key",
  severity: "high",
  confidence: "high",
  description: "What this credential can do, in one sentence.",
  remediation: "Where to revoke it, and what to use instead.",
  referenceUrl: "https://developers.acme.com/auth",
  pattern: /\b(acme_live_[A-Za-z0-9]{32})\b/g,
  validate: ({ match }) => isHexLen(match, "acme_live_", 32),
}
```

Registry invariants, all enforced by a test:

1. **The pattern must carry `/g`.** The engine clones `pattern.source` and
   `pattern.flags`; without `/g` the registry throws at import time.
2. **`id` is kebab-case and unique.** It appears in baselines and SARIF, so
   renaming one is a breaking change.
3. **`referenceUrl` must be `https://`.**
4. **`remediation` must be real advice** (>20 chars). "Rotate the key" is not it.
5. **Set `secretGroup`** when capture group 1 is context rather than the secret.
   A URL rule whose group 1 is the scheme would otherwise redact and fingerprint
   on the word `postgres`, collapsing every database URL into one finding.
6. **Set `multiline: true`** if the pattern can span newlines — anything using
   `[\s\S]`, or a JSON body where keys sit on separate lines. The engine scans
   line by line unless this is set, so an unset flag means the rule never fires
   on a real file.

## Required fixtures

Every detector ships both directions, or the change is not complete:

- `examples/leaky/*` — a synthetic, **format-exact** credential that must fire.
  `tests/false-positives.test.js` asserts every rule in the registry fires at
  least once across these files, so a rule with no fixture fails the build.
- `examples/clean/*` — realistic code with a similar shape that must **not**
  fire. If your rule produces a finding here, tighten the validator rather than
  adding an exclusion.

Mark every fixture value as synthetic in a comment. Lengths matter: a token that
is one character short of the real format tests nothing, and validators are
where off-by-one errors hide.

## Suppressing false positives

Prefer fixing the detector. If a shape is genuinely ambiguous, lower its
`confidence` to `low` — the engine then skips matches found on comment lines.
Reaching for `--exclude-rule` in CI config is a signal the rule needs work.

## Checks before opening a PR

```bash
npm run typecheck
npm test            # must stay fully offline
npm run docs:rules  # commit the regenerated docs/RULES.md
node dist/cli.js scan examples/leaky --fail-on info
node dist/cli.js scan examples/clean --fail-on info   # must exit 0
```

## Bug reports

For a false negative, include the credential **shape** with the variable parts
masked, not a live secret. For a false positive, include the file's first lines
and what the value actually is. Reproducible fixtures get fixed fastest — a PR
adding the missing `examples/clean` case is the ideal report.
