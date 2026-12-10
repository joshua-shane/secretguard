# Example fixtures

Two directories, testing the two properties that matter for a scanner.

## `clean/` — committed

Realistic code that a naive scanner flags and secretguard must **not**. This is
the false-positive contract, asserted by `tests/false-positives.test.js`:

- a `package-lock.json` full of base64 `integrity` hashes
- a Kubernetes manifest referencing `secretKeyRef` names
- `process.env` reads and `<your-access-key-id>` documentation placeholders
- non-secret identifiers that share the shape space of real credentials
  (UUIDs, build hashes, hex digests)

Zero findings here is a tested property. If you add a detector that fires on
these files, tighten the validator rather than adding an exclusion.

## `leaky/` — generated, gitignored

Synthetic credentials in exactly the formats real ones take, so every detector
has something to find. **Nothing in this directory is a live credential**, and
nothing here has ever authenticated anywhere.

It is generated rather than committed on purpose:

1. GitHub Push Protection cannot distinguish a fabricated format-exact token
   from a stolen one, and correctly blocks such a push. Disabling it on the
   repository would be the wrong lesson for a security tool to encode.
2. People copy fixtures out of repositories into real configuration.
3. A secret scanner whose own repo trips secret scanners is hard to trust.

Recreate it with:

```bash
npm run fixtures
```

Values are assembled from fragments in `scripts/fixture-values.mjs`, and
`tests/fixtures-contract.test.js` asserts each one's length and alphabet, so
fragmentation cannot quietly produce a fixture that no longer matches its
format. `npm test` runs the generator automatically, and CI does too.

**Do not add live credentials here to "test" the scanner.** If you have a real
captured secret, scan a local working copy and then rotate the credential —
committing it, even after rotation, puts it in permanent public history.
