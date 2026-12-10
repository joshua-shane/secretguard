/**
 * install-hook: writes a POSIX pre-commit hook AND a PowerShell variant.
 * Both run `secretguard scan-diff` against staged changes. Existing hooks
 * are preserved as pre-commit.secretguard-local.bak and chained.
 */
import { promises as fs } from "node:fs";
import * as path from "node:path";

export const SH_HOOK = `#!/bin/sh
# secretguard pre-commit hook (installed by secretguard install-hook).
# Scans staged changes for secrets. Set SG=0 to skip on a commit:
#   SG=0 git commit ...
set -e
[ "$SG" = "0" ] && exit 0

if command -v secretguard >/dev/null 2>&1; then
  SG_BIN="secretguard"
elif [ -x "./node_modules/.bin/secretguard" ]; then
  SG_BIN="./node_modules/.bin/secretguard"
elif [ -x "./node_modules/.bin/secretguard.cmd" ]; then
  SG_BIN="./node_modules/.bin/secretguard.cmd"
else
  echo "secretguard: not found. Install with: npm i -D secretguard" >&2
  exit 1
fi

git diff --cached -U0 --no-color --find-renames | "$SG_BIN" scan-diff --stdin
`;

export const PS_HOOK = `# secretguard pre-commit hook (PowerShell; used by Git for Windows when
# core.hooksPath points here or when run manually: powershell -f .git/hooks/pre-commit.ps1)
# Skip on one commit with:  $env:SG="0"; git commit ...
if ($env:SG -eq "0") { exit 0 }

$bin = $null
if (Get-Command secretguard -ErrorAction SilentlyContinue) {
  $bin = "secretguard"
} elseif (Test-Path ".\\node_modules\\.bin\\secretguard.cmd") {
  $bin = ".\\node_modules\\.bin\\secretguard.cmd"
} else {
  Write-Error "secretguard: not found. Install with: npm i -D secretguard"
  exit 2
}

$diff = & git diff --cached -U0 --no-color --find-renames
if ($LASTEXITCODE -ne 0) { exit 2 }
$out = $diff | & $bin scan-diff --stdin --format table
$code = $LASTEXITCODE
if ($code -ne 0) {
  Write-Host $out
  Write-Error "secretguard blocked this commit. Use 'secretguard baseline' to accept known findings."
  exit $code
}
exit 0
`;

export interface InstallHookResult {
  shPath: string;
  psPath: string;
  backedUp: boolean;
}

export async function installHooks(gitDir: string): Promise<InstallHookResult> {
  const hooksDir = path.join(gitDir, "hooks");
  await fs.mkdir(hooksDir, { recursive: true });
  const shPath = path.join(hooksDir, "pre-commit");
  const psPath = path.join(hooksDir, "pre-commit.ps1");

  let backedUp = false;
  try {
    const existing = await fs.readFile(shPath, "utf8");
    if (!existing.includes("secretguard")) {
      await fs.writeFile(`${shPath}.secretguard-local.bak`, existing, "utf8");
      // Chain: run the user's original hook first.
      const chained =
        SH_HOOK +
        `\n# chained original hook:\nif [ -x "${shPath}.secretguard-local.bak" ]; then "${shPath}.secretguard-local.bak" || exit $?; fi\n`;
      await fs.writeFile(shPath, chained, "utf8");
      await fs.chmod(shPath, 0o755);
      backedUp = true;
    }
  } catch (err: unknown) {
    const e = err as NodeJS.ErrnoException;
    if (e.code !== "ENOENT") throw err;
    await fs.writeFile(shPath, SH_HOOK, "utf8");
    await fs.chmod(shPath, 0o755).catch(() => undefined);
  }
  await fs.writeFile(psPath, PS_HOOK, "utf8");
  return { shPath, psPath, backedUp };
}

/** Find the .git directory for a workspace (handles worktrees via file). */
export async function findGitDir(start: string): Promise<string | null> {
  let dir = path.resolve(start);
  for (;;) {
    const candidate = path.join(dir, ".git");
    try {
      const st = await fs.stat(candidate);
      if (st.isDirectory()) return candidate;
      if (st.isFile()) {
        const raw = await fs.readFile(candidate, "utf8");
        const m = /^gitdir:\s*(.+)$/m.exec(raw);
        if (m) return path.resolve(dir, m[1].trim());
      }
    } catch {
      /* keep walking up */
    }
    const parent = path.dirname(dir);
    if (parent === dir) return null;
    dir = parent;
  }
}
