import fs from 'node:fs/promises';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

const __filename = fileURLToPath(import.meta.url);
const __dirname = path.dirname(__filename);
const AEGIS_BIN_PATH = path.resolve(__dirname, '..', '..', 'bin', 'aegis.js');
const HOOK_MARKER = '# AEGISPROBE-PRE-COMMIT-HOOK';

/**
 * Installs a fast pre-commit secret guard hook into `<repoDir>/.git/hooks/pre-commit`.
 * @param {string} [repoDir='.']
 * @param {{ force?: boolean }} [options]
 */
export async function installPreCommitHook(repoDir = '.', options = {}) {
  const resolvedRepo = path.resolve(repoDir);
  const hooksDir = path.join(resolvedRepo, '.git', 'hooks');
  const hooksStat = await fs.stat(hooksDir).catch(() => null);
  if (!hooksStat || !hooksStat.isDirectory()) {
    throw new Error(`Not a Git repository (missing .git/hooks): "${resolvedRepo}"`);
  }

  const hookPath = path.join(hooksDir, 'pre-commit');
  const existing = await fs.readFile(hookPath, 'utf8').catch(() => null);
  if (existing !== null && !existing.includes(HOOK_MARKER) && !options.force) {
    throw new Error(`Existing custom pre-commit hook found at "${hookPath}". Pass --force to overwrite.`);
  }

  const binUnixPath = AEGIS_BIN_PATH.replace(/\\/g, '/');
  const script = `#!/bin/sh
${HOOK_MARKER}
# Installed by AegisProbe to block HIGH/CRITICAL secrets before git commit completes.
node "${binUnixPath}" secrets . --staged --no-save --fail-on high --no-color
status=$?
if [ $status -eq 2 ]; then
  echo ""
  echo "[AegisProbe] Commit blocked: potential secret(s) detected in staged diff."
  echo "Review findings above or remove credentials before committing."
  exit 1
fi
exit $status
`;

  await fs.writeFile(hookPath, script, { encoding: 'utf8', mode: 0o755 });
  await fs.chmod(hookPath, 0o755).catch(() => {});

  return {
    installed: true,
    hookPath,
    repoDir: resolvedRepo,
  };
}

/**
 * Removes an AegisProbe-managed pre-commit hook from `<repoDir>/.git/hooks/pre-commit`.
 * @param {string} [repoDir='.']
 */
export async function uninstallPreCommitHook(repoDir = '.') {
  const resolvedRepo = path.resolve(repoDir);
  const hookPath = path.join(resolvedRepo, '.git', 'hooks', 'pre-commit');
  const existing = await fs.readFile(hookPath, 'utf8').catch(() => null);
  if (existing === null) {
    return { removed: false, reason: 'No pre-commit hook installed.', hookPath };
  }
  if (!existing.includes(HOOK_MARKER)) {
    throw new Error(`Pre-commit hook at "${hookPath}" is not managed by AegisProbe.`);
  }
  await fs.unlink(hookPath);
  return { removed: true, hookPath };
}

/**
 * Checks whether the AegisProbe pre-commit hook is installed in `<repoDir>`.
 * @param {string} [repoDir='.']
 */
export async function getPreCommitHookStatus(repoDir = '.') {
  const resolvedRepo = path.resolve(repoDir);
  const hookPath = path.join(resolvedRepo, '.git', 'hooks', 'pre-commit');
  const existing = await fs.readFile(hookPath, 'utf8').catch(() => null);
  return {
    repoDir: resolvedRepo,
    hookPath,
    installed: Boolean(existing && existing.includes(HOOK_MARKER)),
    customHookPresent: Boolean(existing && !existing.includes(HOOK_MARKER)),
  };
}
