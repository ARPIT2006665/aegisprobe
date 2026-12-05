import fs from 'node:fs/promises';
import os from 'node:os';
import path from 'node:path';
import { execFile } from 'node:child_process';
import { promisify } from 'node:util';
import test from 'node:test';
import assert from 'node:assert/strict';
import {
  getPreCommitHookStatus,
  installPreCommitHook,
  uninstallPreCommitHook,
} from '../src/core/gitHook.js';
import { scanStagedDiff } from '../src/scanners/secretScanner.js';

const execFileAsync = promisify(execFile);

test('gitHook installs/uninstalls pre-commit hook and scanStagedDiff catches staged secrets', async () => {
  const tmpRepo = await fs.mkdtemp(path.join(os.tmpdir(), 'aegis-hook-'));
  try {
    await execFileAsync('git', ['init', tmpRepo]);
    const installRes = await installPreCommitHook(tmpRepo);
    assert.equal(installRes.installed, true);

    const status = await getPreCommitHookStatus(tmpRepo);
    assert.equal(status.installed, true);

    const fakeAws = ['AKIA', 'HOOKTEST', '99887766'].join('');
    await fs.writeFile(path.join(tmpRepo, 'leaked.env'), `AWS_KEY=${fakeAws}\n`, 'utf8');
    await execFileAsync('git', ['-C', tmpRepo, 'add', 'leaked.env']);

    const stagedRes = await scanStagedDiff(tmpRepo);
    assert.equal(stagedRes.filesScanned, 1);
    assert.ok(stagedRes.findings.some((f) => f.id === 'SEC-AWS-ACCESS-KEY'));

    const uninst = await uninstallPreCommitHook(tmpRepo);
    assert.equal(uninst.removed, true);
  } finally {
    await fs.rm(tmpRepo, { recursive: true, force: true });
  }
});
