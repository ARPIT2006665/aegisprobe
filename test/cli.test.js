import fs from 'node:fs/promises';
import os from 'node:os';
import path from 'node:path';
import { execFile } from 'node:child_process';
import { promisify } from 'node:util';
import { fileURLToPath } from 'node:url';
import test from 'node:test';
import assert from 'node:assert/strict';
import { startVulnerableTarget } from '../src/demo/vulnerableTarget.js';

const execFileAsync = promisify(execFile);
const __filename = fileURLToPath(import.meta.url);
const ROOT_DIR = path.resolve(path.dirname(__filename), '..');
const BIN_PATH = path.join(ROOT_DIR, 'bin', 'aegis.js');

test('CLI demo --self-test executes end-to-end scan and outputs security report', async () => {
  const { stdout } = await execFileAsync(process.execPath, [BIN_PATH, 'demo', '--self-test', '--no-color']);
  assert.ok(stdout.includes('AEGISPROBE SECURITY REPORT'));
  assert.ok(stdout.includes('CORS Arbitrary Origin Reflection'));
});

test('CLI secrets returns exit code 2 when --fail-on high triggers and writes SARIF', async () => {
  const tmpDir = await fs.mkdtemp(path.join(os.tmpdir(), 'aegis-cli-'));
  const sarifOut = path.join(tmpDir, 'out.sarif.json');
  try {
    const aws = ['AKIA', 'CLITEST0', '11223344'].join('');
    await fs.writeFile(path.join(tmpDir, 'leak.txt'), `key=${aws}\n`, 'utf8');

    let exitCode = 0;
    try {
      await execFileAsync(process.execPath, [
        BIN_PATH,
        'secrets',
        tmpDir,
        '--no-save',
        '--format',
        'sarif',
        '--output',
        sarifOut,
        '--fail-on',
        'high',
      ]);
    } catch (err) {
      exitCode = err.code;
    }

    assert.equal(exitCode, 2);
    const sarifContent = JSON.parse(await fs.readFile(sarifOut, 'utf8'));
    assert.equal(sarifContent.version, '2.1.0');
    assert.equal(sarifContent.runs[0].results[0].ruleId, 'SEC-AWS-ACCESS-KEY');
  } finally {
    await fs.rm(tmpDir, { recursive: true, force: true });
  }
});

test('CLI logs --demo and deps run cleanly without errors', async () => {
  const { stdout: logsOut } = await execFileAsync(process.execPath, [
    BIN_PATH,
    'logs',
    '--demo',
    '--no-save',
    '--no-color',
  ]);
  assert.ok(logsOut.includes('SQL Injection Attack Payload'));

  const { stdout: depsOut } = await execFileAsync(process.execPath, [
    BIN_PATH,
    'deps',
    ROOT_DIR,
    '--no-save',
    '--no-color',
  ]);
  assert.ok(depsOut.includes('AEGISPROBE SECURITY REPORT'));
  assert.ok(depsOut.includes('Manifests: package.json'));

  const tmpSast = await fs.mkdtemp(path.join(os.tmpdir(), 'aegis-cli-sast-'));
  try {
    await fs.writeFile(path.join(tmpSast, 'danger.js'), 'export function run(x) { return eval(x); }\n', 'utf8');
    const { stdout: sastMd } = await execFileAsync(process.execPath, [
      BIN_PATH,
      'sast',
      tmpSast,
      '--no-save',
      '--format',
      'md',
    ]);
    assert.ok(sastMd.includes('# AegisProbe Security Assessment Report'));
    assert.ok(sastMd.includes('SAST-JS-CODE-EXEC'));

    const { stdout: sbomOut } = await execFileAsync(process.execPath, [
      BIN_PATH,
      'sbom',
      ROOT_DIR,
      '--no-save',
    ]);
    const sbomJson = JSON.parse(sbomOut);
    assert.equal(sbomJson.bomFormat, 'CycloneDX');
    assert.equal(sbomJson.specVersion, '1.5');
  } finally {
    await fs.rm(tmpSast, { recursive: true, force: true });
  }
});

test('CLI bounty command filters OOS noise into H1 draft and enforces --scope rules', async () => {
  const demo = await startVulnerableTarget({ port: 0, host: '127.0.0.1' });
  try {
    const { stdout } = await execFileAsync(process.execPath, [
      BIN_PATH,
      'bounty',
      demo.url,
      '--ports',
      String(demo.port),
      '--scope',
      '127.0.0.1',
      '--no-save',
    ]);
    assert.ok(stdout.includes('# HackerOne Submission Draft'));
    assert.ok(stdout.includes('Bounty Verification Tip'));
    assert.equal(stdout.includes('HDR-MISSING-CSP'), false);
  } finally {
    await demo.close();
  }

  let blockedErr = '';
  let blockedCode = 0;
  try {
    await execFileAsync(process.execPath, [
      BIN_PATH,
      'scan',
      'http://unauthorized.outside.test',
      '--scope',
      '*.authorized.test',
      '--no-save',
    ]);
  } catch (err) {
    blockedCode = err.code || 1;
    blockedErr = String(err.stderr || err.message || '');
  }
  assert.notEqual(blockedCode, 0);
  assert.match(blockedErr, /Scope Policy Blocked Scan/);
});
