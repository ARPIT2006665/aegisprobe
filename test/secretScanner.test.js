import fs from 'node:fs/promises';
import os from 'node:os';
import path from 'node:path';
import test from 'node:test';
import assert from 'node:assert/strict';
import { redactSecret, scanDirectory, scanText } from '../src/scanners/secretScanner.js';

test('scanText detects multiple credential types, redacts secrets, and ignores placeholders', () => {
  // Dynamically constructed synthetic tokens so repository source never stores literal key signatures
  const aws = ['AKIA', 'TEST9988', '77665544'].join('');
  const stripe = ['sk', '_live_', '51TestStripeSecretKeyKx9Qm2Pv7Lr4Nw'].join('');
  const dbUri = ['postgres://', 'svcuser', ':', 'SuperSecret99!', '@db.internal:5432/prod'].join('');
  const placeholder = 'api_key = "your_api_key_placeholder"';

  const content = [
    `AWS_ACCESS_KEY_ID=${aws}`,
    `STRIPE=${stripe}`,
    `DB=${dbUri}`,
    placeholder,
  ].join('\n');

  const res = scanText(content, { source: 'config.env' });
  const ruleIds = new Set(res.matches.map((m) => m.ruleId));

  assert.ok(ruleIds.has('SEC-AWS-ACCESS-KEY'));
  assert.ok(ruleIds.has('SEC-STRIPE-LIVE-KEY'));
  assert.ok(ruleIds.has('SEC-DB-URI-CREDS'));
  assert.equal(res.matches.some((m) => m.redacted.includes('placeholder')), false);

  for (const m of res.matches) {
    assert.ok(m.redacted.includes('****'));
    assert.equal(m.redacted.includes(stripe), false);
  }
});

test('redactSecret masks middle section safely', () => {
  assert.equal(redactSecret('abcdefgh'), 'ab****');
  assert.equal(redactSecret('1234567890abcdef'), '12345****cdef');
});

test('scanDirectory scans nested files while skipping node_modules', async () => {
  const tmpDir = await fs.mkdtemp(path.join(os.tmpdir(), 'aegis-sec-'));
  try {
    const token = ['ghp', '_', 'SyntheticTokenKx9Qm2Pv7Lr4Nw8Ty3Bc6Hj5'].join('');
    await fs.mkdir(path.join(tmpDir, 'src'), { recursive: true });
    await fs.mkdir(path.join(tmpDir, 'node_modules', 'pkg'), { recursive: true });
    await fs.writeFile(path.join(tmpDir, 'src', 'app.js'), `const tok = "${token}";\n`, 'utf8');
    await fs.writeFile(path.join(tmpDir, 'node_modules', 'pkg', 'index.js'), `const tok = "${token}";\n`, 'utf8');

    const res = await scanDirectory(tmpDir);
    assert.equal(res.filesScanned, 1);
    assert.equal(res.findings.length, 1);
    assert.equal(res.findings[0].location, 'src/app.js:1');
  } finally {
    await fs.rm(tmpDir, { recursive: true, force: true });
  }
});
