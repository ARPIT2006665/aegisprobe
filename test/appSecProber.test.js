import test from 'node:test';
import assert from 'node:assert/strict';
import { inspectJwtToken, probeAppSec } from '../src/scanners/appSecProber.js';
import { startVulnerableTarget } from '../src/demo/vulnerableTarget.js';

test('inspectJwtToken flags alg:none and missing exp', () => {
  const hdr = Buffer.from(JSON.stringify({ alg: 'none', typ: 'JWT' })).toString('base64url');
  const pay = Buffer.from(JSON.stringify({ sub: 'admin' })).toString('base64url');
  const findings = inspectJwtToken(`${hdr}.${pay}.`, 'unit-test');

  const ids = new Set(findings.map((f) => f.id));
  assert.ok(ids.has('JWT-ALG-NONE'));
  assert.ok(ids.has('JWT-MISSING-EXP'));
});

test('probeAppSec detects open redirect, GraphQL introspection, and weak JWT on vulnerable target', async () => {
  const demo = await startVulnerableTarget({ port: 0 });
  try {
    const res = await probeAppSec(demo.url);
    const ids = new Set(res.findings.map((f) => f.id));

    assert.ok(ids.has('APPSEC-OPEN-REDIRECT'));
    assert.ok(ids.has('APPSEC-GRAPHQL-INTROSPECTION'));
    assert.ok(ids.has('JWT-WEAK-HMAC-SECRET'));
    assert.ok(ids.has('JWT-MISSING-EXP'));
  } finally {
    await demo.close();
  }
});
