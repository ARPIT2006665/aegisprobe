import test from 'node:test';
import assert from 'node:assert/strict';
import { auditJwksDocument, inspectJwtToken, probeAppSec } from '../src/scanners/appSecProber.js';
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
    const res = await probeAppSec(demo.url, {
      enableRace: true,
      sampleBody: '<form method="POST" action="/transfer"><input name="amount"></form>',
    });
    const ids = new Set(res.findings.map((f) => f.id));

    assert.ok(ids.has('APPSEC-OPEN-REDIRECT'));
    assert.ok(ids.has('APPSEC-GRAPHQL-INTROSPECTION'));
    assert.ok(ids.has('JWT-WEAK-HMAC-SECRET'));
    assert.ok(ids.has('JWT-MISSING-EXP'));
    assert.ok(ids.has('JWKS-WEAK-RSA-KEY'));
    assert.ok(ids.has('APPSEC-MISSING-CSRF-TOKEN'));
    assert.ok(ids.has('APPSEC-RACE-CONDITION'));
  } finally {
    await demo.close();
  }
});

test('inspectJwtToken detects kid traversal, external jku/x5u, inline jwk, and auditJwksDocument flags leaked private fields', () => {
  const b64 = (obj) => Buffer.from(JSON.stringify(obj)).toString('base64url');
  const futureExp = Math.floor(Date.now() / 1000) + 3600;
  const suspiciousToken = `${b64({
    alg: 'RS256',
    typ: 'JWT',
    kid: '../../etc/passwd',
    jku: 'http://127.0.0.1:8080/jwks.json',
    jwk: { kty: 'RSA', n: 'AQAB', e: 'AQAB' },
  })}.${b64({ sub: 'user', exp: futureExp })}.sig`;

  const jwtIds = new Set(inspectJwtToken(suspiciousToken, 'unit-test', { targetHost: 'app.example' }).map((f) => f.id));
  assert.ok(jwtIds.has('JWT-SUSPICIOUS-KID'));
  assert.ok(jwtIds.has('JWT-EXTERNAL-JKU'));
  assert.ok(jwtIds.has('JWT-EMBEDDED-JWK'));

  const jwksIds = new Set(
    auditJwksDocument({
      keys: [{ kty: 'RSA', kid: 'k1', n: Buffer.alloc(128, 3).toString('base64url'), e: 'AQAB', d: 'leaked' }],
    }).map((f) => f.id),
  );
  assert.ok(jwksIds.has('JWKS-PRIVATE-KEY-LEAK'));
  assert.ok(jwksIds.has('JWKS-WEAK-RSA-KEY'));
});
