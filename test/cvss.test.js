import test from 'node:test';
import assert from 'node:assert/strict';
import {
  calculateCvss31Score,
  parseCvss31Vector,
  resolveFindingCvss,
  scoreToSeverity,
} from '../src/core/cvss.js';

test('parseCvss31Vector parses valid vectors and rejects malformed inputs', () => {
  const parsed = parseCvss31Vector('CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H');
  assert.equal(parsed.AV, 'N');
  assert.equal(parsed.S, 'U');
  assert.equal(parsed.C, 'H');

  assert.throws(() => parseCvss31Vector('bad-vector'), /Invalid CVSS/);
  assert.throws(() => parseCvss31Vector('CVSS:3.1/AV:N/AC:L'), /Missing CVSS metric/);
});

test('calculateCvss31Score matches FIRST.org CVSS v3.1 scores', () => {
  const maxCrit = calculateCvss31Score('CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H');
  assert.equal(maxCrit.score, 9.8);
  assert.equal(maxCrit.severity, 'CRITICAL');

  const changedScopeCrit = calculateCvss31Score('CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:C/C:H/I:H/A:N');
  assert.equal(changedScopeCrit.score, 9.3);
  assert.equal(changedScopeCrit.severity, 'CRITICAL');

  const zeroImpact = calculateCvss31Score('CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:N');
  assert.equal(zeroImpact.score, 0.0);
  assert.equal(zeroImpact.severity, 'INFO');

  assert.equal(scoreToSeverity(7.5), 'HIGH');
  assert.equal(scoreToSeverity(5.3), 'MEDIUM');
  assert.equal(scoreToSeverity(3.1), 'LOW');
});

test('resolveFindingCvss maps finding rules, custom vectors, and skips INFO', () => {
  const cors = resolveFindingCvss({ id: 'CORS-ARBITRARY-ORIGIN-CREDS', severity: 'CRITICAL' });
  assert.equal(cors.version, '3.1');
  assert.equal(cors.score, 9.3);
  assert.equal(cors.severity, 'CRITICAL');

  const custom = resolveFindingCvss({
    id: 'CUSTOM-RULE',
    severity: 'MEDIUM',
    cvss: 'CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:L/I:N/A:N',
  });
  assert.equal(custom.score, 5.3);
  assert.equal(custom.severity, 'MEDIUM');

  assert.equal(resolveFindingCvss({ id: 'ANY-INFO', severity: 'INFO' }), null);
});
