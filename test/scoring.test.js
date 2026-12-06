import test from 'node:test';
import assert from 'node:assert/strict';
import { calculateSecurityScore, compareScanReports, createFinding, sortFindings } from '../src/core/scoring.js';

test('calculateSecurityScore computes grades, counts, and clamped scores', () => {
  const clean = calculateSecurityScore([
    createFinding({ id: 'I1', category: 'Info', title: 'Note', severity: 'INFO', description: 'ok' }),
  ]);
  assert.equal(clean.score, 100);
  assert.equal(clean.grade, 'A+');
  assert.equal(clean.riskLevel, 'MINIMAL');

  const risky = calculateSecurityScore([
    createFinding({ id: 'C1', category: 'CORS', title: 'Crit', severity: 'CRITICAL', description: 'bad' }),
    createFinding({ id: 'H1', category: 'TLS', title: 'High', severity: 'HIGH', description: 'bad' }),
    createFinding({ id: 'M1', category: 'HTTP', title: 'Med', severity: 'MEDIUM', description: 'meh' }),
  ]);
  assert.equal(risky.score, 60);
  assert.equal(risky.grade, 'C');
  assert.equal(risky.riskLevel, 'CRITICAL');
  assert.equal(risky.counts.CRITICAL, 1);
  assert.equal(risky.counts.HIGH, 1);
  assert.equal(risky.counts.MEDIUM, 1);
});

test('sortFindings orders CRITICAL -> HIGH -> MEDIUM -> LOW -> INFO', () => {
  const items = [
    createFinding({ id: '1', category: 'A', title: 'Low', severity: 'LOW', description: '' }),
    createFinding({ id: '2', category: 'A', title: 'Crit', severity: 'CRITICAL', description: '' }),
    createFinding({ id: '3', category: 'A', title: 'Info', severity: 'INFO', description: '' }),
    createFinding({ id: '4', category: 'A', title: 'High', severity: 'HIGH', description: '' }),
  ];
  const sorted = sortFindings(items);
  assert.deepEqual(
    sorted.map((f) => f.severity),
    ['CRITICAL', 'HIGH', 'LOW', 'INFO'],
  );
});

test('compareScanReports computes scoreDelta, new, fixed, and unchanged findings', () => {
  const f1 = createFinding({ id: 'A1', category: 'HTTP', title: 'Missing CSP', severity: 'MEDIUM', description: '' });
  const f2 = createFinding({ id: 'A2', category: 'CORS', title: 'CORS', severity: 'CRITICAL', description: '' });
  const f3 = createFinding({ id: 'A3', category: 'TLS', title: 'Weak TLS', severity: 'HIGH', description: '' });

  const baseline = { id: 'b1', summary: calculateSecurityScore([f1, f2]), findings: [f1, f2] };
  const current = { id: 'c1', summary: calculateSecurityScore([f1, f3]), findings: [f1, f3] };

  const diff = compareScanReports(current, baseline);
  assert.equal(diff.newCount, 1);
  assert.equal(diff.fixedCount, 1);
  assert.equal(diff.unchangedCount, 1);
  assert.equal(diff.scoreDelta, current.summary.score - baseline.summary.score);
  assert.equal(diff.newFindings[0].id, 'A3');
  assert.equal(diff.fixedFindings[0].id, 'A2');
});

test('createFinding enriches CVSS v3.1 metadata and safe PoC fields while sortFindings tie-breaks by CVSS score', () => {
  const cors = createFinding({
    id: 'CORS-ARBITRARY-ORIGIN-CREDS',
    category: 'Access Control',
    title: 'CORS Reflection',
    severity: 'CRITICAL',
    description: 'Reflects origin with credentials.',
    location: 'https://example.test/api',
  });
  assert.equal(cors.cvss.version, '3.1');
  assert.ok(cors.cvss.score >= 9.0);
  assert.ok(cors.impact.length > 0);
  assert.ok(cors.fixSnippet.includes('cors('));
  assert.ok(Array.isArray(cors.stepsToReproduce) && cors.stepsToReproduce.length >= 2);
  assert.ok(cors.poc?.curl?.includes('Origin: https://evil.aegisprobe.invalid'));
  assert.equal(cors.bounty.signal, 'PAYOUT_CANDIDATE');
  assert.ok(cors.bounty.vrt.includes('Cross-Origin Resource Sharing'));

  const noise = createFinding({
    id: 'HDR-MISSING-HSTS',
    category: 'HTTP',
    title: 'Missing HSTS',
    severity: 'LOW',
    description: 'Missing HSTS.',
  });
  const scored = calculateSecurityScore([cors, noise]);
  assert.deepEqual(scored.bountySummary, { payoutLeads: 1, chainable: 0, noiseOos: 1 });

  const lowerCrit = createFinding({
    id: 'CUSTOM-LOW-CRIT',
    category: 'Custom',
    title: 'Lower Crit',
    severity: 'CRITICAL',
    cvss: 'CVSS:3.1/AV:L/AC:H/PR:H/UI:R/S:U/C:H/I:H/A:H',
    description: 'Local critical.',
  });
  const higherCrit = createFinding({
    id: 'SAST-JS-CMD-INJECTION',
    category: 'SAST',
    title: 'Higher Crit',
    severity: 'CRITICAL',
    description: 'Remote critical.',
  });
  const sorted = sortFindings([lowerCrit, higherCrit]);
  assert.equal(sorted[0].id, 'SAST-JS-CMD-INJECTION');
});
