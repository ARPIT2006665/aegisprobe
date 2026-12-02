import test from 'node:test';
import assert from 'node:assert/strict';
import { calculateSecurityScore, createFinding, sortFindings } from '../src/core/scoring.js';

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
