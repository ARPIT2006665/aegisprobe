import test from 'node:test';
import assert from 'node:assert/strict';
import { analyzeLogText, SAMPLE_ATTACK_LOG } from '../src/scanners/logAnalyzer.js';

test('analyzeLogText detects SQLi, XSS, path traversal, RCE, scanners, and brute-force bursts', () => {
  const res = analyzeLogText(SAMPLE_ATTACK_LOG, { source: 'sample.log' });
  assert.equal(res.linesAnalyzed, 14);
  const ids = new Set(res.findings.map((f) => f.id));

  assert.ok(ids.has('SIEM-SQLI-PROBE'));
  assert.ok(ids.has('SIEM-XSS-PROBE'));
  assert.ok(ids.has('SIEM-PATH-TRAVERSAL'));
  assert.ok(ids.has('SIEM-CMD-INJECTION'));
  assert.ok(ids.has('SIEM-SCANNER-SQLMAP'));
  assert.ok(ids.has('SIEM-SCANNER-NUCLEI'));
  assert.ok(ids.has('SIEM-BRUTEFORCE-192_0_2_99'));
  assert.ok(ids.has('SIEM-BRUTEFORCE-203_0_113_55'));
});

test('analyzeLogText supports structured JSON log lines', () => {
  const jsonLog = JSON.stringify({
    ip: '10.0.0.5',
    method: 'GET',
    url: '/users?id=1 UNION SELECT password FROM admins',
    status: 500,
    userAgent: 'nikto',
  });
  const res = analyzeLogText(jsonLog);
  const ids = new Set(res.findings.map((f) => f.id));
  assert.ok(ids.has('SIEM-SQLI-PROBE'));
  assert.ok(ids.has('SIEM-SCANNER-NIKTO'));
});
