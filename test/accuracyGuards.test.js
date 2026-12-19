import test from 'node:test';
import assert from 'node:assert/strict';
import { createFinding, calculateSecurityScore } from '../src/core/scoring.js';
import { calibrateVectorToSeverity, calculateCvss31Score, resolveFindingCvss } from '../src/core/cvss.js';
import { parseTarget } from '../src/core/targetParser.js';
import { runTargetScan } from '../src/core/orchestrator.js';
import { startVulnerableTarget } from '../src/demo/vulnerableTarget.js';
import { parseArgs, detectIntent } from '../src/cli.js';

test('catalog CVSS is calibrated so severity label and CVSS band never contradict', () => {
  const env = resolveFindingCvss({ id: 'EXPOSED-ENV-FILE', severity: 'CRITICAL' });
  assert.equal(env.severity, 'CRITICAL');
  assert.equal(env.source, 'calibrated');
  assert.ok(env.catalogVector);

  const exact = resolveFindingCvss({ id: 'CORS-ARBITRARY-ORIGIN-CREDS', severity: 'CRITICAL' });
  assert.equal(exact.source, 'catalog');

  for (const sev of ['CRITICAL', 'HIGH', 'MEDIUM', 'LOW']) {
    const v = calibrateVectorToSeverity('CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:L/I:N/A:N', sev);
    assert.equal(calculateCvss31Score(v).severity, sev);
  }
});

test('explicit CVSS vectors are honoured unchanged and SIEM detections carry no CVSS', () => {
  const explicit = resolveFindingCvss({ id: 'X', severity: 'CRITICAL', cvss: 'CVSS:3.1/AV:L/AC:H/PR:H/UI:R/S:U/C:H/I:H/A:H' });
  assert.equal(explicit.source, 'explicit');
  assert.equal(explicit.vector, 'CVSS:3.1/AV:L/AC:H/PR:H/UI:R/S:U/C:H/I:H/A:H');

  const siem = createFinding({ id: 'SIEM-SQLI-PROBE', category: 'SIEM', title: 't', severity: 'CRITICAL', description: 'd' });
  assert.equal(siem.cvss, null);
});

test('calculateSecurityScore refuses to award a score when the scan is inconclusive', () => {
  const s = calculateSecurityScore([], { inconclusive: true, reason: 'unreachable' });
  assert.equal(s.score, null);
  assert.equal(s.grade, 'N/A');
  assert.equal(s.riskLevel, 'UNKNOWN');
  assert.equal(s.inconclusive, true);
});

test('unreachable targets are reported as inconclusive, never as A+', async () => {
  const report = await runTargetScan('http://127.0.0.1:1', {
    ports: '1',
    enableDns: false,
    enableTls: false,
    timeoutMs: 800,
  });
  assert.equal(report.summary.inconclusive, true);
  assert.equal(report.summary.score, null);
  assert.notEqual(report.summary.grade, 'A+');
});

test('every finding from the practice lab has severity consistent with its CVSS band', async () => {
  const demo = await startVulnerableTarget({ port: 0, host: '127.0.0.1' });
  try {
    const report = await runTargetScan(demo.url, { ports: String(demo.port), enableDns: false });
    const mismatched = report.findings.filter((f) => f.cvss && f.cvss.source !== 'explicit' && f.cvss.severity !== f.severity);
    assert.deepEqual(mismatched.map((f) => f.id), []);
    assert.ok(report.findings.some((f) => f.id === 'FP-KNOWN-EXPLOITED-CVE-2021-41773'));
    assert.ok(report.attackPaths.length >= 3);
    assert.ok(report.fixPlan.length >= 3);
    assert.equal(report.summary.inconclusive, false);
  } finally {
    await demo.close();
  }
});

test('parseTarget rejects malformed hostnames', () => {
  assert.throws(() => parseTarget('ht!tp://bad'), /Invalid hostname/);
  assert.throws(() => parseTarget('exa mple.com'), /Invalid/);
  assert.equal(parseTarget('sub_domain.example.com').hostname, 'sub_domain.example.com');
});

test('CLI parses short flags and auto-detects intent from a bare argument', () => {
  const { positional, flags } = parseArgs(['-f', 'json', '-o', 'out.json', '--staged', 'scan', 'example.com']);
  assert.deepEqual(positional, ['scan', 'example.com']);
  assert.equal(flags.format, 'json');
  assert.equal(flags.output, 'out.json');
  assert.equal(flags.staged, true);

  assert.equal(detectIntent('https://example.com'), 'scan');
  assert.equal(detectIntent('example.com'), 'scan');
  assert.equal(detectIntent('localhost:4100'), 'scan');
  assert.equal(detectIntent('.'), 'audit');
  assert.equal(detectIntent('not-a-thing'), null);
});
