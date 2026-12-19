import test from 'node:test';
import assert from 'node:assert/strict';
import { createFinding } from '../src/core/scoring.js';
import { buildAttackPaths, buildFixPlan, ATTACK_PATH_RULES } from '../src/core/attackPaths.js';
import { matchKnownExploitedVersions } from '../src/core/versionIntel.js';
import { filterReport, buildReport } from '../src/core/reportBuilder.js';

const f = (id, severity, remediation = `Fix ${id}`) =>
  createFinding({ id, category: 'Test', title: id, severity, description: id, remediation, location: 'http://t' });

test('buildAttackPaths fires only when every step of a chain is present', () => {
  const partial = buildAttackPaths([f('CORS-ARBITRARY-ORIGIN-CREDS', 'CRITICAL')]);
  assert.equal(partial.length, 0);

  const full = buildAttackPaths([
    f('CORS-ARBITRARY-ORIGIN-CREDS', 'CRITICAL'),
    f('COOKIE-WEAK-SAMESITE-SESSION', 'MEDIUM'),
  ]);
  assert.equal(full.length, 1);
  assert.equal(full[0].id, 'AP-CORS-AUTHENTICATED-DATA-THEFT');
  assert.equal(full[0].steps.length, 2);
  assert.ok(full[0].mitre.every((t) => /^T\d{4}/.test(t)));
  assert.ok(full[0].breakPoint.advice.length > 10);
});

test('INFO findings never form breach paths', () => {
  const paths = buildAttackPaths([f('DNS-MISSING-SPF', 'INFO'), f('DNS-MISSING-DMARC', 'INFO')]);
  assert.equal(paths.length, 0);
});

test('every attack path rule has a valid break step and ATT&CK technique per step', () => {
  for (const rule of ATTACK_PATH_RULES) {
    assert.ok(rule.steps.length >= 2, rule.id);
    assert.ok(Number.isInteger(rule.breakStep) && rule.breakStep < rule.steps.length, rule.id);
    for (const step of rule.steps) assert.match(step.technique, /^T\d{4}/, rule.id);
  }
});

test('buildFixPlan ranks the fix that breaks a critical chain above isolated low findings', () => {
  const findings = [
    f('HDR-MISSING-REFERRER', 'LOW'),
    f('CORS-ARBITRARY-ORIGIN-CREDS', 'CRITICAL', 'Allowlist origins'),
    f('COOKIE-WEAK-SAMESITE-SESSION', 'MEDIUM', 'Set SameSite'),
  ];
  const paths = buildAttackPaths(findings);
  const plan = buildFixPlan(findings, paths);
  assert.equal(plan[0].action, 'Allowlist origins');
  assert.deepEqual(plan[0].breaksAttackPaths, ['AP-CORS-AUTHENTICATED-DATA-THEFT']);
  assert.equal(plan.at(-1).action, 'Fix HDR-MISSING-REFERRER');
  assert.ok(plan.every((item, idx) => item.rank === idx + 1));
});

test('matchKnownExploitedVersions flags exact vulnerable banners once and ignores patched versions', () => {
  const hits = matchKnownExploitedVersions([
    { source: 'HTTP Server header', value: 'Apache/2.4.49 (Unix)', location: 'http://t' },
    { source: 'TCP 80 banner', value: 'Server: Apache/2.4.49 (Unix)', location: 't:80' },
  ]);
  assert.equal(hits.length, 1);
  assert.equal(hits[0].id, 'FP-KNOWN-EXPLOITED-CVE-2021-41773');
  assert.equal(hits[0].severity, hits[0].cvss.severity);
  assert.equal(hits[0].verified, false);

  assert.equal(matchKnownExploitedVersions([{ source: 's', value: 'Apache/2.4.58 (Ubuntu)' }]).length, 0);
  assert.equal(matchKnownExploitedVersions([{ source: 's', value: 'Apache/2.4.490' }]).length, 0);
  assert.equal(matchKnownExploitedVersions([{ source: 's', value: 'ProFTPD 1.3.5a Server' }]).length, 0);
  assert.equal(matchKnownExploitedVersions([{ source: 's', value: 'SSH-2.0-OpenSSH_9.8p1' }]).length, 0);
  assert.equal(matchKnownExploitedVersions([{ source: 's', value: 'SSH-2.0-OpenSSH_9.6p1 Ubuntu' }])[0].confidence, 'LOW');
});

test('filterReport recomputes summary and breach paths so numbers match what is shown', () => {
  const report = buildReport({
    type: 'sast-scan',
    startMs: Date.now(),
    startedAt: new Date().toISOString(),
    findings: [f('CORS-ARBITRARY-ORIGIN-CREDS', 'CRITICAL'), f('COOKIE-WEAK-SAMESITE-SESSION', 'MEDIUM'), f('HDR-MISSING-XCTO', 'LOW')],
  });
  assert.equal(report.attackPaths.length, 1);
  const onlyCritical = filterReport(report, (x) => x.severity === 'CRITICAL');
  assert.equal(onlyCritical.summary.totalFindings, 1);
  assert.equal(onlyCritical.summary.counts.MEDIUM, 0);
  assert.equal(onlyCritical.attackPaths.length, 0);
});
