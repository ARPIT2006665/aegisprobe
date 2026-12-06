import test from 'node:test';
import assert from 'node:assert/strict';
import { calculateSecurityScore, createFinding } from '../src/core/scoring.js';
import { formatJsonReport } from '../src/reporters/jsonReporter.js';
import { formatSarifReport } from '../src/reporters/sarifReporter.js';
import { formatHtmlReport } from '../src/reporters/htmlReporter.js';
import { formatMarkdownReport } from '../src/reporters/markdownReporter.js';
import { formatTerminalReport } from '../src/reporters/terminalReporter.js';

function makeSampleReport() {
  const findings = [
    createFinding({
      id: 'TEST-XSS-ESCAPE',
      category: 'HTTP & Headers',
      title: 'Reflected <script>alert(1)</script> Probe',
      severity: 'HIGH',
      description: 'Test description with <b>markup</b>',
      evidence: 'Origin: <img src=x onerror=alert(1)>',
      remediation: 'Escape all HTML',
      cwe: 'CWE-79',
      location: 'http://127.0.0.1:4100/',
    }),
  ];
  return {
    id: 'report-123',
    type: 'target-scan',
    tool: 'AegisProbe',
    version: '1.0.0',
    startedAt: '2026-01-01T00:00:00.000Z',
    completedAt: '2026-01-01T00:00:01.000Z',
    durationMs: 250,
    target: { baseUrl: 'http://127.0.0.1:4100' },
    summary: calculateSecurityScore(findings),
    modules: { ports: { openPorts: [{ port: 4100, service: 'HTTP', risk: 'INFO', banner: 'HTTP/1.1' }] } },
    findings,
  };
}

test('reporters output valid JSON, SARIF v2.1.0, XSS-safe HTML, and clean terminal output', () => {
  const report = makeSampleReport();

  const jsonParsed = JSON.parse(formatJsonReport(report));
  assert.equal(jsonParsed.id, 'report-123');

  const sarif = JSON.parse(formatSarifReport(report));
  assert.equal(sarif.version, '2.1.0');
  assert.equal(sarif.runs[0].tool.driver.name, 'AegisProbe');
  assert.equal(sarif.runs[0].results[0].ruleId, 'TEST-XSS-ESCAPE');
  assert.equal(sarif.runs[0].results[0].level, 'error');

  const html = formatHtmlReport(report);
  assert.equal(html.includes('<script>alert(1)</script>'), false);
  assert.ok(html.includes('&lt;script&gt;alert(1)&lt;/script&gt;'));

  const term = formatTerminalReport(report, { noColor: true });
  assert.ok(term.includes('AEGISPROBE SECURITY REPORT'));
  assert.ok(term.includes('[HIGH]'));
  assert.ok(term.includes('CVSS'));

  const md = formatMarkdownReport(report);
  assert.ok(md.includes('# AegisProbe Security Assessment Report'));
  assert.ok(md.includes('CVSS v3.1'));
  assert.ok(md.includes('curl'));
  assert.equal(sarif.runs[0].tool.driver.rules[0].properties['security-severity'], String(report.findings[0].cvss.score.toFixed(1)));
});
