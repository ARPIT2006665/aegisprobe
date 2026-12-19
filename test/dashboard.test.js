import fs from 'node:fs/promises';
import os from 'node:os';
import path from 'node:path';
import test from 'node:test';
import assert from 'node:assert/strict';
import { createDashboardServer } from '../src/server/app.js';

test('Dashboard API supports health, practice lab lifecycle, scanning, exports, secret audit, and deletion', async () => {
  const tmpDataDir = await fs.mkdtemp(path.join(os.tmpdir(), 'aegis-dash-'));
  const tmpRepoDir = await fs.mkdtemp(path.join(os.tmpdir(), 'aegis-repo-'));
  const dashboard = await createDashboardServer({ port: 0, host: '127.0.0.1', dataDir: tmpDataDir });

  try {
    // 1. Health & static index HTML
    const healthRes = await fetch(`${dashboard.url}/api/health`);
    assert.equal(healthRes.status, 200);
    const healthJson = await healthRes.json();
    assert.equal(healthJson.ok, true);

    const htmlRes = await fetch(`${dashboard.url}/`);
    assert.equal(htmlRes.status, 200);
    const htmlText = await htmlRes.text();
    assert.ok(htmlText.includes('AegisProbe'));

    // 2. Start demo target via API
    const labStart = await fetch(`${dashboard.url}/api/demo-target/start`, { method: 'POST', headers: { 'Content-Type': 'application/json' }, body: '{}' });
    assert.equal(labStart.status, 200);
    const labInfo = await labStart.json();
    assert.equal(labInfo.running, true);

    // 3. Scan demo target via API
    const scanRes = await fetch(`${dashboard.url}/api/scan`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ target: labInfo.url, ports: String(labInfo.port) }),
    });
    assert.equal(scanRes.status, 201);
    const scanReport = await scanRes.json();
    assert.ok(scanReport.id);
    assert.ok(scanReport.findings.length >= 5);

    // 4. Export SARIF, HTML, and Markdown
    const sarifRes = await fetch(`${dashboard.url}/api/scans/${scanReport.id}/export?format=sarif`);
    assert.equal(sarifRes.status, 200);
    const sarif = await sarifRes.json();
    assert.equal(sarif.version, '2.1.0');

    const htmlExportRes = await fetch(`${dashboard.url}/api/scans/${scanReport.id}/export?format=html`);
    assert.equal(htmlExportRes.status, 200);

    const mdExportRes = await fetch(`${dashboard.url}/api/scans/${scanReport.id}/export?format=markdown`);
    assert.equal(mdExportRes.status, 200);
    const mdText = await mdExportRes.text();
    assert.ok(mdText.includes('# AegisProbe Security Assessment Report'));

    const h1ExportRes = await fetch(`${dashboard.url}/api/scans/${scanReport.id}/export?format=h1`);
    assert.equal(h1ExportRes.status, 200);
    const h1Text = await h1ExportRes.text();
    assert.ok(h1Text.includes('# HackerOne Submission Draft'));

    // 4b. Out-of-scope target scan blocked by Scope Policy
    const oosRes = await fetch(`${dashboard.url}/api/scan`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({
        target: 'http://unauthorized.outside-scope.test',
        scope: '*.authorized.test',
      }),
    });
    assert.equal(oosRes.status, 400);
    const oosJson = await oosRes.json();
    assert.match(oosJson.error, /Scope Policy Blocked Scan/);

    // 5. Secret audit via API
    const fakeKey = ['AIza', 'SyAegisDemoKeyKx9Qm2Pv7Lr4Nw8Ty3BcZ'].join('');
    await fs.writeFile(path.join(tmpRepoDir, 'sample.env'), `GOOGLE_KEY=${fakeKey}\n`, 'utf8');
    const secRes = await fetch(`${dashboard.url}/api/secret-scan`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ directory: tmpRepoDir }),
    });
    assert.equal(secRes.status, 201);
    const secReport = await secRes.json();
    assert.ok(secReport.findings.some((f) => f.id === 'SEC-GOOGLE-API-KEY'));

    // 6. Supply-Chain dep scan + SIEM log scan + diff API
    await fs.writeFile(
      path.join(tmpRepoDir, 'package.json'),
      JSON.stringify({ name: 'test', dependencies: { badpkg: '*' } }),
      'utf8',
    );
    const depRes = await fetch(`${dashboard.url}/api/dep-scan`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ directory: tmpRepoDir, online: false }),
    });
    assert.equal(depRes.status, 201);
    const depReport = await depRes.json();
    assert.ok(depReport.findings.some((f) => f.id === 'DEP-UNPINNED-BADPKG'));

    const sbomRes = await fetch(`${dashboard.url}/api/scans/${depReport.id}/export?format=sbom`);
    assert.equal(sbomRes.status, 200);
    const sbomJson = await sbomRes.json();
    assert.equal(sbomJson.bomFormat, 'CycloneDX');
    assert.equal(sbomJson.specVersion, '1.5');
    assert.ok(sbomJson.components.some((c) => c.name === 'badpkg'));

    const sampleRes = await fetch(`${dashboard.url}/api/log-sample`);
    assert.equal(sampleRes.status, 200);

    const logRes = await fetch(`${dashboard.url}/api/log-scan`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ useSample: true }),
    });
    assert.equal(logRes.status, 201);
    const logReport = await logRes.json();
    assert.ok(logReport.findings.some((f) => f.id === 'SIEM-SQLI-PROBE'));

    // 6b. Code & CI SAST scan via API
    await fs.writeFile(path.join(tmpRepoDir, 'vuln.js'), 'function f(req, res) { return eval(req.query.q); }\n', 'utf8');
    const sastRes = await fetch(`${dashboard.url}/api/sast-scan`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ directory: tmpRepoDir }),
    });
    assert.equal(sastRes.status, 201);
    const sastReport = await sastRes.json();
    assert.ok(sastReport.findings.some((f) => f.id === 'SAST-JS-CODE-EXEC'));

    const diffRes = await fetch(`${dashboard.url}/api/scans/${scanReport.id}/diff?baseline=${secReport.id}`);
    assert.equal(diffRes.status, 200);
    const diffJson = await diffRes.json();
    assert.ok(diffJson.newCount >= 5);

    // 7. List and delete scan
    const listRes = await fetch(`${dashboard.url}/api/scans`);
    const listJson = await listRes.json();
    assert.equal(listJson.scans.length, 5);

    const delRes = await fetch(`${dashboard.url}/api/scans/${scanReport.id}`, { method: 'DELETE' });
    assert.equal(delRes.status, 200);

    // 8. Stop demo target
    const labStop = await fetch(`${dashboard.url}/api/demo-target/stop`, { method: 'POST', headers: { 'Content-Type': 'application/json' }, body: '{}' });
    const labStopped = await labStop.json();
    assert.equal(labStopped.running, false);
  } finally {
    await dashboard.close();
    await fs.rm(tmpDataDir, { recursive: true, force: true });
    await fs.rm(tmpRepoDir, { recursive: true, force: true });
  }
});
