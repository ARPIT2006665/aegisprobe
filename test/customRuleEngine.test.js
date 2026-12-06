import fs from 'node:fs/promises';
import http from 'node:http';
import os from 'node:os';
import path from 'node:path';
import test from 'node:test';
import assert from 'node:assert/strict';
import {
  loadCustomRuleTemplates,
  parseRuleTemplate,
  runCustomRuleScan,
  runDifferentialAccessProbes,
} from '../src/scanners/customRuleEngine.js';

test('parseRuleTemplate parses YAML and JSON rule templates and loads directory templates', async () => {
  const yamlRule = parseRuleTemplate(
    [
      'id: CUSTOM-METRICS-EXPOSE',
      'name: Exposed Spring Metrics Endpoint',
      'severity: HIGH',
      'paths:',
      '  - /actuator/metrics',
      'matchers:',
      '  - type: status',
      '    values: [200]',
      '  - type: word',
      '    words: ["jvm.memory"]',
    ].join('\n'),
  );
  assert.equal(yamlRule.id, 'CUSTOM-METRICS-EXPOSE');
  assert.deepEqual(yamlRule.paths, ['/actuator/metrics']);
  assert.equal(yamlRule.matchers.length, 2);

  const tmpDir = await fs.mkdtemp(path.join(os.tmpdir(), 'aegis-rules-'));
  try {
    await fs.writeFile(
      path.join(tmpDir, 'custom.json'),
      JSON.stringify({
        id: 'CUSTOM-JSON-RULE',
        name: 'Custom JSON Health Exposure',
        severity: 'LOW',
        paths: ['/custom-debug'],
        matchers: [{ type: 'status', values: [200] }, { type: 'word', words: ['debug_flag'] }],
      }),
      'utf8',
    );
    const loaded = await loadCustomRuleTemplates(tmpDir);
    assert.equal(loaded.length, 1);
    assert.equal(loaded[0].id, 'CUSTOM-JSON-RULE');
  } finally {
    await fs.rm(tmpDir, { recursive: true, force: true });
  }
});

test('runCustomRuleScan and runDifferentialAccessProbes detect OIDC weak signing, ACL bypass, and IDOR/BOLA', async () => {
  const srv = http.createServer((req, res) => {
    const reqUrl = new URL(req.url || '/', 'http://127.0.0.1');
    if (reqUrl.pathname === '/.well-known/openid-configuration') {
      res.writeHead(200, { 'Content-Type': 'application/json' });
      res.end(JSON.stringify({ id_token_signing_alg_values_supported: ['RS256', 'none'] }));
      return;
    }
    if (reqUrl.pathname === '/admin') {
      res.writeHead(403, { 'Content-Type': 'text/plain' });
      res.end('Forbidden');
      return;
    }
    if (reqUrl.pathname === '/' && req.headers['x-original-url'] === '/admin') {
      res.writeHead(200, { 'Content-Type': 'text/html' });
      res.end('<h1>Admin Panel</h1>');
      return;
    }
    if (reqUrl.pathname === '/api/profile/1002') {
      res.writeHead(200, { 'Content-Type': 'application/json' });
      res.end(JSON.stringify({ userId: 1002, email: 'victim@example.test', role: 'user' }));
      return;
    }
    res.writeHead(404);
    res.end('Not found');
  });

  await new Promise((resolve) => srv.listen(0, '127.0.0.1', resolve));
  const addr = srv.address();
  const baseUrl = `http://127.0.0.1:${addr.port}`;

  try {
    const res = await runCustomRuleScan(baseUrl, {
      authHeader: 'Authorization: Bearer userA',
      altAuthHeader: 'Authorization: Bearer userB',
      authPaths: ['/api/profile/1002'],
    });
    const ids = new Set(res.findings.map((f) => f.id));
    assert.ok(ids.has('RULE-OIDC-WEAK-SIGNING'));
    assert.ok(ids.has('RULE-HEADER-ACL-BYPASS'));
    assert.ok(ids.has('APPSEC-IDOR-AUTH-BYPASS'));

    const diffOnly = await runDifferentialAccessProbes(baseUrl, {
      authHeader: 'Authorization: Bearer userA',
      authPaths: ['/api/profile/1002'],
    });
    assert.ok(diffOnly.findings.some((f) => f.id === 'APPSEC-IDOR-AUTH-BYPASS'));
  } finally {
    await new Promise((resolve) => srv.close(resolve));
  }
});
