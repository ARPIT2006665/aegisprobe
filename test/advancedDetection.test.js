import http from 'node:http';
import test from 'node:test';
import assert from 'node:assert/strict';
import { runTargetScan } from '../src/core/orchestrator.js';
import { auditHttp } from '../src/scanners/httpAuditor.js';
import { parseTarget } from '../src/core/targetParser.js';
import { scanSourceCode } from '../src/scanners/sastScanner.js';
import { probeSensitivePaths } from '../src/scanners/pathProber.js';
import { runCustomRuleScan } from '../src/scanners/customRuleEngine.js';
import { matchKnownExploitedVersions } from '../src/core/versionIntel.js';
import { buildAttackPaths } from '../src/core/attackPaths.js';
import { createFinding } from '../src/core/scoring.js';

function startServer(handler) {
  return new Promise((resolve) => {
    const server = http.createServer(handler);
    server.listen(0, '127.0.0.1', () => {
      const addr = server.address();
      resolve({
        port: addr.port,
        url: `http://127.0.0.1:${addr.port}`,
        close: () => new Promise((r) => server.close(() => r())),
      });
    });
  });
}

test('crawl-driven active AppSec probes detect XSS, SQLi, SSTI, SSRF, LFI, and CRLF', async () => {
  const srv = await startServer((req, res) => {
    const u = new URL(req.url || '/', 'http://127.0.0.1');

    if (u.pathname === '/') {
      res.writeHead(200, { 'Content-Type': 'text/html; charset=utf-8' });
      res.end(`<!DOCTYPE html><html><body>
        <a href="/search?q=hello">Search</a>
        <a href="/user?id=1">User</a>
        <a href="/render?name=world">Render</a>
        <a href="/fetch?url=https://example.com">Fetch</a>
        <a href="/download?file=readme.txt">Download</a>
        <a href="/go?next=/home">Go</a>
      </body></html>`);
      return;
    }

    if (u.pathname === '/search') {
      const q = u.searchParams.get('q') || '';
      res.writeHead(200, { 'Content-Type': 'text/html; charset=utf-8' });
      res.end(`<html><body>Results for: ${q}</body></html>`);
      return;
    }

    if (u.pathname === '/user') {
      const id = u.searchParams.get('id') || '';
      if (id.includes("'")) {
        res.writeHead(500, { 'Content-Type': 'text/plain' });
        res.end('PostgreSQL query ERROR: syntax error at or near "\'"');
        return;
      }
      res.writeHead(200, { 'Content-Type': 'application/json' });
      res.end(JSON.stringify({ id }));
      return;
    }

    if (u.pathname === '/render') {
      const name = u.searchParams.get('name') || '';
      const out = name.includes('7777*7777') ? '60481729' : name;
      res.writeHead(200, { 'Content-Type': 'text/html; charset=utf-8' });
      res.end(`<html><body>Hello ${out}</body></html>`);
      return;
    }

    if (u.pathname === '/fetch') {
      const target = u.searchParams.get('url') || '';
      if (target.includes('ssrf-canary.aegisprobe.invalid')) {
        res.writeHead(502, { 'Content-Type': 'text/plain' });
        res.end('FetchError: getaddrinfo ENOTFOUND ssrf-canary.aegisprobe.invalid');
        return;
      }
      res.writeHead(200, { 'Content-Type': 'text/plain' });
      res.end('Fetched ok');
      return;
    }

    if (u.pathname === '/download') {
      const file = u.searchParams.get('file') || '';
      if (file.includes('etc/passwd')) {
        res.writeHead(200, { 'Content-Type': 'text/plain' });
        res.end('root:x:0:0:root:/root:/bin/bash\n');
        return;
      }
      res.writeHead(200, { 'Content-Type': 'text/plain' });
      res.end('readme content');
      return;
    }

    if (u.pathname === '/go') {
      const rawQuery = (req.url || '').split('?')[1] || '';
      if (rawQuery.toLowerCase().includes('%0d%0ax-aegis-crlf')) {
        res.setHeader('X-Aegis-Crlf', 'yes');
      }
      res.writeHead(200, { 'Content-Type': 'text/plain' });
      res.end('redirecting');
      return;
    }

    res.writeHead(404);
    res.end('Not Found');
  });

  try {
    const report = await runTargetScan(srv.url, {
      ports: String(srv.port),
      enableDns: false,
      enableTls: false,
      enablePaths: false,
    });
    const ids = new Set(report.findings.map((f) => f.id));
    assert.ok(ids.has('APPSEC-REFLECTED-XSS'));
    assert.ok(ids.has('APPSEC-SQL-ERROR-LEAK'));
    assert.ok(ids.has('APPSEC-SSTI-PROBE'));
    assert.ok(ids.has('APPSEC-SSRF-SIGNAL'));
    assert.ok(ids.has('APPSEC-PATH-TRAVERSAL'));
    assert.ok(ids.has('APPSEC-CRLF-INJECTION'));

    const mismatched = report.findings.filter((f) => f.cvss && f.cvss.source !== 'explicit' && f.cvss.severity !== f.severity);
    assert.deepEqual(mismatched.map((f) => f.id), []);
  } finally {
    await srv.close();
  }
});

test('accuracy: active injection probes suppress JSON XSS echoes, HTML-escaped echoes, literal SSTI echoes, and baseline errors', async () => {
  const srv = await startServer((req, res) => {
    const u = new URL(req.url || '/', 'http://127.0.0.1');
    if (u.pathname === '/') {
      res.writeHead(200, { 'Content-Type': 'text/html' });
      res.end('<a href="/json?q=a">J</a><a href="/escaped?q=a">E</a><a href="/tpl?q=a">T</a><a href="/noisy?q=a">N</a>');
      return;
    }
    if (u.pathname === '/json') {
      res.writeHead(200, { 'Content-Type': 'application/json' });
      res.end(JSON.stringify({ q: u.searchParams.get('q') }));
      return;
    }
    if (u.pathname === '/escaped') {
      const escaped = String(u.searchParams.get('q') || '')
        .replace(/&/g, '&amp;')
        .replace(/</g, '&lt;')
        .replace(/>/g, '&gt;')
        .replace(/"/g, '&quot;')
        .replace(/'/g, '&#39;');
      res.writeHead(200, { 'Content-Type': 'text/html' });
      res.end(`<div>${escaped}</div>`);
      return;
    }
    if (u.pathname === '/tpl') {
      res.writeHead(200, { 'Content-Type': 'text/html' });
      res.end(`<div>${String(u.searchParams.get('q') || '').replace(/</g, '&lt;')}</div>`);
      return;
    }
    if (u.pathname === '/noisy') {
      res.writeHead(200, { 'Content-Type': 'text/plain' });
      res.end('Documentation: SQL syntax MySQL error example and 60481729');
      return;
    }
    res.writeHead(404);
    res.end('Not Found');
  });

  try {
    const report = await runTargetScan(srv.url, {
      ports: String(srv.port),
      enableDns: false,
      enableTls: false,
      enablePaths: false,
    });
    const ids = new Set(report.findings.map((f) => f.id));
    assert.equal(ids.has('APPSEC-REFLECTED-XSS'), false);
    assert.equal(ids.has('APPSEC-SQL-ERROR-LEAK'), false);
    assert.equal(ids.has('APPSEC-SSTI-PROBE'), false);
  } finally {
    await srv.close();
  }
});

test('httpAuditor detects missing SRI on external scripts and cleartext password form action', async () => {
  const srv = await startServer((req, res) => {
    res.writeHead(200, { 'Content-Type': 'text/html' });
    res.end(`<!DOCTYPE html><html><body>
      <script src="https://cdn.example.invalid/widget.js"></script>
      <form method="post" action="http://auth.example.invalid/login"><input type="password" name="pw"></form>
    </body></html>`);
  });

  try {
    const res = await auditHttp(parseTarget(srv.url));
    const ids = new Set(res.findings.map((f) => f.id));
    assert.ok(ids.has('HTTP-MISSING-SRI'));
    assert.ok(ids.has('HTTP-CLEARTEXT-PASSWORD-FORM'));
  } finally {
    await srv.close();
  }
});

test('expanded SAST detects multi-hop taint flows and multi-language sinks (XXE, TLS bypass, SSRF, LFI, Reentrancy)', () => {
  const jsCode = `
    process.env.NODE_TLS_REJECT_UNAUTHORIZED = '0';
    const doc = libxmljs.parseXml(xmlInput, { noent: true });
    const claims = jwt.decode(token);
    const re = new RegExp(req.query.pattern);
    function getUser(req, db) {
      const uid = req.query.id;
      const sql = \`SELECT * FROM users WHERE id = \${uid}\`;
      return db.query(sql);
    }
    function proxyFetch(req) {
      const dest = req.query.url;
      return fetch(dest);
    }
  `;
  const jsIds = new Set(scanSourceCode(jsCode, 'src/api.js').map((f) => f.id));
  assert.ok(jsIds.has('SAST-JS-TLS-BYPASS'));
  assert.ok(jsIds.has('SAST-JS-XXE'));
  assert.ok(jsIds.has('SAST-JS-JWT-NO-VERIFY'));
  assert.ok(jsIds.has('SAST-JS-REDOS'));
  assert.ok(jsIds.has('SAST-TAINT-JS-SQLI'));
  assert.ok(jsIds.has('SAST-TAINT-JS-SSRF'));

  const pyIds = new Set(
    scanSourceCode(
      `import requests\nimport xml.etree.ElementTree as ET\nrequests.get(request.args.get('u'), verify=False)\nET.fromstring(data)\n`,
      'app.py',
    ).map((f) => f.id),
  );
  assert.ok(pyIds.has('SAST-PY-SSRF'));
  assert.ok(pyIds.has('SAST-PY-TLS-BYPASS'));
  assert.ok(pyIds.has('SAST-PY-XXE'));

  const goIds = new Set(
    scanSourceCode(`tr := &http.Transport{TLSClientConfig: &tls.Config{InsecureSkipVerify: true}}\nhttp.Get(r.URL.Query().Get("u"))`, 'main.go').map(
      (f) => f.id,
    ),
  );
  assert.ok(goIds.has('SAST-GO-TLS-BYPASS'));
  assert.ok(goIds.has('SAST-GO-SSRF'));

  const phpIds = new Set(scanSourceCode(`<?php include($_GET['page']); echo $_GET['name']; ?>`, 'index.php').map((f) => f.id));
  assert.ok(phpIds.has('SAST-PHP-LFI'));
  assert.ok(phpIds.has('SAST-PHP-XSS'));

  const solIds = new Set(scanSourceCode(`(bool ok,) = msg.sender.call{value: amt}("");`, 'Vault.sol').map((f) => f.id));
  assert.ok(solIds.has('SAST-SOL-LOW-LEVEL-CALL'));
});

test('expanded paths, custom rules, version intel, and new breach paths fire accurately', async () => {
  const srv = await startServer((req, res) => {
    if (req.url === '/.aws/credentials') {
      res.writeHead(200, { 'Content-Type': 'text/plain' });
      res.end('[default]\naws_access_key_id = AKIAIOSFODNN7EXAMPLE\n');
      return;
    }
    if (req.url === '/WEB-INF/web.xml') {
      res.writeHead(200, { 'Content-Type': 'application/xml' });
      res.end('<web-app><servlet-name>app</servlet-name></web-app>');
      return;
    }
    if (req.url === '/api/kernels') {
      res.writeHead(200, { 'Content-Type': 'application/json' });
      res.end(JSON.stringify([{ id: '1', execution_state: 'idle', last_activity: '2026-01-01T00:00:00Z' }]));
      return;
    }
    res.writeHead(404);
    res.end('Not Found');
  });

  try {
    const pathRes = await probeSensitivePaths(srv.url);
    const pathIds = new Set(pathRes.findings.map((f) => f.id));
    assert.ok(pathIds.has('EXPOSED-AWS-CREDENTIALS'));
    assert.ok(pathIds.has('EXPOSED-JAVA-WEBXML'));

    const ruleRes = await runCustomRuleScan(srv.url);
    assert.ok(ruleRes.findings.some((f) => f.id === 'RULE-JUPYTER-UNAUTH'));
  } finally {
    await srv.close();
  }

  const verMatches = matchKnownExploitedVersions([
    { source: 'HTTP Server header', value: 'OpenSSL/1.0.1f' },
    { source: 'HTTP X-Powered-By header', value: 'PHP/8.2.15' },
  ]);
  const verIds = new Set(verMatches.map((f) => f.id));
  assert.ok(verIds.has('FP-KNOWN-EXPLOITED-CVE-2014-0160'));
  assert.ok(verIds.has('FP-KNOWN-EXPLOITED-CVE-2024-4577'));

  const chains = buildAttackPaths([
    createFinding({ id: 'APPSEC-SSRF-SIGNAL', category: 'Access Control & SSRF', title: 'SSRF', severity: 'HIGH', description: 'd' }),
    createFinding({ id: 'RULE-CONSUL-EXPOSED', category: 'Custom Rules', title: 'Consul', severity: 'HIGH', description: 'd' }),
    createFinding({ id: 'HTTP-CLEARTEXT-PASSWORD-FORM', category: 'Transport Security', title: 'Cleartext', severity: 'HIGH', description: 'd' }),
    createFinding({ id: 'HDR-MISSING-HSTS', category: 'HTTP & Headers', title: 'HSTS', severity: 'MEDIUM', description: 'd' }),
  ]);
  const chainIds = new Set(chains.map((c) => c.id));
  assert.ok(chainIds.has('AP-SSRF-INTERNAL-PIVOT'));
  assert.ok(chainIds.has('AP-CLEARTEXT-CREDENTIAL-INTERCEPT'));
});
