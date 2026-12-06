import http from 'node:http';
import test from 'node:test';
import assert from 'node:assert/strict';
import { auditHttp } from '../src/scanners/httpAuditor.js';
import { parseTarget } from '../src/core/targetParser.js';
import { startVulnerableTarget } from '../src/demo/vulnerableTarget.js';

function startHardenedHttpServer() {
  return new Promise((resolve) => {
    const server = http.createServer((req, res) => {
      res.setHeader(
        'Content-Security-Policy',
        "default-src 'self'; object-src 'none'; base-uri 'self'; frame-ancestors 'none'",
      );
      res.setHeader('X-Content-Type-Options', 'nosniff');
      res.setHeader('X-Frame-Options', 'DENY');
      res.setHeader('Referrer-Policy', 'no-referrer');
      res.setHeader('Permissions-Policy', 'geolocation=()');
      res.setHeader('Set-Cookie', 'session_id=hardened; HttpOnly; SameSite=Strict');
      res.writeHead(200, { 'Content-Type': 'text/html' });
      res.end('<html><body>Hardened OK</body></html>');
    });
    server.listen(0, '127.0.0.1', () => {
      const addr = server.address();
      resolve({
        url: `http://127.0.0.1:${addr.port}`,
        close: () => new Promise((r) => server.close(() => r())),
      });
    });
  });
}

test('auditHttp detects CORS reflection, missing headers, insecure cookie, TRACE, and JS secrets on vulnerable target', async () => {
  const demo = await startVulnerableTarget({ port: 0 });
  try {
    const res = await auditHttp(parseTarget(demo.url));
    assert.equal(res.reachable, true);

    const ids = new Set(res.findings.map((f) => f.id));
    assert.ok(ids.has('CORS-ARBITRARY-ORIGIN-CREDS'));
    assert.ok(ids.has('CORS-NULL-ORIGIN-CREDS'));
    assert.ok(ids.has('HDR-CORS-MISSING-VARY'));
    assert.ok(ids.has('CACHE-UNKEYED-HEADER-REFLECTION'));
    assert.ok(ids.has('EXPOSED-SOURCEMAP'));
    assert.ok(ids.has('HDR-MISSING-CSP'));
    assert.ok(ids.has('HDR-CLICKJACKING'));
    assert.ok(ids.has('HDR-SERVER-VERSION-LEAK'));
    assert.ok(ids.has('HTTP-TRACE-ENABLED'));
    assert.ok(ids.has('HTTP-CLIENT-UNSAFE-POSTMESSAGE'));
    assert.ok(ids.has('HTTP-CLIENT-TOKEN-STORAGE'));
    assert.ok(ids.has('SEC-GITHUB-PAT'));
    assert.ok(res.findings.some((f) => f.id.startsWith('COOKIE-NO-HTTPONLY')));
  } finally {
    await demo.close();
  }
});

test('auditHttp reports zero header/CORS/cookie findings on hardened server', async () => {
  const srv = await startHardenedHttpServer();
  try {
    const res = await auditHttp(parseTarget(srv.url));
    assert.equal(res.reachable, true);
    const nonTransport = res.findings.filter((f) => f.category !== 'Transport Security');
    assert.equal(nonTransport.length, 0);
  } finally {
    await srv.close();
  }
});

test('auditHttp detects CSP unsafe directives, missing base-uri, broad CDN, and Origin: null CORS', async () => {
  const server = http.createServer((req, res) => {
    if (req.headers.origin === 'null') {
      res.setHeader('Access-Control-Allow-Origin', 'null');
      res.setHeader('Access-Control-Allow-Credentials', 'true');
    }
    res.setHeader('Content-Security-Policy', "script-src 'unsafe-eval' https://cdn.jsdelivr.net; object-src 'none'");
    res.setHeader('X-Content-Type-Options', 'nosniff');
    res.setHeader('X-Frame-Options', 'DENY');
    res.writeHead(200, { 'Content-Type': 'text/html' });
    res.end('<html><body>Weak CSP Test</body></html>');
  });

  await new Promise((resolve) => server.listen(0, '127.0.0.1', resolve));
  const addr = server.address();
  try {
    const res = await auditHttp(parseTarget(`http://127.0.0.1:${addr.port}`));
    const ids = new Set(res.findings.map((f) => f.id));
    assert.ok(ids.has('CORS-NULL-ORIGIN-CREDS'));
    assert.ok(ids.has('HDR-WEAK-CSP'));
    assert.ok(ids.has('HDR-CSP-MISSING-BASE-URI'));
    assert.ok(ids.has('HDR-CSP-BROAD-CDN'));
  } finally {
    await new Promise((resolve) => server.close(resolve));
  }
});
