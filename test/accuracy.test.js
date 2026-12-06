import http from 'node:http';
import test from 'node:test';
import assert from 'node:assert/strict';
import { auditHttp } from '../src/scanners/httpAuditor.js';
import { probeSensitivePaths } from '../src/scanners/pathProber.js';
import { probeAppSec } from '../src/scanners/appSecProber.js';
import { runDifferentialAccessProbes } from '../src/scanners/customRuleEngine.js';
import { auditDns } from '../src/scanners/dnsAuditor.js';
import { scanText } from '../src/scanners/secretScanner.js';
import { scanSourceCode } from '../src/scanners/sastScanner.js';
import { parseTarget } from '../src/core/targetParser.js';
import { calculateSecurityScore, createFinding } from '../src/core/scoring.js';
import { formatMarkdownReport } from '../src/reporters/markdownReporter.js';

function startServer(handler) {
  return new Promise((resolve) => {
    const server = http.createServer(handler);
    server.listen(0, '127.0.0.1', () => {
      const addr = server.address();
      resolve({
        url: `http://127.0.0.1:${addr.port}`,
        close: () => new Promise((r) => server.close(() => r())),
      });
    });
  });
}

test('accuracy: ACL override bypass ignores servers that serve normal homepage regardless of override headers', async () => {
  const srv = await startServer((req, res) => {
    if (req.url === '/admin' || req.url === '/api/admin') {
      res.writeHead(403, { 'Content-Type': 'text/plain' });
      res.end('Forbidden');
      return;
    }
    res.writeHead(200, { 'Content-Type': 'text/html' });
    res.end('<!DOCTYPE html><html><body><h1>Normal Public Homepage</h1></body></html>');
  });

  try {
    const res = await runDifferentialAccessProbes(srv.url);
    assert.equal(res.findings.some((f) => f.id === 'RULE-HEADER-ACL-BYPASS'), false);
  } finally {
    await srv.close();
  }
});

test('accuracy: httpAuditor eliminates false positives for static CORS, disabled TRACE (405), blog stack traces, and vendor JS', async () => {
  const srv = await startServer((req, res) => {
    if (req.method === 'OPTIONS') {
      res.setHeader('Allow', 'GET, OPTIONS, TRACE');
      res.setHeader('Access-Control-Allow-Methods', 'GET, POST, PUT, DELETE');
      res.writeHead(204);
      res.end();
      return;
    }
    if (req.method === 'TRACE') {
      res.writeHead(405, { 'Content-Type': 'text/plain' });
      res.end('Method Not Allowed');
      return;
    }
    if (req.url === '/jquery.min.js') {
      res.writeHead(200, { 'Content-Type': 'application/javascript' });
      res.end('/*! jQuery */\nfunction render(a,b){ a.innerHTML = b; }\n');
      return;
    }
    if (req.url === '/app.js') {
      res.writeHead(200, { 'Content-Type': 'application/javascript' });
      res.end('window.addEventListener("message", handleMsg);\nfunction handleMsg(e) { if (e.origin !== "https://trusted.test") return; }');
      return;
    }

    // Static CORS origin + no-store Cache-Control with reflected X-Forwarded-Host -> NOT arbitrary CORS and NOT cache poisoning
    res.setHeader('Access-Control-Allow-Origin', 'https://trusted-static.example.test');
    res.setHeader('Cache-Control', 'no-store');
    res.setHeader('Content-Security-Policy', "default-src 'self'; base-uri 'self'; frame-ancestors 'none'");
    res.setHeader('X-Content-Type-Options', 'nosniff');
    res.setHeader('X-Frame-Options', 'DENY');
    res.setHeader('Referrer-Policy', 'no-referrer');
    res.setHeader('Permissions-Policy', 'geolocation=()');

    const xf = req.headers['x-forwarded-host'] || 'normal.test';
    res.writeHead(200, { 'Content-Type': 'text/html' });
    res.end(`<!DOCTYPE html><html><body><article><pre>Traceback (most recent call last):\n  File "demo.py"</pre></article><meta name="host" content="${xf}"><script src="/jquery.min.js"></script><script src="/app.js"></script></body></html>`);
  });

  try {
    const res = await auditHttp(parseTarget(srv.url));
    const ids = new Set(res.findings.map((f) => f.id));

    assert.equal(ids.has('CORS-ARBITRARY-ORIGIN'), false);
    assert.equal(ids.has('HDR-CORS-MISSING-VARY'), false);
    assert.equal(ids.has('HTTP-TRACE-ENABLED'), false);
    assert.equal(ids.has('HTTP-RISKY-METHODS-ADVERTISED'), false);
    assert.equal(ids.has('HTTP-STACK-TRACE-LEAK'), false);
    assert.equal(ids.has('HTTP-CLIENT-DOM-SINK'), false);
    assert.equal(ids.has('HTTP-CLIENT-UNSAFE-POSTMESSAGE'), false);
    assert.equal(ids.has('CACHE-UNKEYED-HEADER-REFLECTION'), false);
    assert.ok(ids.has('APPSEC-HOST-HEADER-REFLECTION'));
  } finally {
    await srv.close();
  }
});

test('accuracy: httpAuditor upgrades to CONFIRMED when cache poisoning actually persists across clean follow-up GET', async () => {
  const cachedResponses = new Map();
  const srv = await startServer((req, res) => {
    const urlKey = req.url || '/';
    if (!cachedResponses.has(urlKey) && req.headers['x-forwarded-host']) {
      cachedResponses.set(urlKey, `Cached host: ${req.headers['x-forwarded-host']}`);
    }
    res.writeHead(200, { 'Content-Type': 'text/plain', 'Cache-Control': 'public, max-age=60' });
    res.end(cachedResponses.get(urlKey) || 'clean');
  });

  try {
    const res = await auditHttp(parseTarget(srv.url));
    const poison = res.findings.find((f) => f.id === 'CACHE-UNKEYED-HEADER-REFLECTION');
    assert.ok(poison);
    assert.equal(poison.confidence, 'CONFIRMED');
    assert.equal(poison.verified, true);
    assert.equal(poison.severity, 'HIGH');
  } finally {
    await srv.close();
  }
});

test('accuracy: pathProber ignores HTML blog mentions of JSON/SQL schemas and benign public config.json', async () => {
  const srv = await startServer((req, res) => {
    if (req.url === '/config.json') {
      res.writeHead(200, { 'Content-Type': 'application/json' });
      res.end(JSON.stringify({ theme: 'dark', locale: 'en-US' }));
      return;
    }
    if (req.url === '/__aegisprobe_notfound_' || (req.url || '').startsWith('/__aegisprobe_notfound_')) {
      res.writeHead(404, { 'Content-Type': 'text/html' });
      res.end('<!DOCTYPE html><html><head><title>404</title></head><body>Not found</body></html>');
      return;
    }
    // Serve an HTML tutorial article discussing terraform, actuator, openapi, and SQL CREATE TABLE
    res.writeHead(200, { 'Content-Type': 'text/html' });
    res.end(
      '<!DOCTYPE html><html><head><title>Security Blog</title></head><body>"terraform_version" "resources" "propertySources" "openapi" "paths" CREATE TABLE users (id INT);</body></html>',
    );
  });

  try {
    const res = await probeSensitivePaths(srv.url);
    assert.equal(res.exposedPaths.length, 0);
  } finally {
    await srv.close();
  }
});

test('accuracy: appSecProber eliminates GraphQL HTML search false positives and unauthenticated search-form CSRF false positives', async () => {
  const srv = await startServer((req, res) => {
    if (req.url === '/query' || req.url === '/graphql') {
      res.writeHead(200, { 'Content-Type': 'text/html' });
      res.end('<html><body>Search results — Did you mean cyber security? GraphiQL tutorial here.</body></html>');
      return;
    }
    if (req.url === '/explorer') {
      res.writeHead(200, { 'Content-Type': 'text/html' });
      res.end('<html><body>Read about GraphiQL and Apollo Sandbox docs here.</body></html>');
      return;
    }
    res.writeHead(200, { 'Content-Type': 'text/html' });
    res.end('<form method="POST" action="/search"><input type="search" name="q"></form>');
  });

  try {
    const res = await probeAppSec(srv.url, {
      setCookieHeaders: [],
      sampleBody: '<form method="POST" action="/search"><input type="search" name="q"></form>',
    });
    const ids = new Set(res.findings.map((f) => f.id));
    assert.equal(ids.has('APPSEC-GRAPHQL-SUGGESTIONS'), false);
    assert.equal(ids.has('APPSEC-GRAPHQL-IDE-EXPOSED'), false);
    assert.equal(ids.has('APPSEC-MISSING-CSRF-TOKEN'), false);
  } finally {
    await srv.close();
  }
});

test('accuracy: dnsAuditor requires 4xx status for SaaS takeover confirmation', async () => {
  const mockResolver = {
    resolveTxt: async (name) => (name === 'example.org' ? [['v=spf1 -all']] : [['v=DMARC1; p=reject']]),
    resolveCaa: async () => [{ critical: 0, issue: 'letsencrypt.org' }],
    resolveMx: async () => [],
    resolveCname: async (name) => (name === 'blog.example.org' ? ['live-org.github.io'] : []),
    resolve4: async () => ['185.199.108.153'],
  };

  const res = await auditDns('blog.example.org', {
    resolver: mockResolver,
    httpFetcher: async () => ({ statusCode: 200, body: "Article mentioning: There isn't a GitHub Pages site here." }),
  });
  assert.equal(res.findings.some((f) => f.id === 'DNS-SUBDOMAIN-TAKEOVER'), false);
});

test('accuracy: secretScanner and sastScanner suppress UI labels, public keys, block comments, python docstrings, and log messages', () => {
  const benignSecretsText = [
    'site_key = "6LeIxAcTAAAAAJcZVRqyHh71UMIEGNQ_MXjiZKhI"',
    'public_key = "ABCDEF1234567890ABCDEF1234567890ABCDEF12"',
    'password = "forgot-your-password-link"',
    'integrity = "sha256-AbCdEfGhIjKlMnOpQrStUvWxYz0123456789+/=="',
  ].join('\n');
  assert.equal(scanText(benignSecretsText, { source: 'bundle.js' }).findings.length, 0);

  const cleanJs = [
    '/*',
    '  Old example: eval(req.query.expr);',
    '*/',
    'console.log("Security tip: never use eval(x) or new Function()");',
  ].join('\n');
  assert.equal(scanSourceCode(cleanJs, 'src/notes.js').length, 0);

  const cleanPy = [
    '"""',
    'Documentation example showing unsafe pickle.loads(data) and eval(code).',
    '"""',
    'def greet():',
    '    return "Never use eval(input) here"',
  ].join('\n');
  assert.equal(scanSourceCode(cleanPy, 'docs/notes.py').length, 0);
});

test('accuracy: verifiedOnly filters out unverified heuristics while retaining CONFIRMED findings', () => {
  const confirmed = createFinding({
    id: 'CORS-ARBITRARY-ORIGIN-CREDS',
    category: 'Access Control',
    title: 'Confirmed CORS',
    severity: 'CRITICAL',
    confidence: 'CONFIRMED',
    verified: true,
    description: 'Confirmed.',
  });
  const unverified = createFinding({
    id: 'SEC-HIGH-ENTROPY',
    category: 'Secrets & Leaks',
    title: 'Heuristic Entropy',
    severity: 'MEDIUM',
    confidence: 'MEDIUM',
    verified: false,
    description: 'Needs check.',
  });
  const summary = calculateSecurityScore([confirmed, unverified]);
  assert.equal(summary.accuracySummary.CONFIRMED, 1);
  assert.equal(summary.accuracySummary.MEDIUM, 1);

  const report = {
    id: 'acc-1',
    target: { baseUrl: 'https://example.test' },
    summary,
    findings: [confirmed, unverified],
  };

  const mdAll = formatMarkdownReport(report);
  assert.ok(mdAll.includes('Heuristic Entropy'));

  const mdVerified = formatMarkdownReport(report, { verifiedOnly: true });
  assert.ok(mdVerified.includes('Confirmed CORS'));
  assert.equal(mdVerified.includes('Heuristic Entropy'), false);
});
