import crypto from 'node:crypto';
import http from 'node:http';

function buildWeakLabJwt() {
  const header = Buffer.from(JSON.stringify({ alg: 'HS256', typ: 'JWT' })).toString('base64url');
  // Deliberately omits `exp` claim and signs with weak demo secret for JWT auditor testing
  const payload = Buffer.from(JSON.stringify({ sub: 'lab-user', role: 'guest' })).toString('base64url');
  const sig = crypto
    .createHmac('sha256', ['sec', 'ret'].join(''))
    .update(`${header}.${payload}`)
    .digest('base64url');
  return `${header}.${payload}.${sig}`;
}

// Constructed dynamically so repository static scanners do not confuse synthetic lab payloads with real credentials.
function buildDemoAssets() {
  const syntheticAwsKey = ['AKIA', 'AEGISDEMO', '7788990'].join('');
  const syntheticGithubToken = ['ghp', '_', 'AegisLabKx9Qm2Pv7Lr4Nw8Ty3Bc6Hj5FdZs'].join('');
  const syntheticDbUri = ['postgres://', 'lab_admin', ':', 'LabPass#2026', '@127.0.0.1:5432/appdb'].join('');
  const weakLabJwt = buildWeakLabJwt();

  return {
    envBody: [
      'APP_ENV=staging',
      `AWS_ACCESS_KEY_ID=${syntheticAwsKey}`,
      `DATABASE_URL=${syntheticDbUri}`,
      'DEBUG=true',
    ].join('\n'),
    scriptBody: [
      '// AegisProbe Local Practice Target Client Script',
      `window.__LAB_GH_TOKEN__ = "${syntheticGithubToken}";`,
      'localStorage.setItem("auth_token", window.__LAB_GH_TOKEN__);',
      'window.addEventListener("message", function(evt) { console.log(evt.data); });',
      'console.log("Demo app initialized");',
      '//# sourceMappingURL=/app.js.map',
    ].join('\n'),
    sourceMapBody: JSON.stringify(
      {
        version: 3,
        file: 'app.js',
        sources: ['src/lab-client.js'],
        mappings: 'AAAA',
        names: [],
      },
      null,
      2,
    ),
    jwksBody: JSON.stringify(
      {
        keys: [
          {
            kty: 'RSA',
            use: 'sig',
            alg: 'RS256',
            kid: 'lab-weak-rsa-1024',
            // 128-byte (1024-bit) public modulus only — intentionally below 2048-bit baseline
            n: Buffer.alloc(128, 7).toString('base64url'),
            e: 'AQAB',
          },
        ],
      },
      null,
      2,
    ),
    actuatorBody: JSON.stringify(
      {
        activeProfiles: ['dev'],
        propertySources: [{ name: 'systemEnvironment', properties: { APP_SECRET: 'demo-masked' } }],
      },
      null,
      2,
    ),
    configBody: JSON.stringify({ service: 'demo-vulnerable-app', debugMode: true, port: 4100 }, null, 2),
    sessionBody: JSON.stringify({ token: weakLabJwt }, null, 2),
    graphqlSchemaBody: JSON.stringify({
      data: {
        __schema: {
          types: [{ name: 'Query' }, { name: 'User' }, { name: 'InternalAuditLog' }],
        },
      },
    }),
  };
}

/**
 * Starts a local, intentionally misconfigured HTTP server strictly on 127.0.0.1
 * so users can safely test AegisProbe without touching external infrastructure.
 * @param {{ port?: number, host?: string }} [options]
 */
export function startVulnerableTarget(options = {}) {
  const host = options.host || '127.0.0.1';
  const port = options.port ?? 4100;
  const assets = buildDemoAssets();

  const server = http.createServer((req, res) => {
    const reqUrl = new URL(req.url || '/', `http://${host}`);

    // Deliberate CORS reflection vulnerability for lab demonstration
    const origin = req.headers.origin;
    if (origin) {
      res.setHeader('Access-Control-Allow-Origin', origin);
      res.setHeader('Access-Control-Allow-Credentials', 'true');
    }

    // Deliberate Server / Technology banner leaks + missing security headers
    res.setHeader('Server', 'Apache/2.4.49 (Unix)');
    res.setHeader('X-Powered-By', 'Express/4.17.1');

    if (req.method === 'OPTIONS') {
      res.setHeader('Allow', 'GET, POST, OPTIONS, TRACE');
      res.writeHead(204);
      res.end();
      return;
    }

    if (reqUrl.pathname === '/.env') {
      res.writeHead(200, { 'Content-Type': 'text/plain; charset=utf-8' });
      res.end(assets.envBody);
      return;
    }

    if (reqUrl.pathname === '/.git/HEAD') {
      res.writeHead(200, { 'Content-Type': 'text/plain; charset=utf-8' });
      res.end('ref: refs/heads/main\n');
      return;
    }

    if (reqUrl.pathname === '/actuator/env') {
      res.writeHead(200, { 'Content-Type': 'application/json' });
      res.end(assets.actuatorBody);
      return;
    }

    if (reqUrl.pathname === '/config.json') {
      res.writeHead(200, { 'Content-Type': 'application/json' });
      res.end(assets.configBody);
      return;
    }

    if (reqUrl.pathname === '/api/session') {
      res.writeHead(200, { 'Content-Type': 'application/json' });
      res.end(assets.sessionBody);
      return;
    }

    // Deliberate Open Redirect bug on /login?next=...
    if (reqUrl.pathname === '/login') {
      const next = reqUrl.searchParams.get('next');
      if (next) {
        res.writeHead(302, { Location: next });
        res.end();
        return;
      }
      res.writeHead(200, { 'Content-Type': 'text/html; charset=utf-8' });
      res.end('<h1>Demo Login</h1>');
      return;
    }

    // Deliberate GraphQL Introspection exposure
    if (reqUrl.pathname === '/graphql' && req.method === 'POST') {
      res.writeHead(200, { 'Content-Type': 'application/json' });
      res.end(assets.graphqlSchemaBody);
      return;
    }

    if (reqUrl.pathname === '/app.js') {
      res.writeHead(200, { 'Content-Type': 'application/javascript; charset=utf-8' });
      res.end(assets.scriptBody);
      return;
    }

    if (reqUrl.pathname === '/app.js.map') {
      res.writeHead(200, { 'Content-Type': 'application/json; charset=utf-8' });
      res.end(assets.sourceMapBody);
      return;
    }

    if (reqUrl.pathname === '/.well-known/jwks.json') {
      res.writeHead(200, { 'Content-Type': 'application/json; charset=utf-8' });
      res.end(assets.jwksBody);
      return;
    }

    if (reqUrl.pathname === '/.well-known/openid-configuration') {
      const boundPort = server.address()?.port || port;
      res.writeHead(200, { 'Content-Type': 'application/json; charset=utf-8' });
      res.end(
        JSON.stringify({
          issuer: `http://${host}:${boundPort}`,
          id_token_signing_alg_values_supported: ['RS256', 'HS256', 'none'],
        }),
      );
      return;
    }

    if (reqUrl.pathname === '/admin') {
      res.writeHead(403, { 'Content-Type': 'text/plain; charset=utf-8' });
      res.end('Forbidden: Admin Console Requires Privileged Access');
      return;
    }

    if (reqUrl.pathname === '/api/coupon/redeem' && req.method === 'POST') {
      res.writeHead(200, { 'Content-Type': 'application/json; charset=utf-8' });
      res.end(JSON.stringify({ redeemed: true, discountApplied: true, note: 'Intentional non-atomic lab endpoint' }));
      return;
    }

    if (reqUrl.pathname === '/openapi.json') {
      res.writeHead(200, { 'Content-Type': 'application/json; charset=utf-8' });
      res.end(
        JSON.stringify({
          openapi: '3.0.0',
          info: { title: 'Demo Lab API', version: '1.0.0' },
          paths: {
            '/api/profile/1001': { get: { summary: 'Demo Profile 1001' } },
            '/api/profile/1002': { get: { summary: 'Demo Profile 1002' } },
          },
        }),
      );
      return;
    }

    if (reqUrl.pathname === '/api/profile/1001' || reqUrl.pathname === '/api/profile/1002') {
      const uid = reqUrl.pathname.endsWith('1002') ? 1002 : 1001;
      res.writeHead(200, { 'Content-Type': 'application/json; charset=utf-8' });
      res.end(JSON.stringify({ userId: uid, email: `lab-user-${uid}@example.invalid`, role: 'member' }));
      return;
    }

    if (reqUrl.pathname === '/sitemap.xml') {
      const boundPort = server.address()?.port || port;
      res.writeHead(200, { 'Content-Type': 'application/xml; charset=utf-8' });
      res.end(`<?xml version="1.0" encoding="UTF-8"?><urlset><url><loc>http://${host}:${boundPort}/</loc></url><url><loc>http://${host}:${boundPort}/login</loc></url></urlset>`);
      return;
    }

    if (reqUrl.pathname === '/') {
      if (String(req.headers['x-original-url'] || '') === '/admin' || String(req.headers['x-rewrite-url'] || '') === '/admin') {
        res.writeHead(200, { 'Content-Type': 'text/html; charset=utf-8' });
        res.end('<h1>Demo Admin Panel</h1><p>ACL Bypassed via override header</p>');
        return;
      }

      // Deliberate insecure cookie (missing HttpOnly & SameSite)
      const forwardedHost = req.headers['x-forwarded-host'] || req.headers['x-host'];
      const safeReflectedHost =
        typeof forwardedHost === 'string' && /^[a-z0-9.-]+(?::\d+)?$/i.test(forwardedHost.trim())
          ? forwardedHost.trim()
          : null;
      const canonicalTag = safeReflectedHost ? `\n  <link rel="canonical" href="http://${safeReflectedHost}/" />` : '';

      res.setHeader('Set-Cookie', 'session_token=demo_session_9911; Path=/');
      res.writeHead(200, { 'Content-Type': 'text/html; charset=utf-8' });
      res.end(`<!DOCTYPE html>
<html>
<head><title>AegisProbe Practice Vulnerable Target</title>${canonicalTag}</head>
<body>
  <h1>AegisProbe Practice Vulnerable Lab</h1>
  <p>This local service intentionally exposes misconfigurations for security scanner testing.</p>
  <form method="POST" action="/transfer"><input name="amount" value="10" /><button type="submit">Transfer</button></form>
  <script src="/app.js"></script>
</body>
</html>`);
      return;
    }

    res.writeHead(404, { 'Content-Type': 'text/plain' });
    res.end('Not Found');
  });

  return new Promise((resolve, reject) => {
    server.once('error', reject);
    server.listen(port, host, () => {
      const addr = server.address();
      const actualPort = typeof addr === 'object' && addr ? addr.port : port;
      resolve({
        server,
        host,
        port: actualPort,
        url: `http://${host}:${actualPort}`,
        close: () =>
          new Promise((resClose) => {
            server.close(() => resClose());
          }),
      });
    });
  });
}
