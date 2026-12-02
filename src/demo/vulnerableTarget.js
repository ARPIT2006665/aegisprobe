import http from 'node:http';

// Constructed dynamically so repository static scanners do not confuse synthetic lab payloads with real credentials.
function buildDemoAssets() {
  const syntheticAwsKey = ['AKIA', 'AEGISDEMO', '7788990'].join('');
  const syntheticGithubToken = ['ghp', '_', 'AegisLabKx9Qm2Pv7Lr4Nw8Ty3Bc6Hj5FdZs'].join('');
  const syntheticDbUri = ['postgres://', 'lab_admin', ':', 'LabPass#2026', '@127.0.0.1:5432/appdb'].join('');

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
      'console.log("Demo app initialized");',
    ].join('\n'),
    actuatorBody: JSON.stringify(
      {
        activeProfiles: ['dev'],
        propertySources: [{ name: 'systemEnvironment', properties: { APP_SECRET: 'demo-masked' } }],
      },
      null,
      2,
    ),
    configBody: JSON.stringify({ service: 'demo-vulnerable-app', debugMode: true, port: 4100 }, null, 2),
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

    if (reqUrl.pathname === '/app.js') {
      res.writeHead(200, { 'Content-Type': 'application/javascript; charset=utf-8' });
      res.end(assets.scriptBody);
      return;
    }

    if (reqUrl.pathname === '/') {
      // Deliberate insecure cookie (missing HttpOnly & SameSite)
      res.setHeader('Set-Cookie', 'session_token=demo_session_9911; Path=/');
      res.writeHead(200, { 'Content-Type': 'text/html; charset=utf-8' });
      res.end(`<!DOCTYPE html>
<html>
<head><title>AegisProbe Practice Vulnerable Target</title></head>
<body>
  <h1>AegisProbe Practice Vulnerable Lab</h1>
  <p>This local service intentionally exposes misconfigurations for security scanner testing.</p>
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
