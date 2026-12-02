import http from 'node:http';
import test from 'node:test';
import assert from 'node:assert/strict';
import { probeSensitivePaths } from '../src/scanners/pathProber.js';
import { startVulnerableTarget } from '../src/demo/vulnerableTarget.js';

function startSpaCatchAllServer() {
  return new Promise((resolve) => {
    const server = http.createServer((_req, res) => {
      res.writeHead(200, { 'Content-Type': 'text/html; charset=utf-8' });
      res.end('<!DOCTYPE html><html><body><div id="root">SPA Catch-All</div></body></html>');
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

test('probeSensitivePaths detects real exposed .env, .git/HEAD, and secrets on demo target', async () => {
  const demo = await startVulnerableTarget({ port: 0 });
  try {
    const res = await probeSensitivePaths(demo.url);
    const paths = res.exposedPaths.map((p) => p.path);
    assert.ok(paths.includes('/.env'));
    assert.ok(paths.includes('/.git/HEAD'));
    assert.ok(paths.includes('/actuator/env'));
    assert.ok(res.findings.some((f) => f.id === 'SEC-AWS-ACCESS-KEY'));
  } finally {
    await demo.close();
  }
});

test('probeSensitivePaths suppresses SPA 200 OK catch-all soft-404 false positives', async () => {
  const spa = await startSpaCatchAllServer();
  try {
    const res = await probeSensitivePaths(spa.url);
    assert.equal(res.exposedPaths.length, 0);
  } finally {
    await spa.close();
  }
});
