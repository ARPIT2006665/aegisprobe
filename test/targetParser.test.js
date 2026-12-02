import test from 'node:test';
import assert from 'node:assert/strict';
import { parsePortSpec, parseTarget, TOP_SECURITY_PORTS } from '../src/core/targetParser.js';

test('parseTarget normalizes bare hostnames, URLs, and localhost flags', () => {
  const bare = parseTarget('example.com');
  assert.equal(bare.protocol, 'http:');
  assert.equal(bare.hostname, 'example.com');
  assert.equal(bare.port, 80);
  assert.equal(bare.baseUrl, 'http://example.com');
  assert.equal(bare.isLocalhost, false);

  const httpsTarget = parseTarget('https://127.0.0.1:8443/api/');
  assert.equal(httpsTarget.protocol, 'https:');
  assert.equal(httpsTarget.hostname, '127.0.0.1');
  assert.equal(httpsTarget.port, 8443);
  assert.equal(httpsTarget.baseUrl, 'https://127.0.0.1:8443/api');
  assert.equal(httpsTarget.isIp, true);
  assert.equal(httpsTarget.isLocalhost, true);
});

test('parseTarget rejects invalid inputs and unsupported protocols', () => {
  assert.throws(() => parseTarget(''), /non-empty/);
  assert.throws(() => parseTarget('ftp://example.com'), /Unsupported protocol/);
});

test('parsePortSpec parses top ports, ranges, and includes target port', () => {
  const top = parsePortSpec('top', 4100);
  assert.ok(top.includes(4100));
  assert.ok(top.length >= TOP_SECURITY_PORTS.length);

  const custom = parsePortSpec('80, 443, 8000-8003');
  assert.deepEqual(custom, [80, 443, 8000, 8001, 8002, 8003]);

  assert.throws(() => parsePortSpec('9000-8000'), /cannot exceed/);
  assert.throws(() => parsePortSpec('abc'), /Invalid port/);
});
