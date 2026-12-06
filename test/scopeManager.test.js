import test from 'node:test';
import assert from 'node:assert/strict';
import { evaluateTargetScope, parseScopeSpec } from '../src/core/scopeManager.js';
import { runTargetScan } from '../src/core/orchestrator.js';

test('parseScopeSpec parses allowlist, negation rules, URLs, and comments', () => {
  const spec = parseScopeSpec(`
    # Primary Bugcrowd/H1 program scope
    https://app.example.com:8443/api
    *.example.com, !staging.example.com
    -dev.example.com
  `);
  assert.deepEqual(spec.allow, ['app.example.com', '*.example.com']);
  assert.deepEqual(spec.deny, ['staging.example.com', 'dev.example.com']);
});

test('evaluateTargetScope enforces allowlists, exclusions, and permits loopback practice lab', () => {
  const scope = '*.example.com, !staging.example.com';

  const allowed = evaluateTargetScope('api.example.com', scope);
  assert.equal(allowed.allowed, true);
  assert.equal(allowed.matchedRule, '*.example.com');

  const excluded = evaluateTargetScope('staging.example.com', scope);
  assert.equal(excluded.allowed, false);
  assert.equal(excluded.matchedRule, '!staging.example.com');

  const unlisted = evaluateTargetScope('evil.outside.test', scope);
  assert.equal(unlisted.allowed, false);
  assert.equal(unlisted.matchedRule, null);

  for (const host of ['127.0.0.1', 'localhost', '::1']) {
    const local = evaluateTargetScope(host, scope);
    assert.equal(local.allowed, true);
    assert.equal(local.matchedRule, 'localhost');
  }
});

test('runTargetScan blocks out-of-scope targets before running scanners', async () => {
  await assert.rejects(
    () =>
      runTargetScan('http://unauthorized.outside.test', {
        scope: '*.authorized.test',
        enablePorts: false,
        enableDns: false,
        enableHttp: false,
        enablePaths: false,
        enableAppSec: false,
        enableCrawl: false,
        enableRules: false,
      }),
    /Scope Policy Blocked Scan/,
  );
});
