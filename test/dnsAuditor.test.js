import test from 'node:test';
import assert from 'node:assert/strict';
import { auditDns } from '../src/scanners/dnsAuditor.js';

test('auditDns skips IP addresses and localhost cleanly', async () => {
  const ipRes = await auditDns('127.0.0.1');
  assert.equal(ipRes.skipped, true);
  assert.equal(ipRes.findings.length, 0);
});

test('auditDns detects permissive SPF, weak DMARC, missing CAA, and dangling SaaS CNAME', async () => {
  const mockResolver = {
    resolveTxt: async (name) => {
      if (name === 'example.org') return [['v=spf1 +all']];
      if (name === '_dmarc.example.org') return [['v=DMARC1; p=none']];
      return [];
    },
    resolveCaa: async () => [],
    resolveMx: async () => [{ exchange: 'mail.example.org', priority: 10 }],
    resolveCname: async (name) => (name === 'app.example.org' ? ['stale-app.herokuapp.com'] : []),
    resolve4: async () => {
      const err = new Error('NXDOMAIN');
      err.code = 'ENOTFOUND';
      throw err;
    },
  };

  const res = await auditDns('app.example.org', { resolver: mockResolver });
  assert.equal(res.skipped, false);
  const ids = new Set(res.findings.map((f) => f.id));
  assert.ok(ids.has('DNS-SPF-PLUS-ALL'));
  assert.ok(ids.has('DNS-DMARC-POLICY-NONE'));
  assert.ok(ids.has('DNS-MISSING-CAA'));
  assert.ok(ids.has('DNS-DANGLING-CNAME'));
});

test('auditDns follows recursive CNAME chains and confirms HTTP subdomain takeover fingerprints', async () => {
  const mockResolver = {
    resolveTxt: async (name) => {
      if (name === 'example.org') return [['v=spf1 -all']];
      if (name === '_dmarc.example.org') return [['v=DMARC1; p=reject']];
      return [];
    },
    resolveCaa: async () => [{ critical: 0, issue: 'letsencrypt.org' }],
    resolveMx: async () => [],
    resolveCname: async (name) => {
      if (name === 'docs.example.org') return ['alias.example.org'];
      if (name === 'alias.example.org') return ['stale-org.github.io'];
      return [];
    },
    resolve4: async () => ['185.199.108.153'],
  };

  const res = await auditDns('docs.example.org', {
    resolver: mockResolver,
    httpFetcher: async () => ({
      statusCode: 404,
      body: "There isn't a GitHub Pages site here.",
    }),
  });

  assert.deepEqual(res.cname, ['alias.example.org', 'stale-org.github.io']);
  const takeover = res.findings.find((f) => f.id === 'DNS-SUBDOMAIN-TAKEOVER');
  assert.ok(takeover);
  assert.equal(takeover.severity, 'HIGH');
  assert.ok(takeover.evidence.includes('GitHub Pages'));

  const ctRes = await auditDns('app.example.org', {
    resolver: mockResolver,
    enableCt: true,
    httpFetcher: async () => ({ statusCode: 200, body: 'ok' }),
    ctFetcher: async () => [{ common_name: 'staging.example.org', name_value: 'staging.example.org' }],
  });
  assert.deepEqual(ctRes.ctSubdomains, ['staging.example.org']);
  assert.ok(ctRes.findings.some((f) => f.id === 'DNS-CT-SUBDOMAINS'));
});
