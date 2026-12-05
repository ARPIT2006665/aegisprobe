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
