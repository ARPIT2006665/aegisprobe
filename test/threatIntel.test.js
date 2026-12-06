import test from 'node:test';
import assert from 'node:assert/strict';
import { fetchCisaKevCatalog, fetchCtSubdomains, fetchEpssScores } from '../src/core/threatIntel.js';

test('fetchCisaKevCatalog parses KEV catalog entries cleanly by CVE ID', async () => {
  const catalog = await fetchCisaKevCatalog({
    useCache: false,
    kevFetcher: async () => ({
      vulnerabilities: [
        {
          cveID: 'cve-2024-9999',
          vendorProject: 'Acme',
          product: 'Widget',
          vulnerabilityName: 'Acme RCE',
          dateAdded: '2026-01-01',
          dueDate: '2026-01-21',
          knownRansomwareCampaignUse: 'Known',
        },
      ],
    }),
  });

  assert.equal(catalog.size, 1);
  const entry = catalog.get('CVE-2024-9999');
  assert.ok(entry);
  assert.equal(entry.knownRansomwareCampaignUse, 'Known');
});

test('fetchEpssScores queries unique CVE IDs and parses numeric scores', async () => {
  const scores = await fetchEpssScores(['CVE-2024-1234', 'cve-2024-1234', 'GHSA-skip-me'], {
    epssFetcher: async (url) => {
      assert.ok(url.includes('CVE-2024-1234'));
      assert.equal(url.includes('GHSA-skip-me'), false);
      return {
        data: [{ cve: 'CVE-2024-1234', epss: '0.8421', percentile: '0.9912', date: '2026-12-01' }],
      };
    },
  });

  assert.equal(scores.size, 1);
  const s = scores.get('CVE-2024-1234');
  assert.equal(s.epss, 0.8421);
  assert.equal(s.percentile, 0.9912);
});

test('fetchCtSubdomains extracts unique normalized subdomains from crt.sh JSON and skips IP/localhost', async () => {
  const skipped = await fetchCtSubdomains('127.0.0.1');
  assert.equal(skipped.subdomains.length, 0);

  const res = await fetchCtSubdomains('example.org', {
    ctFetcher: async () => [
      { common_name: '*.api.example.org', name_value: 'api.example.org\ndev.example.org\nevil.other.com' },
    ],
  });
  assert.deepEqual(res.subdomains, ['api.example.org', 'dev.example.org']);
});
