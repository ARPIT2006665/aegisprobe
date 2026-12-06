import test from 'node:test';
import assert from 'node:assert/strict';
import { classifyFindingBounty, summarizeBountyPotential } from '../src/core/bountyClassifier.js';

test('classifyFindingBounty separates payout leads, chainable items, and OOS noise', () => {
  const cors = classifyFindingBounty({ id: 'CORS-ARBITRARY-ORIGIN-CREDS', severity: 'CRITICAL' });
  assert.equal(cors.signal, 'PAYOUT_CANDIDATE');
  assert.equal(cors.dupeRisk, 'LOW');
  assert.ok(cors.vrt.includes('Cross-Origin Resource Sharing'));

  const cache = classifyFindingBounty({ id: 'CACHE-UNKEYED-HEADER-REFLECTION', severity: 'HIGH' });
  assert.equal(cache.signal, 'CHAIN_FOR_IMPACT');

  const headerNoise = classifyFindingBounty({ id: 'HDR-MISSING-CSP', severity: 'LOW' });
  assert.equal(headerNoise.signal, 'NOISE_OOS');
  assert.equal(headerNoise.dupeRisk, 'HIGH');

  const fallbackHigh = classifyFindingBounty({ id: 'CUSTOM-SQLI-CHECK', category: 'SQLi', severity: 'HIGH' });
  assert.equal(fallbackHigh.signal, 'PAYOUT_CANDIDATE');

  const fallbackInfo = classifyFindingBounty({ id: 'CUSTOM-INFO', severity: 'INFO' });
  assert.equal(fallbackInfo.signal, 'NOISE_OOS');
});

test('summarizeBountyPotential totals payoutLeads, chainable, and noiseOos', () => {
  const summary = summarizeBountyPotential([
    { id: 'JWT-ALG-NONE', severity: 'CRITICAL' },
    { id: 'EXPOSED-SOURCEMAP', severity: 'MEDIUM' },
    { id: 'HDR-MISSING-HSTS', severity: 'MEDIUM' },
    { id: 'DNS-SPF-MISSING', severity: 'LOW' },
  ]);

  assert.deepEqual(summary, {
    payoutLeads: 1,
    chainable: 1,
    noiseOos: 2,
  });
});
