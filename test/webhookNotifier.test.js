import test from 'node:test';
import assert from 'node:assert/strict';
import { buildWebhookPayload, sendWebhookAlert } from '../src/core/webhookNotifier.js';

test('buildWebhookPayload formats alert text and sendWebhookAlert delivers payload via custom sender', async () => {
  const report = {
    id: 'r-1',
    target: { baseUrl: 'https://example.test' },
    summary: { score: 62, grade: 'C', riskLevel: 'HIGH', counts: { CRITICAL: 1, HIGH: 2, MEDIUM: 1 } },
    findings: [{ severity: 'CRITICAL', title: 'CORS Issue', cvss: { score: 9.3 } }],
  };
  const diff = { newCount: 1, fixedCount: 0, scoreDelta: -20 };

  const payload = buildWebhookPayload(report, diff);
  assert.ok(payload.text.includes('https://example.test'));
  assert.ok(payload.text.includes('CVSS 9.3'));
  assert.ok(payload.text.includes('New=1'));

  let delivered = null;
  await sendWebhookAlert('https://hooks.example.test/webhook', report, diff, {
    sender: async (url, data) => {
      delivered = { url, data };
      return { ok: true, statusCode: 204 };
    },
  });
  assert.equal(delivered.url, 'https://hooks.example.test/webhook');
  assert.equal(delivered.data.aegisprobe.diff.newCount, 1);
});
