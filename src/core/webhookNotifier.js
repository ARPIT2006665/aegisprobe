import http from 'node:http';
import https from 'node:https';

/**
 * Formats a concise alert payload compatible with Discord, Slack, and generic JSON webhooks.
 * @param {object} report
 * @param {object | null} [diff]
 */
export function buildWebhookPayload(report, diff = null) {
  const target = report?.target?.baseUrl || report?.rootDir || 'Target';
  const inconclusive = Boolean(report?.summary?.inconclusive);
  const score = inconclusive ? null : (report?.summary?.score ?? 0);
  const grade = inconclusive ? 'N/A' : report?.summary?.grade || 'F';
  const attackPaths = report?.attackPaths || [];
  const risk = report?.summary?.riskLevel || 'UNKNOWN';
  const counts = report?.summary?.counts || {};
  const topFindings = (report?.findings || [])
    .slice(0, 5)
    .map((f) => `- [${f.severity}] ${f.title}${f.cvss ? ` (CVSS ${f.cvss.score.toFixed(1)})` : ''}`);

  const lines = [
    inconclusive
      ? `AegisProbe Alert: ${target} — SCAN INCONCLUSIVE (${report.summary.inconclusiveReason || 'target unreachable'})`
      : `AegisProbe Alert: ${target} — Score ${score}/100 (Grade ${grade}, ${risk})`,
    `Critical: ${counts.CRITICAL || 0} | High: ${counts.HIGH || 0} | Medium: ${counts.MEDIUM || 0}`,
  ];
  if (attackPaths.length > 0) {
    lines.push(`Breach Paths: ${attackPaths.length} — ${attackPaths.slice(0, 3).map((ap) => `[${ap.severity}] ${ap.title}`).join('; ')}`);
  }
  if (diff) {
    lines.push(`Diff vs Previous: New=${diff.newCount}, Fixed=${diff.fixedCount}, Delta=${diff.scoreDelta >= 0 ? `+${diff.scoreDelta}` : diff.scoreDelta}`);
  }
  if (topFindings.length > 0) {
    lines.push('Top Findings:', ...topFindings);
  }

  const text = lines.join('\n');
  return {
    text,
    content: text,
    aegisprobe: {
      reportId: report?.id,
      target,
      score,
      grade,
      riskLevel: risk,
      inconclusive,
      counts,
      attackPaths: attackPaths.map((ap) => ({ id: ap.id, severity: ap.severity, title: ap.title })),
      diff: diff ? { newCount: diff.newCount, fixedCount: diff.fixedCount, scoreDelta: diff.scoreDelta } : null,
    },
  };
}

/**
 * Dispatches an opt-in JSON webhook notification when monitoring detects risk thresholds or new findings.
 * @param {string} webhookUrl
 * @param {object} report
 * @param {object | null} [diff]
 * @param {{ timeoutMs?: number, sender?: Function }} [options]
 */
export async function sendWebhookAlert(webhookUrl, report, diff = null, options = {}) {
  const parsed = new URL(webhookUrl);
  if (!['http:', 'https:'].includes(parsed.protocol)) {
    throw new Error(`Unsupported webhook protocol "${parsed.protocol}"`);
  }

  const payload = buildWebhookPayload(report, diff);
  if (typeof options.sender === 'function') {
    return options.sender(webhookUrl, payload);
  }

  const body = JSON.stringify(payload);
  const transport = parsed.protocol === 'https:' ? https : http;
  const timeoutMs = options.timeoutMs || 5000;

  return new Promise((resolve, reject) => {
    const req = transport.request(
      parsed,
      {
        method: 'POST',
        headers: {
          'Content-Type': 'application/json',
          'Content-Length': Buffer.byteLength(body),
          'User-Agent': 'AegisProbe-Notifier/3.0',
        },
        timeout: timeoutMs,
      },
      (res) => {
        res.resume();
        res.on('end', () => {
          resolve({ statusCode: res.statusCode || 0, ok: (res.statusCode || 0) < 400 });
        });
      },
    );
    req.on('timeout', () => req.destroy(new Error('Webhook request timed out')));
    req.on('error', reject);
    req.write(body);
    req.end();
  });
}
