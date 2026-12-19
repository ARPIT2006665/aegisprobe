function escapeHtml(value) {
  return String(value ?? '')
    .replace(/&/g, '&amp;')
    .replace(/</g, '&lt;')
    .replace(/>/g, '&gt;')
    .replace(/"/g, '&quot;')
    .replace(/'/g, '&#39;');
}

const BADGE_COLORS = {
  CRITICAL: '#ff3b5c',
  HIGH: '#ff7a2f',
  MEDIUM: '#eab308',
  LOW: '#38bdf8',
  INFO: '#94a3b8',
};

/**
 * Formats a report into a self-contained, printable HTML executive security report.
 * All dynamic fields are strictly HTML-escaped to prevent stored XSS.
 * @param {object} report
 */
export function formatHtmlReport(report) {
  const summary = report.summary || { score: 0, grade: 'N/A', riskLevel: 'UNKNOWN', counts: {} };
  const targetLabel = report.target?.baseUrl || report.rootDir || 'Target';
  const findings = report.findings || [];

  const rowsHtml = findings
    .map(
      (f) => `
      <tr>
        <td><span class="badge" style="background:${BADGE_COLORS[f.severity] || '#64748b'}">${escapeHtml(f.severity)}</span>${f.cvss ? `<div class="meta">CVSS ${escapeHtml(f.cvss.score.toFixed(1))}</div>` : ''}</td>
        <td><strong>${escapeHtml(f.title)}</strong><div class="meta">${escapeHtml(f.category)}${f.cwe ? ` • ${escapeHtml(f.cwe)}` : ''}</div></td>
        <td><code>${escapeHtml(f.location || '-')}</code></td>
        <td>
          <div>${escapeHtml(f.description)}</div>
          ${f.impact ? `<div class="evidence"><strong>Impact:</strong> ${escapeHtml(f.impact)}</div>` : ''}
          ${f.evidence ? `<div class="evidence"><strong>Evidence:</strong> <code>${escapeHtml(f.evidence)}</code></div>` : ''}
          ${f.poc?.curl ? `<div class="evidence"><strong>Verify:</strong> <code>${escapeHtml(f.poc.curl)}</code></div>` : ''}
          ${f.remediation ? `<div class="remediation"><strong>Remediation:</strong> ${escapeHtml(f.remediation)}</div>` : ''}
          ${f.fixSnippet ? `<div class="evidence"><strong>Patch:</strong> <code>${escapeHtml(f.fixSnippet)}</code></div>` : ''}
        </td>
      </tr>`,
    )
    .join('\n');

  const openPorts = report.modules?.ports?.openPorts || [];
  const portsHtml =
    openPorts.length > 0
      ? `<div class="card">
          <h2>Open TCP Ports (${openPorts.length})</h2>
          <table>
            <thead><tr><th>Port</th><th>Service</th><th>Risk</th><th>Banner</th></tr></thead>
            <tbody>
              ${openPorts
                .map(
                  (p) =>
                    `<tr><td><code>${escapeHtml(p.port)}/tcp</code></td><td>${escapeHtml(p.service)}</td><td>${escapeHtml(p.risk)}</td><td><code>${escapeHtml(p.banner || '-')}</code></td></tr>`,
                )
                .join('')}
            </tbody>
          </table>
        </div>`
      : '';

  const breachHtml = (report.attackPaths || []).length
    ? `<div class="card"><h2>Breach Paths (${report.attackPaths.length})</h2><p class="meta">Findings correlated into end-to-end attack chains (MITRE ATT&amp;CK mapped).</p>${report.attackPaths
        .map(
          (ap) => `<div class="path"><div><span class="badge" style="background:${BADGE_COLORS[ap.severity] || '#64748b'}">${escapeHtml(ap.severity)}</span> <strong>${escapeHtml(ap.title)}</strong></div><ol>${ap.steps
            .map(
              (st) => `<li><strong>${escapeHtml(st.label)}</strong> <span class="meta">${escapeHtml(st.technique)}</span><div class="meta">via ${escapeHtml(st.findings.map((f) => f.title).join('; '))}</div></li>`,
            )
            .join('')}</ol><div class="meta"><strong>Impact:</strong> ${escapeHtml(ap.impact)}</div><div class="meta"><strong>Break the chain:</strong> ${escapeHtml(ap.breakPoint?.advice || '')}</div></div>`,
        )
        .join('')}</div>`
    : '';

  const fixPlanHtml = (report.fixPlan || []).length
    ? `<div class="card"><h2>Fix-First Plan</h2><table><thead><tr><th>#</th><th>Fix</th><th>Worst</th><th>Paths Broken</th><th>Resolves</th><th>Score Gain</th></tr></thead><tbody>${report.fixPlan
        .map(
          (item) => `<tr><td>${escapeHtml(item.rank)}</td><td>${escapeHtml(item.action)}</td><td><span class="badge" style="background:${BADGE_COLORS[item.worstSeverity] || '#64748b'}">${escapeHtml(item.worstSeverity)}</span></td><td>${escapeHtml(item.breaksAttackPaths.length)}</td><td>${escapeHtml(item.resolves.length)}</td><td>+${escapeHtml(item.scoreGain)}</td></tr>`,
        )
        .join('')}</tbody></table></div>`
    : '';

  return `<!DOCTYPE html>
<html lang="en">
<head>
  <meta charset="UTF-8" />
  <meta name="viewport" content="width=device-width, initial-scale=1.0" />
  <title>AegisProbe Security Report — ${escapeHtml(targetLabel)}</title>
  <style>
    :root { color-scheme: dark; }
    body { font-family: ui-sans-serif, system-ui, -apple-system, Segoe UI, Roboto, sans-serif; background: #090d16; color: #e2e8f0; margin: 0; padding: 32px; line-height: 1.5; }
    .container { max-width: 1120px; margin: 0 auto; }
    header { display: flex; justify-content: space-between; align-items: center; gap: 24px; border-bottom: 1px solid #1e293b; padding-bottom: 20px; margin-bottom: 24px; flex-wrap: wrap; }
    h1 { margin: 0 0 6px; font-size: 24px; color: #f8fafc; }
    h2 { margin: 0 0 14px; font-size: 16px; color: #cbd5e1; text-transform: uppercase; letter-spacing: 0.05em; }
    .sub { color: #94a3b8; font-size: 14px; }
    .card.warn { border-color: #b45309; background: #1c1405; color: #fde68a; }
    .path { border-top: 1px solid #1f2937; padding: 12px 0; }
    .path ol { margin: 8px 0 8px 20px; padding: 0; }
    .path li { margin: 4px 0; }
    .score-box { background: #111827; border: 1px solid #1f2937; border-radius: 12px; padding: 16px 24px; text-align: center; min-width: 140px; }
    .score-num { font-size: 36px; font-weight: 800; color: #22d3ee; line-height: 1.1; }
    .grid { display: grid; grid-template-columns: repeat(auto-fit, minmax(150px, 1fr)); gap: 12px; margin-bottom: 24px; }
    .stat { background: #111827; border: 1px solid #1f2937; border-radius: 10px; padding: 14px; }
    .stat-label { font-size: 12px; color: #94a3b8; text-transform: uppercase; }
    .stat-val { font-size: 24px; font-weight: 700; margin-top: 4px; }
    .card { background: #111827; border: 1px solid #1f2937; border-radius: 12px; padding: 20px; margin-bottom: 24px; overflow-x: auto; }
    table { width: 100%; border-collapse: collapse; font-size: 14px; }
    th, td { text-align: left; padding: 12px 10px; border-bottom: 1px solid #1e293b; vertical-align: top; }
    th { color: #94a3b8; font-size: 12px; text-transform: uppercase; }
    .badge { display: inline-block; padding: 3px 8px; border-radius: 999px; font-size: 11px; font-weight: 700; color: #090d16; }
    .meta { color: #94a3b8; font-size: 12px; margin-top: 4px; }
    .evidence, .remediation { margin-top: 6px; font-size: 13px; color: #cbd5e1; }
    code { background: #0f172a; padding: 2px 5px; border-radius: 4px; font-family: ui-monospace, SFMono-Regular, Menlo, monospace; font-size: 12px; color: #7dd3fc; word-break: break-word; }
    footer { text-align: center; color: #64748b; font-size: 12px; margin-top: 32px; }
  </style>
</head>
<body>
  <div class="container">
    <header>
      <div>
        <h1>AegisProbe Security Assessment</h1>
        <div class="sub">Target: <code>${escapeHtml(targetLabel)}</code> • Completed: ${escapeHtml(report.completedAt || report.startedAt)} • Duration: ${escapeHtml(report.durationMs || 0)}ms</div>
      </div>
      <div class="score-box">
        <div class="score-num">${summary.inconclusive ? 'N/A' : `${escapeHtml(summary.score)}/100`}</div>
        <div class="sub">${summary.inconclusive ? 'Inconclusive • target unreachable' : `Grade ${escapeHtml(summary.grade)} • ${escapeHtml(summary.riskLevel)}`}</div>
      </div>
    </header>

    <div class="grid">
      <div class="stat"><div class="stat-label">Critical</div><div class="stat-val" style="color:${BADGE_COLORS.CRITICAL}">${escapeHtml(summary.counts?.CRITICAL || 0)}</div></div>
      <div class="stat"><div class="stat-label">High</div><div class="stat-val" style="color:${BADGE_COLORS.HIGH}">${escapeHtml(summary.counts?.HIGH || 0)}</div></div>
      <div class="stat"><div class="stat-label">Medium</div><div class="stat-val" style="color:${BADGE_COLORS.MEDIUM}">${escapeHtml(summary.counts?.MEDIUM || 0)}</div></div>
      <div class="stat"><div class="stat-label">Low</div><div class="stat-val" style="color:${BADGE_COLORS.LOW}">${escapeHtml(summary.counts?.LOW || 0)}</div></div>
      <div class="stat"><div class="stat-label">Info</div><div class="stat-val" style="color:${BADGE_COLORS.INFO}">${escapeHtml(summary.counts?.INFO || 0)}</div></div>
    </div>

    ${summary.inconclusive ? `<div class="card warn"><strong>Scan inconclusive:</strong> ${escapeHtml(summary.inconclusiveReason)} No score is awarded because an unreachable target is not evidence of good security.</div>` : ''}

    ${breachHtml}

    ${fixPlanHtml}

    ${portsHtml}

    <div class="card">
      <h2>Findings (${findings.length})</h2>
      <table>
        <thead>
          <tr><th>Severity</th><th>Finding</th><th>Location</th><th>Details &amp; Remediation</th></tr>
        </thead>
        <tbody>
          ${rowsHtml || '<tr><td colspan="4">No security findings detected.</td></tr>'}
        </tbody>
      </table>
    </div>

    <footer>Generated by AegisProbe v${escapeHtml(report.version || '')} • Authorized Security Testing Only</footer>
  </div>
</body>
</html>`;
}
