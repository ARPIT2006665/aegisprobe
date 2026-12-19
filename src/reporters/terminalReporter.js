const ANSI = {
  reset: '\x1b[0m',
  bold: '\x1b[1m',
  dim: '\x1b[2m',
  red: '\x1b[31m',
  green: '\x1b[32m',
  yellow: '\x1b[33m',
  blue: '\x1b[34m',
  magenta: '\x1b[35m',
  cyan: '\x1b[36m',
  gray: '\x1b[90m',
};

function colorize(text, code, useColor) {
  return useColor ? `${code}${text}${ANSI.reset}` : text;
}

function severityColor(sev) {
  switch (sev) {
    case 'CRITICAL':
      return ANSI.red;
    case 'HIGH':
      return ANSI.magenta;
    case 'MEDIUM':
      return ANSI.yellow;
    case 'LOW':
      return ANSI.cyan;
    default:
      return ANSI.gray;
  }
}

/**
 * Formats a scan or secret-audit report for readable CLI output.
 * @param {object} report
 * @param {{ noColor?: boolean }} [options]
 */
export function formatTerminalReport(report, options = {}) {
  const useColor = !options.noColor && !process.env.NO_COLOR && process.stdout.isTTY;
  const lines = [];
  const summary = report.summary || { score: 0, grade: 'N/A', riskLevel: 'UNKNOWN', counts: {} };
  const targetLabel = report.target?.baseUrl || report.rootDir || 'Target';

  lines.push('');
  lines.push(colorize('====================================================================', ANSI.cyan, useColor));
  lines.push(colorize(`  AEGISPROBE SECURITY REPORT  |  ${targetLabel}`, ANSI.bold, useColor));
  lines.push(colorize('====================================================================', ANSI.cyan, useColor));

  if (summary.inconclusive) {
    lines.push(
      `  Score: ${colorize('N/A (INCONCLUSIVE)', ANSI.yellow, useColor)}  |  Risk: ${colorize('UNKNOWN', ANSI.yellow, useColor)}  |  Duration: ${report.durationMs || 0}ms`,
    );
    lines.push(colorize(`  ! ${summary.inconclusiveReason}`, ANSI.yellow, useColor));
    lines.push(colorize('  ! No score is given: an unreachable target is not evidence of good security.', ANSI.yellow, useColor));
  } else {
    const scoreColor = summary.score >= 85 ? ANSI.green : summary.score >= 60 ? ANSI.yellow : ANSI.red;
    lines.push(
      `  Score: ${colorize(`${summary.score}/100 (Grade ${summary.grade})`, scoreColor, useColor)}  |  Risk: ${colorize(summary.riskLevel, scoreColor, useColor)}  |  Duration: ${report.durationMs || 0}ms`,
    );
  }
  lines.push(
    `  Counts -> CRITICAL: ${summary.counts?.CRITICAL || 0}  HIGH: ${summary.counts?.HIGH || 0}  MEDIUM: ${summary.counts?.MEDIUM || 0}  LOW: ${summary.counts?.LOW || 0}  INFO: ${summary.counts?.INFO || 0}`,
  );
  if (summary.accuracySummary) {
    lines.push(
      `  Accuracy -> CONFIRMED: ${summary.accuracySummary.CONFIRMED || 0}  |  HIGH CONFIDENCE: ${summary.accuracySummary.HIGH || 0}  |  NEEDS REVIEW: ${(summary.accuracySummary.MEDIUM || 0) + (summary.accuracySummary.LOW || 0)}`,
    );
  }

  if (report.type === 'secret-scan') {
    lines.push(
      `  Files Scanned: ${report.filesScanned || 0}  |  Skipped: ${report.skippedFiles || 0}  |  Git Commits Scanned: ${report.commitsScanned || 0}`,
    );
  } else if (report.type === 'dep-scan') {
    lines.push(
      `  Manifests: ${(report.inspectedFiles || []).join(', ') || 'None'}  |  npm: ${report.npmDependenciesCount || 0}  |  Lockfile: ${report.lockPackagesCount || 0}  |  OSV: ${report.osvStatus || 'offline'}`,
    );
  } else if (report.type === 'code-audit') {
    lines.push(
      `  Files Scanned: ${report.filesScanned || 0}  |  Manifests: ${(report.inspectedFiles || []).join(', ') || 'None'}  |  OSV: ${report.osvStatus || 'offline'}`,
    );
  } else if (report.type === 'log-scan') {
    lines.push(
      `  Lines Analyzed: ${report.linesAnalyzed || 0}  |  Unique IPs: ${report.uniqueIps || 0}`,
    );
  }

  const openPorts = report.modules?.ports?.openPorts;
  if (Array.isArray(openPorts) && openPorts.length > 0) {
    lines.push('');
    lines.push(colorize('  Open TCP Ports:', ANSI.bold, useColor));
    for (const p of openPorts) {
      const bannerText = p.banner ? ` -> ${p.banner}` : '';
      lines.push(`    - ${p.port}/tcp (${p.service}) [${p.risk}]${bannerText}`);
    }
  }

  const tlsInfo = report.modules?.tls;
  if (tlsInfo && tlsInfo.available) {
    lines.push('');
    lines.push(colorize('  TLS / Certificate:', ANSI.bold, useColor));
    lines.push(
      `    - Protocol: ${tlsInfo.protocol} | Cipher: ${tlsInfo.cipher || 'N/A'} | Trusted: ${tlsInfo.authorized ? 'Yes' : `No (${tlsInfo.authorizationError})`}`,
    );
    if (tlsInfo.certificate) {
      lines.push(
        `    - Subject: ${tlsInfo.certificate.subject || 'N/A'} | Issuer: ${tlsInfo.certificate.issuer || 'N/A'} | Expires in: ${tlsInfo.certificate.daysRemaining ?? 'N/A'} day(s)`,
      );
    }
  }

  const attackPaths = report.attackPaths || [];
  if (attackPaths.length > 0) {
    lines.push('');
    lines.push(colorize(`  Breach Paths (${attackPaths.length}) - how these findings chain into a real attack:`, ANSI.bold, useColor));
    for (const ap of attackPaths) {
      lines.push(`  ${colorize(`[${ap.severity}]`, severityColor(ap.severity), useColor)} ${colorize(ap.title, ANSI.bold, useColor)}`);
      ap.steps.forEach((step, idx) => {
        const sample = step.findings.slice(0, 2).map((f) => f.title).join('; ');
        const more = step.findings.length > 2 ? ` (+${step.findings.length - 2} more)` : '';
        lines.push(`      ${idx + 1}. ${step.label}  ${colorize(`[${step.technique}]`, ANSI.gray, useColor)}`);
        lines.push(colorize(`         via: ${sample}${more}`, ANSI.dim, useColor));
      });
      lines.push(`      Impact      : ${ap.impact}`);
      lines.push(`      Break it    : ${ap.breakPoint.step}`);
    }
  }

  const fixPlan = report.fixPlan || [];
  if (fixPlan.length > 0) {
    lines.push('');
    lines.push(colorize('  Fix-First Plan - do these in order for the biggest risk reduction:', ANSI.bold, useColor));
    for (const item of fixPlan.slice(0, 5)) {
      const gains = [];
      if (item.breaksAttackPaths.length) gains.push(`breaks ${item.breaksAttackPaths.length} breach path(s)`);
      if (item.scoreGain > 0) gains.push(`+${item.scoreGain} score`);
      gains.push(`resolves ${item.resolves.length} finding(s)`);
      lines.push(`   ${item.rank}. ${colorize(`[${item.worstSeverity}]`, severityColor(item.worstSeverity), useColor)} ${item.action}`);
      lines.push(colorize(`      -> ${gains.join(', ')}`, ANSI.green, useColor));
    }
  }

  const findings = report.findings || [];
  lines.push('');
  lines.push(colorize(`  Findings (${findings.length}):`, ANSI.bold, useColor));

  if (findings.length === 0) {
    lines.push(colorize('    No security findings detected.', ANSI.green, useColor));
  } else {
    for (const f of findings) {
      const badge = colorize(`[${f.severity}]`, severityColor(f.severity), useColor);
      const cvssStr = f.cvss ? ` [CVSS ${f.cvss.score.toFixed(1)}${f.cvss.source === 'calibrated' ? '*' : ''}]` : '';
      const confLabel = f.confidence ? ` [${f.confidence === 'CONFIRMED' ? 'CONFIRMED' : f.confidence === 'HIGH' ? 'HIGH CONF' : 'VERIFY'}]` : '';
      lines.push(`  ${badge}${confLabel}${cvssStr} ${colorize(f.title, ANSI.bold, useColor)} (${f.category})`);
      if (f.location) lines.push(`      Location    : ${f.location}`);
      if (f.description) lines.push(`      Details     : ${f.description}`);
      if (f.evidence) lines.push(`      Evidence    : ${f.evidence}`);
      if (f.poc?.curl) lines.push(`      Verify PoC  : ${f.poc.curl}`);
      if (f.remediation) lines.push(`      Remediation : ${f.remediation}`);
    }
  }

  lines.push('');
  return lines.join('\n');
}
