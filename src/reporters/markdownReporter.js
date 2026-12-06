function safeInline(value) {
  return String(value ?? '')
    .replace(/\|/g, '\\|')
    .replace(/\r?\n/g, ' ')
    .replace(/`/g, "'");
}

function fencedBlock(content, lang = 'text') {
  const text = String(content || '');
  let fence = '```';
  while (text.includes(fence)) {
    fence += '`';
  }
  return `${fence}${lang}\n${text}\n${fence}`;
}

/**
 * Formats a scan report as a triage-ready Markdown vulnerability assessment report
 * with CVSS v3.1 vectors, reproduction steps, cURL verification PoCs, and remediation guidance.
 * @param {object} report
 */
export function formatMarkdownReport(report, options = {}) {
  const summary = report.summary || { score: 0, grade: 'N/A', riskLevel: 'UNKNOWN', counts: {} };
  const targetLabel = report.target?.baseUrl || report.rootDir || 'Target';
  const rawFindings = report.findings || [];
  const platform = options.platform ? String(options.platform).toLowerCase() : null;
  const bountyOnly = Boolean(options.bountyOnly || platform === 'h1' || platform === 'bugcrowd' || platform === 'intigriti');
  const verifiedOnly = Boolean(options.verifiedOnly);

  const findings = rawFindings.filter((f) => {
    if (bountyOnly && f.bounty?.signal === 'NOISE_OOS') return false;
    if (verifiedOnly && f.confidence !== 'CONFIRMED' && f.confidence !== 'HIGH' && !f.verified) return false;
    return true;
  });
  const testedDate = String(report.completedAt || report.startedAt || new Date().toISOString()).slice(0, 10);
  const lines = [];

  lines.push(
    platform === 'h1'
      ? `# HackerOne Submission Draft — AegisProbe Security Report`
      : platform === 'bugcrowd'
        ? `# Bugcrowd VRT Submission Draft — AegisProbe Security Report`
        : `# AegisProbe Security Assessment Report`,
  );
  lines.push('');
  lines.push(`- **Target:** \`${safeInline(targetLabel)}\``);
  lines.push(`- **Tested On:** ${testedDate}`);
  lines.push(`- **Report ID:** \`${safeInline(report.id || 'N/A')}\``);
  lines.push(`- **Duration:** ${report.durationMs || 0}ms`);
  lines.push(`- **Security Posture:** **${summary.score}/100 (Grade ${summary.grade})** — **${summary.riskLevel} RISK**`);
  if (bountyOnly || verifiedOnly) {
    const modeTags = [bountyOnly ? 'Bounty/Chainable Leads' : null, verifiedOnly ? 'Verified/High-Confidence Only' : null]
      .filter(Boolean)
      .join(' + ');
    lines.push(`- **Triage Filter (${modeTags}):** Showing **${findings.length}** actionable lead(s) (filtered out ${rawFindings.length - findings.length} OOS/Informative item(s)).`);
  }
  lines.push('');
  lines.push('## Severity Summary');
  lines.push('');
  lines.push('| Critical | High | Medium | Low | Info | Total |');
  lines.push('| :---: | :---: | :---: | :---: | :---: | :---: |');
  lines.push(
    `| ${summary.counts?.CRITICAL || 0} | ${summary.counts?.HIGH || 0} | ${summary.counts?.MEDIUM || 0} | ${summary.counts?.LOW || 0} | ${summary.counts?.INFO || 0} | ${findings.length} |`,
  );
  lines.push('');

  if (findings.length > 0) {
    lines.push('## Findings Overview');
    lines.push('');
    lines.push('| # | Severity | CVSS v3.1 | Finding | CWE | Location |');
    lines.push('| :---: | :---: | :---: | :--- | :--- | :--- |');
    findings.forEach((f, idx) => {
      const cvssStr = f.cvss ? `${f.cvss.score.toFixed(1)}` : '-';
      lines.push(
        `| ${idx + 1} | **${safeInline(f.severity)}** | ${cvssStr} | ${safeInline(f.title)} | ${safeInline(f.cwe || '-')} | \`${safeInline(f.location || '-')}\` |`,
      );
    });
    lines.push('');
    lines.push('---');
    lines.push('');
    lines.push('## Detailed Findings & Reproduction');
    lines.push('');

    findings.forEach((f, idx) => {
      lines.push(`### ${idx + 1}. [${f.severity}] ${f.title}`);
      lines.push('');
      lines.push(`- **Rule ID:** \`${safeInline(f.id)}\` | **Category:** ${safeInline(f.category)} | **Confidence:** \`${safeInline(f.confidence || 'HIGH')}\``);
      if (f.cvss) {
        lines.push(`- **CVSS v3.1:** **${f.cvss.score.toFixed(1)}** (\`${f.cvss.vector}\`)`);
      }
      if (f.bounty) {
        lines.push(`- **Bounty Triage:** \`${f.bounty.signal}\` | **Bugcrowd VRT:** ${safeInline(f.bounty.vrt)} | **Dupe Risk:** ${f.bounty.dupeRisk}`);
      }
      if (f.cwe || f.owasp) {
        lines.push(`- **Classification:** ${[f.cwe, f.owasp].filter(Boolean).join(' • ')}`);
      }
      if (f.location) {
        lines.push(`- **Location:** \`${safeInline(f.location)}\``);
      }
      lines.push('');
      lines.push('#### Summary');
      lines.push(f.description || 'No description provided.');
      lines.push('');

      if (Array.isArray(f.stepsToReproduce) && f.stepsToReproduce.length > 0) {
        lines.push('#### Steps to Reproduce');
        f.stepsToReproduce.forEach((step, sIdx) => {
          lines.push(`${sIdx + 1}. ${step}`);
        });
        lines.push('');
      }

      if (f.poc?.curl || f.evidence) {
        lines.push('#### Supporting Evidence / Verification');
        if (f.poc?.curl) {
          lines.push(fencedBlock(f.poc.curl, 'bash'));
          lines.push('');
        }
        if (f.evidence) {
          lines.push(fencedBlock(f.evidence, 'text'));
          lines.push('');
        }
      }

      if (f.impact) {
        lines.push('#### Impact');
        lines.push(`**${f.impact}**`);
        lines.push('');
      }
      if (f.bounty?.hint) {
        lines.push(`> **Bounty Verification Tip:** ${f.bounty.hint}`);
        lines.push('');
      }

      if (f.remediation) {
        lines.push('#### Remediation');
        lines.push(f.remediation);
        lines.push('');
      }

      if (f.fixSnippet) {
        lines.push('#### Suggested Patch');
        lines.push(fencedBlock(f.fixSnippet, 'text'));
        lines.push('');
      }
    });
  } else {
    lines.push('## Findings');
    lines.push('');
    lines.push('No security findings detected.');
    lines.push('');
  }

  return lines.join('\n');
}
