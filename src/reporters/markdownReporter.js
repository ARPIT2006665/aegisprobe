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
  lines.push(
    summary.inconclusive
      ? `- **Security Posture:** **N/A — INCONCLUSIVE** (${safeInline(summary.inconclusiveReason)})`
      : `- **Security Posture:** **${summary.score}/100 (Grade ${summary.grade})** — **${summary.riskLevel} RISK**`,
  );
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
  // Counts reflect exactly the findings listed in this document (after any triage filter).
  const shownCounts = { CRITICAL: 0, HIGH: 0, MEDIUM: 0, LOW: 0, INFO: 0 };
  for (const f of findings) if (f.severity in shownCounts) shownCounts[f.severity] += 1;
  lines.push(
    `| ${shownCounts.CRITICAL} | ${shownCounts.HIGH} | ${shownCounts.MEDIUM} | ${shownCounts.LOW} | ${shownCounts.INFO} | ${findings.length} |`,
  );
  lines.push('');

  const shownIds = new Set(findings.map((f) => f.id));
  const attackPaths = (report.attackPaths || []).filter((ap) => ap.steps.every((st) => st.findings.some((sf) => shownIds.has(sf.id))));
  if (attackPaths.length > 0) {
    lines.push('## Breach Paths (Chained Impact)');
    lines.push('');
    lines.push('Individual findings below combine into these end-to-end attack scenarios:');
    lines.push('');
    for (const ap of attackPaths) {
      lines.push(`### [${ap.severity}] ${safeInline(ap.title)}`);
      lines.push('');
      ap.steps.forEach((st, idx) => {
        const via = st.findings.filter((sf) => shownIds.has(sf.id)).map((sf) => safeInline(sf.title)).join('; ');
        lines.push(`${idx + 1}. **${safeInline(st.label)}** — _${safeInline(st.technique)}_ — via ${via}`);
      });
      lines.push('');
      lines.push(`- **Impact:** ${safeInline(ap.impact)}`);
      lines.push(`- **Break the chain:** ${safeInline(ap.breakPoint?.advice || ap.breakPoint?.step)}`);
      lines.push('');
    }
  }

  const fixPlan = (report.fixPlan || []).filter((item) => item.resolves.some((r) => shownIds.has(r.id)));
  if (fixPlan.length > 0) {
    lines.push('## Fix-First Plan');
    lines.push('');
    lines.push('| Order | Fix | Worst Severity | Breach Paths Broken | Findings Resolved | Score Gain |');
    lines.push('| :---: | --- | :---: | :---: | :---: | :---: |');
    fixPlan.slice(0, 10).forEach((item, idx) => {
      lines.push(
        `| ${idx + 1} | ${safeInline(item.action)} | ${item.worstSeverity} | ${item.breaksAttackPaths.length} | ${item.resolves.length} | +${item.scoreGain} |`,
      );
    });
    lines.push('');
  }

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
