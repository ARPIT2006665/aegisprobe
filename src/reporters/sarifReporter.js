function mapSeverityToSarifLevel(severity) {
  switch (severity) {
    case 'CRITICAL':
    case 'HIGH':
      return 'error';
    case 'MEDIUM':
      return 'warning';
    case 'LOW':
    case 'INFO':
    default:
      return 'note';
  }
}

function mapSeverityToSecurityScore(severity) {
  switch (severity) {
    case 'CRITICAL':
      return '9.5';
    case 'HIGH':
      return '7.8';
    case 'MEDIUM':
      return '5.3';
    case 'LOW':
      return '3.1';
    default:
      return '1.0';
  }
}

/**
 * Formats a scan or secret-audit report as SARIF v2.1.0 (compatible with GitHub Code Scanning).
 * @param {object} report
 */
export function formatSarifReport(report) {
  const findings = report.findings || [];
  const rulesMap = new Map();

  for (const f of findings) {
    if (!rulesMap.has(f.id)) {
      rulesMap.set(f.id, {
        id: f.id,
        name: f.title,
        shortDescription: { text: f.title },
        fullDescription: { text: f.description || f.title },
        help: {
          text: f.remediation || 'Review and remediate the security finding.',
          markdown: `**Category:** ${f.category}\n\n${f.description}${f.impact ? `\n\n**Impact:** ${f.impact}` : ''}\n\n**Remediation:** ${f.remediation || 'N/A'}${f.cwe ? `\n\n**CWE:** ${f.cwe}` : ''}${f.cvss ? `\n\n**CVSS v3.1:** ${f.cvss.score} (\`${f.cvss.vector}\`)` : ''}`,
        },
        properties: {
          tags: ['security', f.category, f.cwe].filter(Boolean),
          'security-severity': String(f.cvss?.score ?? mapSeverityToSecurityScore(f.severity)),
          cvssVector: f.cvss?.vector || undefined,
        },
      });
    }
  }

  const results = findings.map((f) => {
    const locStr = String(f.location || report.target?.baseUrl || report.rootDir || 'target');
    const lineMatch = locStr.match(/^(.*):(\d+)$/);
    const uri = lineMatch ? lineMatch[1] : locStr;
    const startLine = lineMatch ? Math.max(1, Number(lineMatch[2])) : 1;

    return {
      ruleId: f.id,
      level: mapSeverityToSarifLevel(f.severity),
      message: {
        text: `${f.title}: ${f.description}${f.evidence ? ` [Evidence: ${f.evidence}]` : ''}`,
      },
      locations: [
        {
          physicalLocation: {
            artifactLocation: { uri },
            region: { startLine },
          },
        },
      ],
      properties: {
        severity: f.severity,
        category: f.category,
        cwe: f.cwe || undefined,
        cvssScore: f.cvss?.score ?? undefined,
        cvssVector: f.cvss?.vector || undefined,
      },
    };
  });

  const sarif = {
    $schema: 'https://raw.githubusercontent.com/oasis-tcs/sarif-spec/master/Schemata/sarif-schema-2.1.0.json',
    version: '2.1.0',
    runs: [
      {
        tool: {
          driver: {
            name: 'AegisProbe',
            version: report.version || '1.0.0',
            informationUri: 'https://github.com/aegisprobe/aegisprobe',
            rules: Array.from(rulesMap.values()),
          },
        },
        results,
      },
    ],
  };

  return JSON.stringify(sarif, null, 2);
}
