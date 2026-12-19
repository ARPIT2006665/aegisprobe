import { resolveFindingCvss } from './cvss.js';
import { enrichFindingReportFields } from './pocBuilder.js';
import { classifyFindingBounty, summarizeBountyPotential } from './bountyClassifier.js';

export const SEVERITIES = ['CRITICAL', 'HIGH', 'MEDIUM', 'LOW', 'INFO'];

export const CONFIDENCE_LEVELS = new Set(['CONFIRMED', 'HIGH', 'MEDIUM', 'LOW']);

function inferFindingConfidence(id, severity) {
  const ruleId = String(id || '');
  if (
    /^(?:CORS-ARBITRARY|CORS-NULL-ORIGIN|CORS-REGEX-BYPASS|CORS-WILDCARD-CREDS|JWT-ALG-NONE|JWT-WEAK-HMAC|JWT-EMBEDDED-JWK|JWKS-PRIVATE-KEY|JWKS-WEAK-RSA|APPSEC-OPEN-REDIRECT|APPSEC-RACE-CONDITION|APPSEC-REFLECTED-XSS|APPSEC-SQL-ERROR-LEAK|APPSEC-SSTI-PROBE|APPSEC-CRLF-INJECTION|APPSEC-PATH-TRAVERSAL|RULE-HEADER-ACL-BYPASS|DNS-SUBDOMAIN-TAKEOVER|TLS-CERT-EXPIRED|TLS-SELF-SIGNED|TLS-HOSTNAME-MISMATCH|EXPOSED-ENV|EXPOSED-GIT-|EXPOSED-SPRING-ACTUATOR-ENV|EXPOSED-TERRAFORM-STATE|EXPOSED-BACKUP-SQL|EXPOSED-DUMP-SQL|EXPOSED-HTPASSWD|EXPOSED-NPMRC|EXPOSED-SOURCEMAP|EXPOSED-AWS-CREDENTIALS|EXPOSED-WP-CONFIG-BACKUP|EXPOSED-SVN-METADATA|SAST-TAINT-|CVE-|SEC-AWS-|SEC-GITHUB-|SEC-STRIPE-LIVE|SEC-PRIVATE-KEY|SEC-NPM-|SEC-PYPI-|SEC-GCP-|SEC-SLACK-|SEC-DB-URI-CREDS|HTTP-HTTPS-DOWNGRADE|HTTP-CLEARTEXT-PASSWORD-FORM|DEP-LOCK-HTTP-TARBALL|DEP-PY-EXTRA-INDEX-URL|CICD-GHA-PWN-REQUEST|CICD-GHA-PERMISSIVE-TOKEN)/.test(
      ruleId,
    )
  ) {
    return 'CONFIRMED';
  }
  if (
    /^(?:APPSEC-GRAPHQL-|APPSEC-IDOR-|APPSEC-SSRF-SIGNAL|EXPOSED-SWAGGER|EXPOSED-OPENAPI|EXPOSED-PHPINFO|EXPOSED-APACHE-STATUS|EXPOSED-JAVA-WEBXML|EXPOSED-ASPNET-ELMAH|EXPOSED-SPRING-ACTUATOR-MAPPINGS|EXPOSED-PERMISSIVE-CROSSDOMAIN|HTTP-TRACE-ENABLED|HTTP-NO-HTTPS-REDIRECT|HTTP-MIXED-CONTENT|HTTP-MISSING-SRI|DNS-|TLS-|HDR-|COOKIE-|SAST-|IAC-|CICD-|DEP-|SIEM-|SEC-SENDGRID|SEC-HUGGINGFACE|SEC-MAILGUN|SEC-SQUARE)/.test(
      ruleId,
    )
  ) {
    return 'HIGH';
  }
  if (severity === 'CRITICAL' || severity === 'HIGH') return 'HIGH';
  if (severity === 'INFO') return 'HIGH';
  return 'MEDIUM';
}

export const SEVERITY_ORDER = {
  CRITICAL: 5,
  HIGH: 4,
  MEDIUM: 3,
  LOW: 2,
  INFO: 1,
};

const PENALTY_PER_SEVERITY = {
  CRITICAL: 22,
  HIGH: 12,
  MEDIUM: 6,
  LOW: 2,
  INFO: 0,
};

const MAX_PENALTY_PER_SEVERITY = {
  CRITICAL: 66,
  HIGH: 48,
  MEDIUM: 30,
  LOW: 12,
  INFO: 0,
};

/**
 * Builds a normalized security finding object with CVSS v3.1 score, impact, and verification PoC metadata.
 * @param {object} input
 */
export function createFinding({
  id,
  category,
  title,
  severity = 'INFO',
  description,
  evidence = '',
  remediation = '',
  cwe = '',
  owasp = '',
  location = '',
  cvss = undefined,
  impact = '',
  stepsToReproduce = undefined,
  poc = undefined,
  fixSnippet = '',
  references = undefined,
  confidence = undefined,
  verified = undefined,
}) {
  const normalizedSeverity = SEVERITY_ORDER[severity] ? severity : 'INFO';
  const resolvedConfidence = CONFIDENCE_LEVELS.has(String(confidence || '').toUpperCase())
    ? String(confidence).toUpperCase()
    : inferFindingConfidence(id, normalizedSeverity);
  const isVerified = typeof verified === 'boolean' ? verified : resolvedConfidence === 'CONFIRMED' || resolvedConfidence === 'HIGH';
  const resolvedCvss = resolveFindingCvss({ id, severity: normalizedSeverity, cvss });
  const enriched = enrichFindingReportFields({
    id,
    category,
    title,
    severity: normalizedSeverity,
    description,
    evidence,
    location,
    impact,
    stepsToReproduce,
    poc,
    fixSnippet,
  });

  return {
    id,
    category,
    title,
    severity: normalizedSeverity,
    cvss: resolvedCvss,
    description,
    evidence,
    impact: enriched.impact,
    stepsToReproduce: enriched.stepsToReproduce,
    poc: enriched.poc,
    fixSnippet: enriched.fixSnippet,
    confidence: resolvedConfidence,
    verified: isVerified,
    bounty: classifyFindingBounty({ id, category, severity: normalizedSeverity }),
    remediation,
    cwe,
    owasp,
    location,
    references: Array.isArray(references) ? references : [],
  };
}

/**
 * Sorts findings by severity descending, CVSS score descending, then category and title.
 * @param {Array<ReturnType<createFinding>>} findings
 */
export function sortFindings(findings) {
  return [...findings].sort((a, b) => {
    const diff = (SEVERITY_ORDER[b.severity] || 0) - (SEVERITY_ORDER[a.severity] || 0);
    if (diff !== 0) return diff;
    const cvssDiff = (b.cvss?.score ?? 0) - (a.cvss?.score ?? 0);
    if (cvssDiff !== 0) return cvssDiff;
    const catDiff = String(a.category).localeCompare(String(b.category));
    if (catDiff !== 0) return catDiff;
    return String(a.title).localeCompare(String(b.title));
  });
}

/**
 * Computes security posture score (0-100), letter grade, counts, and overall risk level.
 * When `options.inconclusive` is set (e.g. the target could not be reached), no score is awarded:
 * an empty finding list from an unreachable host is NOT evidence of good security.
 * @param {Array<ReturnType<createFinding>>} findings
 * @param {{ inconclusive?: boolean, reason?: string }} [options]
 */
export function calculateSecurityScore(findings, options = {}) {
  const counts = {
    CRITICAL: 0,
    HIGH: 0,
    MEDIUM: 0,
    LOW: 0,
    INFO: 0,
  };
  const accuracySummary = {
    CONFIRMED: 0,
    HIGH: 0,
    MEDIUM: 0,
    LOW: 0,
  };

  for (const f of findings) {
    const sev = SEVERITY_ORDER[f.severity] ? f.severity : 'INFO';
    counts[sev] += 1;
    const conf = CONFIDENCE_LEVELS.has(String(f.confidence || '').toUpperCase())
      ? String(f.confidence).toUpperCase()
      : 'HIGH';
    accuracySummary[conf] += 1;
  }

  let totalPenalty = 0;
  for (const sev of SEVERITIES) {
    const raw = counts[sev] * PENALTY_PER_SEVERITY[sev];
    totalPenalty += Math.min(raw, MAX_PENALTY_PER_SEVERITY[sev]);
  }

  const score = Math.max(0, Math.min(100, 100 - totalPenalty));

  let grade = 'F';
  if (score >= 95) grade = 'A+';
  else if (score >= 85) grade = 'A';
  else if (score >= 70) grade = 'B';
  else if (score >= 55) grade = 'C';
  else if (score >= 40) grade = 'D';

  let riskLevel = 'LOW';
  if (counts.CRITICAL > 0 || score < 40) riskLevel = 'CRITICAL';
  else if (counts.HIGH > 0 || score < 60) riskLevel = 'HIGH';
  else if (counts.MEDIUM > 0 || score < 80) riskLevel = 'MEDIUM';
  else if (score >= 95 && counts.LOW === 0) riskLevel = 'MINIMAL';

  if (options.inconclusive) {
    return {
      score: null,
      grade: 'N/A',
      riskLevel: 'UNKNOWN',
      inconclusive: true,
      inconclusiveReason: options.reason || 'Target could not be assessed.',
      totalFindings: findings.length,
      counts,
      accuracySummary,
      bountySummary: summarizeBountyPotential(findings),
    };
  }

  return {
    score,
    grade,
    riskLevel,
    inconclusive: false,
    totalFindings: findings.length,
    counts,
    accuracySummary,
    bountySummary: summarizeBountyPotential(findings),
  };
}

/**
 * Compares two scan reports (current vs baseline) to compute score delta, new regressions, and fixed findings.
 * @param {object} currentReport
 * @param {object} previousReport
 */
export function compareScanReports(currentReport, previousReport) {
  const keyOf = (f) => `${f.id}::${f.severity}::${f.title}`;
  const prevMap = new Map();
  for (const f of previousReport?.findings || []) {
    const k = keyOf(f);
    if (!prevMap.has(k)) prevMap.set(k, f);
  }

  const currMap = new Map();
  for (const f of currentReport?.findings || []) {
    const k = keyOf(f);
    if (!currMap.has(k)) currMap.set(k, f);
  }

  const newFindings = [];
  const unchangedFindings = [];
  const fixedFindings = [];

  for (const [k, f] of currMap.entries()) {
    if (prevMap.has(k)) unchangedFindings.push(f);
    else newFindings.push(f);
  }

  for (const [k, f] of prevMap.entries()) {
    if (!currMap.has(k)) fixedFindings.push(f);
  }

  const currScore = currentReport?.summary?.score ?? 0;
  const prevScore = previousReport?.summary?.score ?? 0;

  return {
    currentId: currentReport?.id,
    previousId: previousReport?.id,
    scoreDelta: currScore - prevScore,
    currentScore: currScore,
    previousScore: prevScore,
    newCount: newFindings.length,
    fixedCount: fixedFindings.length,
    unchangedCount: unchangedFindings.length,
    newFindings: sortFindings(newFindings),
    fixedFindings: sortFindings(fixedFindings),
  };
}
