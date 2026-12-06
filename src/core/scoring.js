import { resolveFindingCvss } from './cvss.js';
import { enrichFindingReportFields } from './pocBuilder.js';
import { classifyFindingBounty, summarizeBountyPotential } from './bountyClassifier.js';

export const SEVERITIES = ['CRITICAL', 'HIGH', 'MEDIUM', 'LOW', 'INFO'];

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
}) {
  const normalizedSeverity = SEVERITY_ORDER[severity] ? severity : 'INFO';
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
 * @param {Array<ReturnType<createFinding>>} findings
 */
export function calculateSecurityScore(findings) {
  const counts = {
    CRITICAL: 0,
    HIGH: 0,
    MEDIUM: 0,
    LOW: 0,
    INFO: 0,
  };

  for (const f of findings) {
    const sev = SEVERITY_ORDER[f.severity] ? f.severity : 'INFO';
    counts[sev] += 1;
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

  return {
    score,
    grade,
    riskLevel,
    totalFindings: findings.length,
    counts,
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
