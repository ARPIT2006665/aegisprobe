import crypto from 'node:crypto';
import { calculateSecurityScore, sortFindings } from './scoring.js';
import { buildAttackPaths, buildFixPlan } from './attackPaths.js';
import { VERSION } from '../version.js';

/**
 * Adds the derived analysis every report carries: posture summary, Breach Path attack chains,
 * and the Fix-First remediation plan.
 * @param {Array<object>} findings  already sorted findings
 * @param {{ inconclusive?: boolean, reason?: string }} [scoreOptions]
 */
export function analyzeFindings(findings, scoreOptions = {}) {
  const summary = calculateSecurityScore(findings, scoreOptions);
  const attackPaths = buildAttackPaths(findings);
  const fixPlan = buildFixPlan(findings, attackPaths);
  summary.attackPathCount = attackPaths.length;
  return { summary, attackPaths, fixPlan };
}

/**
 * Builds a complete, normalized report object for any scan type.
 * @param {{
 *   type: string,
 *   startMs: number,
 *   startedAt: string,
 *   findings: Array<object>,
 *   fields?: object,
 *   scoreOptions?: { inconclusive?: boolean, reason?: string }
 * }} input
 */
export function buildReport({ type, startMs, startedAt, findings, fields = {}, scoreOptions = {} }) {
  const sorted = sortFindings(findings || []);
  const { summary, attackPaths, fixPlan } = analyzeFindings(sorted, scoreOptions);
  return {
    id: crypto.randomUUID(),
    type,
    tool: 'AegisProbe',
    version: VERSION,
    startedAt,
    completedAt: new Date().toISOString(),
    durationMs: Date.now() - startMs,
    ...fields,
    summary,
    attackPaths,
    fixPlan,
    findings: sorted,
  };
}

/**
 * Returns a copy of a report restricted to the findings accepted by `predicate`, with summary,
 * attack paths and fix plan recomputed so every number shown matches the findings shown.
 * @param {object} report
 * @param {(finding: object) => boolean} predicate
 */
export function filterReport(report, predicate) {
  const findings = (report.findings || []).filter(predicate);
  const scoreOptions = report.summary?.inconclusive
    ? { inconclusive: true, reason: report.summary.inconclusiveReason }
    : {};
  return { ...report, ...analyzeFindings(findings, scoreOptions), findings };
}
