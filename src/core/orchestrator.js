import crypto from 'node:crypto';
import { parsePortSpec, parseTarget } from './targetParser.js';
import { calculateSecurityScore, sortFindings } from './scoring.js';
import { scanPorts } from '../scanners/portScanner.js';
import { auditTls } from '../scanners/tlsAuditor.js';
import { auditHttp } from '../scanners/httpAuditor.js';
import { probeSensitivePaths } from '../scanners/pathProber.js';

function deduplicateFindings(findings) {
  const seen = new Set();
  const unique = [];
  for (const finding of findings) {
    const key = `${finding.id}::${finding.location}::${finding.evidence}`;
    if (seen.has(key)) continue;
    seen.add(key);
    unique.push(finding);
  }
  return unique;
}

/**
 * Orchestrates a complete security posture assessment against a target URL or host.
 * @param {string} rawTarget
 * @param {{
 *   ports?: string | number[] | false,
 *   enablePorts?: boolean,
 *   enableTls?: boolean,
 *   enableHttp?: boolean,
 *   enablePaths?: boolean,
 *   timeoutMs?: number,
 *   onProgress?: (event: { phase: string, percent: number, message: string }) => void
 * }} [options]
 */
export async function runTargetScan(rawTarget, options = {}) {
  const startedAt = new Date().toISOString();
  const startMs = Date.now();
  const target = parseTarget(rawTarget);
  const timeoutMs = options.timeoutMs || 4000;
  const onProgress = typeof options.onProgress === 'function' ? options.onProgress : () => {};

  const enablePorts = options.enablePorts !== false && options.ports !== false;
  const enableHttp = options.enableHttp !== false;
  const enablePaths = options.enablePaths !== false;

  const findings = [];
  let portScan = null;
  let tlsAudit = null;
  let httpAudit = null;
  let pathAudit = null;

  // 1. Port Scan
  if (enablePorts) {
    const portList = parsePortSpec(options.ports || 'top', target.port);
    onProgress({
      phase: 'ports',
      percent: 15,
      message: `Scanning ${portList.length} TCP ports on ${target.hostname}...`,
    });
    portScan = await scanPorts(target.hostname, portList, {
      timeoutMs: Math.min(timeoutMs, 1500),
      concurrency: 25,
      grabBanner: true,
      httpProbePorts: target.protocol === 'http:' ? [target.port] : [],
    });
    findings.push(...portScan.findings);
  }

  // 2. HTTP & Headers Audit
  let effectiveBaseUrl = target.baseUrl;
  if (enableHttp) {
    onProgress({
      phase: 'http',
      percent: 45,
      message: `Auditing HTTP headers, cookies, CORS, and client leaks on ${target.baseUrl}...`,
    });
    httpAudit = await auditHttp(target, { timeoutMs });
    findings.push(...httpAudit.findings);
    if (httpAudit.reachable && httpAudit.finalUrl) {
      effectiveBaseUrl = httpAudit.finalUrl;
    }
  }

  // 3. TLS / SSL Audit
  const finalIsHttps = effectiveBaseUrl.startsWith('https://');
  const openPort443 = portScan?.openPorts?.some((p) => p.port === 443);
  const shouldAuditTls =
    options.enableTls === true ||
    (options.enableTls !== false && (target.protocol === 'https:' || finalIsHttps || openPort443));

  if (shouldAuditTls) {
    const tlsPort = target.protocol === 'https:' ? target.port : 443;
    onProgress({
      phase: 'tls',
      percent: 65,
      message: `Inspecting TLS protocol, ciphers, and X.509 certificate on ${target.hostname}:${tlsPort}...`,
    });
    tlsAudit = await auditTls(target.hostname, tlsPort, {
      timeoutMs,
      isLocalhost: target.isLocalhost,
    });
    findings.push(...tlsAudit.findings);
  }

  // 4. Sensitive Path Probing
  if (enablePaths && (!httpAudit || httpAudit.reachable)) {
    onProgress({
      phase: 'paths',
      percent: 85,
      message: `Probing exposed files & misconfigurations on ${effectiveBaseUrl}...`,
    });
    pathAudit = await probeSensitivePaths(effectiveBaseUrl, { timeoutMs });
    findings.push(...pathAudit.findings);
  }

  const normalizedFindings = sortFindings(deduplicateFindings(findings));
  const summary = calculateSecurityScore(normalizedFindings);
  const durationMs = Date.now() - startMs;

  onProgress({
    phase: 'done',
    percent: 100,
    message: `Scan completed in ${durationMs}ms (Grade ${summary.grade}, Score ${summary.score}/100).`,
  });

  return {
    id: crypto.randomUUID(),
    type: 'target-scan',
    tool: 'AegisProbe',
    version: '1.0.0',
    startedAt,
    completedAt: new Date().toISOString(),
    durationMs,
    target,
    summary,
    modules: {
      ports: portScan
        ? {
            scannedCount: portScan.scannedCount,
            openPorts: portScan.openPorts,
            closedCount: portScan.closedCount,
            filteredCount: portScan.filteredCount,
            durationMs: portScan.durationMs,
          }
        : null,
      tls: tlsAudit
        ? {
            available: tlsAudit.available,
            protocol: tlsAudit.protocol || null,
            cipher: tlsAudit.cipher || null,
            authorized: tlsAudit.authorized ?? null,
            authorizationError: tlsAudit.authorizationError || null,
            certificate: tlsAudit.certificate || null,
          }
        : null,
      http: httpAudit
        ? {
            reachable: httpAudit.reachable,
            finalUrl: httpAudit.finalUrl || null,
            statusCode: httpAudit.statusCode || null,
            redirectChain: httpAudit.redirectChain || [],
            headers: httpAudit.headers || {},
            cors: httpAudit.cors || null,
            allowedMethods: httpAudit.allowedMethods || [],
            scriptsScanned: httpAudit.scriptsScanned || 0,
          }
        : null,
      paths: pathAudit
        ? {
            probedCount: pathAudit.probedCount,
            exposedPaths: pathAudit.exposedPaths,
            securityTxtPresent: pathAudit.securityTxtPresent,
          }
        : null,
    },
    findings: normalizedFindings,
  };
}
