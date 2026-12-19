import crypto from 'node:crypto';
import path from 'node:path';
import { parsePortSpec, parseTarget } from './targetParser.js';
import { sortFindings } from './scoring.js';
import { analyzeFindings } from './reportBuilder.js';
import { matchKnownExploitedVersions } from './versionIntel.js';
import { evaluateTargetScope } from './scopeManager.js';
import { scanPorts } from '../scanners/portScanner.js';
import { auditTls } from '../scanners/tlsAuditor.js';
import { auditHttp } from '../scanners/httpAuditor.js';
import { probeSensitivePaths } from '../scanners/pathProber.js';
import { auditDns } from '../scanners/dnsAuditor.js';
import { probeAppSec } from '../scanners/appSecProber.js';
import { crawlSite } from '../scanners/webCrawler.js';
import { runCustomRuleScan } from '../scanners/customRuleEngine.js';
import { VERSION } from '../version.js';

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
 *   enableDns?: boolean,
 *   enableAppSec?: boolean,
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

  const scopeCheck = options.scope ? evaluateTargetScope(target.hostname, options.scope) : { allowed: true, reason: 'Unrestricted local/explicit target' };
  if (!scopeCheck.allowed) {
    throw new Error(`Scope Policy Blocked Scan: ${scopeCheck.reason}`);
  }

  const enablePorts = options.enablePorts !== false && options.ports !== false;
  const enableHttp = options.enableHttp !== false;
  const enablePaths = options.enablePaths !== false;
  const enableDns = options.enableDns !== false;
  const enableAppSec = options.enableAppSec !== false;
  const enableCrawl = options.enableCrawl !== false;
  const enableRules = options.enableRules !== false;

  const findings = [];
  let portScan = null;
  let tlsAudit = null;
  let httpAudit = null;
  let pathAudit = null;
  let dnsAudit = null;
  let appSecAudit = null;
  let crawlAudit = null;
  let ruleAudit = null;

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

  // 2. DNS Posture Audit (public domains)
  if (enableDns) {
    onProgress({
      phase: 'dns',
      percent: 28,
      message: `Auditing DNS SPF, DMARC, CAA & CNAME records for ${target.hostname}...`,
    });
    dnsAudit = await auditDns(target.hostname, {
      timeoutMs,
      isLocalhost: target.isLocalhost,
      enableCt: Boolean(options.enableCt),
    });
    findings.push(...dnsAudit.findings);
  }

  // 3. HTTP & Headers Audit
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

  // 4. TLS / SSL Audit
  const finalIsHttps = effectiveBaseUrl.startsWith('https://');
  const openPort443 = portScan?.openPorts?.some((p) => p.port === 443);
  const shouldAuditTls =
    options.enableTls === true ||
    (options.enableTls !== false && (target.protocol === 'https:' || finalIsHttps || openPort443));

  if (shouldAuditTls) {
    const tlsPort = target.protocol === 'https:' ? target.port : 443;
    onProgress({
      phase: 'tls',
      percent: 62,
      message: `Inspecting TLS protocol, ciphers, and X.509 certificate on ${target.hostname}:${tlsPort}...`,
    });
    tlsAudit = await auditTls(target.hostname, tlsPort, {
      timeoutMs,
      isLocalhost: target.isLocalhost,
    });
    findings.push(...tlsAudit.findings);
  }

  // 5. Sensitive Path Probing
  if (enablePaths && (!httpAudit || httpAudit.reachable)) {
    onProgress({
      phase: 'paths',
      percent: 78,
      message: `Probing exposed files & misconfigurations on ${effectiveBaseUrl}...`,
    });
    pathAudit = await probeSensitivePaths(effectiveBaseUrl, { timeoutMs });
    findings.push(...pathAudit.findings);
  }

  // 6. Auto Web Crawler & API Endpoint Discovery (feeds attack surface into AppSec & differential probes)
  if (enableCrawl && httpAudit?.reachable) {
    onProgress({
      phase: 'crawl',
      percent: 82,
      message: `Crawling same-origin routes, OpenAPI specs & JS endpoints on ${effectiveBaseUrl}...`,
    });
    crawlAudit = await crawlSite(effectiveBaseUrl, {
      maxPages: options.maxPages || 15,
      timeoutMs,
    });
  }

  // 7. Active AppSec Probes (XSS, SQLi, SSTI, SSRF, LFI, CRLF, Open Redirect, GraphQL, JWT, Prototype Pollution)
  if (enableAppSec && (!httpAudit || httpAudit.reachable)) {
    onProgress({
      phase: 'appsec',
      percent: 90,
      message: `Running active AppSec probes across discovered routes & params on ${effectiveBaseUrl}...`,
    });
    appSecAudit = await probeAppSec(effectiveBaseUrl, {
      timeoutMs,
      sampleBody: httpAudit?.bodyPreview || '',
      setCookieHeaders: httpAudit?.rawCookies || [],
      responseHeaders: httpAudit?.headers || null,
      enableRace: Boolean(options.enableRace),
      crawledRoutes: crawlAudit?.discoveredRoutes || [],
      apiEndpoints: crawlAudit?.apiEndpoints || [],
      parameterizedUrls: crawlAudit?.parameterizedUrls || [],
      discoveredParams: crawlAudit?.discoveredParams || [],
    });
    findings.push(...appSecAudit.findings);
  }

  // 8. Declarative Custom Rules & Differential Auth/ACL Bypass Probes
  if (enableRules && (!httpAudit || httpAudit.reachable)) {
    onProgress({
      phase: 'rules',
      percent: 96,
      message: `Executing declarative security templates & differential ACL probes on ${effectiveBaseUrl}...`,
    });
    const combinedAuthPaths = Array.from(
      new Set([...(options.authPaths || []), ...(options.authHeader ? crawlAudit?.apiEndpoints?.slice(0, 10) || [] : [])]),
    );
    ruleAudit = await runCustomRuleScan(effectiveBaseUrl, {
      timeoutMs,
      rulesDir: options.rulesDir || path.resolve('.aegisprobe', 'rules'),
      authHeader: options.authHeader,
      altAuthHeader: options.altAuthHeader,
      authPaths: combinedAuthPaths,
    });
    findings.push(...ruleAudit.findings);
  }

  // 9. Version fingerprint -> known-exploited vulnerability correlation (offline, passive)
  const banners = [];
  const headerSource = httpAudit?.headers || {};
  for (const [key, label] of [['server', 'Server'], ['poweredBy', 'X-Powered-By']]) {
    const value = headerSource[key];
    if (value) banners.push({ source: `HTTP ${label} header`, value: String(value), location: effectiveBaseUrl });
  }
  for (const open of portScan?.openPorts || []) {
    if (open.banner) banners.push({ source: `TCP ${open.port}/${open.service} banner`, value: String(open.banner), location: `${target.hostname}:${open.port}` });
  }
  findings.push(...matchKnownExploitedVersions(banners));

  // Reachability: if nothing on the target answered, the absence of findings proves nothing.
  const dnsFailed = findings.some((f) => f.id === 'NET-DNS-ERROR');
  const httpDown = Boolean(httpAudit) && !httpAudit.reachable;
  const noOpenPorts = !portScan || (portScan.openPorts || []).length === 0;
  const tlsAnswered = Boolean(tlsAudit?.available);
  let inconclusiveReason = null;
  if (dnsFailed) {
    inconclusiveReason = `Hostname "${target.hostname}" could not be resolved. No checks reached the target.`;
  } else if ((httpDown || !httpAudit) && noOpenPorts && !tlsAnswered) {
    inconclusiveReason = `Target ${target.baseUrl} did not respond on any probed port/protocol. Results cannot be scored.`;
  }

  const normalizedFindings = sortFindings(deduplicateFindings(findings));
  const { summary, attackPaths, fixPlan } = analyzeFindings(
    normalizedFindings,
    inconclusiveReason ? { inconclusive: true, reason: inconclusiveReason } : {},
  );
  const durationMs = Date.now() - startMs;

  onProgress({
    phase: 'done',
    percent: 100,
    message: summary.inconclusive
      ? `Scan inconclusive after ${durationMs}ms: ${summary.inconclusiveReason}`
      : `Scan completed in ${durationMs}ms (Grade ${summary.grade}, Score ${summary.score}/100).`,
  });

  return {
    id: crypto.randomUUID(),
    type: 'target-scan',
    tool: 'AegisProbe',
    version: VERSION,
    startedAt,
    completedAt: new Date().toISOString(),
    durationMs,
    target,
    scope: scopeCheck,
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
      dns: dnsAudit
        ? {
            skipped: dnsAudit.skipped,
            reason: dnsAudit.reason || null,
            domain: dnsAudit.domain || null,
            spf: dnsAudit.spf,
            dmarc: dnsAudit.dmarc,
            caaCount: dnsAudit.caa?.length || 0,
            mxCount: dnsAudit.mx?.length || 0,
            cnameCount: dnsAudit.cname?.length || 0,
            ctSubdomains: dnsAudit.ctSubdomains || [],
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
            sourceMapsExposed: httpAudit.sourceMapsExposed || 0,
          }
        : null,
      paths: pathAudit
        ? {
            probedCount: pathAudit.probedCount,
            exposedPaths: pathAudit.exposedPaths,
            securityTxtPresent: pathAudit.securityTxtPresent,
          }
        : null,
      appsec: appSecAudit
        ? {
            openRedirectFound: appSecAudit.openRedirectFound,
            graphqlIntrospection: appSecAudit.graphqlIntrospection,
            jwtInspectedCount: appSecAudit.jwtInspectedCount,
          }
        : null,
      crawler: crawlAudit
        ? {
            pagesCrawled: crawlAudit.pagesCrawled,
            discoveredRoutes: crawlAudit.discoveredRoutes,
            apiEndpoints: crawlAudit.apiEndpoints,
            openApiSpecs: crawlAudit.openApiSpecs,
          }
        : null,
      rules: ruleAudit
        ? {
            templatesExecuted: ruleAudit.templatesExecuted,
            differentialChecks: ruleAudit.differentialChecks,
          }
        : null,
    },
    attackPaths,
    fixPlan,
    findings: normalizedFindings,
  };
}
