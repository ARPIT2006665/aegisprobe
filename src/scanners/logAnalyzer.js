import fs from 'node:fs/promises';
import path from 'node:path';
import { createFinding } from '../core/scoring.js';

export const SAMPLE_ATTACK_LOG = [
  '198.51.100.42 - - [05/Dec/2026:10:01:02 +0000] "GET /products?id=1%27+OR+1%3D1-- HTTP/1.1" 200 4120 "-" "sqlmap/1.8.2"',
  '198.51.100.42 - - [05/Dec/2026:10:01:05 +0000] "GET /search?q=<script>alert(1)</script> HTTP/1.1" 200 1830 "-" "Mozilla/5.0"',
  '203.0.113.77 - - [05/Dec/2026:10:02:10 +0000] "GET /download?file=../../../../etc/passwd HTTP/1.1" 403 210 "-" "curl/8.4.0"',
  '203.0.113.77 - - [05/Dec/2026:10:02:14 +0000] "POST /api/ping?host=127.0.0.1;cat+/etc/shadow HTTP/1.1" 500 512 "-" "Nuclei - Open-source project"',
  '192.0.2.99 - - [05/Dec/2026:10:03:01 +0000] "POST /api/login HTTP/1.1" 401 118 "-" "python-requests/2.31"',
  '192.0.2.99 - - [05/Dec/2026:10:03:02 +0000] "POST /api/login HTTP/1.1" 401 118 "-" "python-requests/2.31"',
  '192.0.2.99 - - [05/Dec/2026:10:03:03 +0000] "POST /api/login HTTP/1.1" 401 118 "-" "python-requests/2.31"',
  '192.0.2.99 - - [05/Dec/2026:10:03:04 +0000] "POST /api/login HTTP/1.1" 401 118 "-" "python-requests/2.31"',
  '192.0.2.99 - - [05/Dec/2026:10:03:05 +0000] "POST /api/login HTTP/1.1" 401 118 "-" "python-requests/2.31"',
  'Dec 05 10:04:11 prod-bastion sshd[4412]: Failed password for invalid user deploy from 203.0.113.55 port 55110 ssh2',
  'Dec 05 10:04:12 prod-bastion sshd[4412]: Failed password for invalid user admin from 203.0.113.55 port 55114 ssh2',
  'Dec 05 10:04:13 prod-bastion sshd[4412]: Failed password for root from 203.0.113.55 port 55118 ssh2',
  'Dec 05 10:04:14 prod-bastion sshd[4412]: Failed password for root from 203.0.113.55 port 55122 ssh2',
  'Dec 05 10:04:15 prod-bastion sshd[4412]: Failed password for ubuntu from 203.0.113.55 port 55126 ssh2',
].join('\n');

const ATTACK_RULES = [
  {
    id: 'SIEM-SQLI-PROBE',
    name: 'SQL Injection Attack Payload',
    severity: 'CRITICAL',
    cwe: 'CWE-89',
    owasp: 'A03:2021 Injection',
    pattern: /(?:union\s+(?:all\s+)?select\b|'\s*or\s+1\s*=\s*1|"\s*or\s+1\s*=\s*1|\bsleep\s*\(\s*\d+|\bbenchmark\s*\(|\bwaitfor\s+delay|\bxp_cmdshell\b|'\s*--)/i,
    remediation: 'Use parameterized queries/prepared statements everywhere and block SQLi signatures at WAF.',
  },
  {
    id: 'SIEM-CMD-INJECTION',
    name: 'OS Command Injection / RCE Probe',
    severity: 'CRITICAL',
    cwe: 'CWE-78',
    owasp: 'A03:2021 Injection',
    pattern: /(?:[;|&`]\s*(?:cat|ls|id|whoami|uname|wget|curl|nc|bash|sh)\b|\$\((?:id|whoami|cat|curl)|\/etc\/shadow|cmd\.exe)/i,
    remediation: 'Never pass user input into shell commands; use safe argument arrays and strict allowlists.',
  },
  {
    id: 'SIEM-XSS-PROBE',
    name: 'Cross-Site Scripting (XSS) Probe',
    severity: 'HIGH',
    cwe: 'CWE-79',
    owasp: 'A03:2021 Injection',
    pattern: /(?:<script\b|%3cscript|\bonerror\s*=|\bonload\s*=|javascript:\s*(?:alert|prompt|eval)\()/i,
    remediation: 'Contextually encode output, enforce strict Content-Security-Policy, and validate inputs.',
  },
  {
    id: 'SIEM-PATH-TRAVERSAL',
    name: 'Path Traversal / Local File Inclusion (LFI)',
    severity: 'HIGH',
    cwe: 'CWE-22',
    owasp: 'A01:2021 Broken Access Control',
    pattern: /(?:\.\.\/|\.\.\\|%2e%2e(?:%2f|%5c|\/|\\)|\/etc\/passwd|boot\.ini|win\.ini)/i,
    remediation: 'Canonicalize file paths, verify confinement inside an allowlisted base directory, and reject ".." segments.',
  },
];

const SCANNER_UA_RE = /\b(sqlmap|nikto|nuclei|gobuster|dirbuster|wpscan|hydra|masscan|nmap|acunetix|ffuf)\b/i;

const COMBINED_LOG_RE = /^(\S+)\s+\S+\s+\S+\s+\[([^\]]+)\]\s+"([A-Z]+)\s+([^\s"]+)[^"]*"\s+(\d{3})\s+\S+(?:\s+"[^"]*"\s+"([^"]*)")?/;
const SSH_FAILED_RE = /Failed password for (?:invalid user )?\S+ from (\S+)/i;

function safeDecodeUri(val) {
  try {
    return decodeURIComponent(String(val || '').replace(/\+/g, ' '));
  } catch {
    return String(val || '');
  }
}

function parseLogLine(line) {
  const trimmed = line.trim();
  if (!trimmed) return null;

  if (trimmed.startsWith('{')) {
    try {
      const obj = JSON.parse(trimmed);
      return {
        kind: 'json',
        ip: obj.ip || obj.clientIp || obj.remoteAddr || 'unknown',
        method: obj.method || 'GET',
        url: obj.url || obj.path || '/',
        status: Number(obj.status || obj.statusCode || 0),
        userAgent: obj.userAgent || obj.ua || '',
        raw: trimmed,
      };
    } catch {
      // fall through
    }
  }

  const webMatch = trimmed.match(COMBINED_LOG_RE);
  if (webMatch) {
    return {
      kind: 'access',
      ip: webMatch[1],
      timestamp: webMatch[2],
      method: webMatch[3],
      url: webMatch[4],
      status: Number(webMatch[5]),
      userAgent: webMatch[6] || '',
      raw: trimmed,
    };
  }

  const sshMatch = trimmed.match(SSH_FAILED_RE);
  if (sshMatch) {
    return {
      kind: 'ssh-fail',
      ip: sshMatch[1],
      url: 'sshd',
      status: 401,
      userAgent: '',
      raw: trimmed,
    };
  }

  return {
    kind: 'raw',
    ip: 'unknown',
    url: trimmed,
    status: 0,
    userAgent: '',
    raw: trimmed,
  };
}

/**
 * Analyzes web/auth/JSON logs for injection payloads, scanner activity, and IP brute-force bursts.
 * @param {string} rawText
 * @param {{ source?: string, bruteThreshold?: number, enumThreshold?: number }} [options]
 */
export function analyzeLogText(rawText, options = {}) {
  const source = options.source || 'log-stream';
  const bruteThreshold = options.bruteThreshold || 5;
  const enumThreshold = options.enumThreshold || 6;

  const lines = String(rawText || '').split(/\r?\n/);
  const findings = [];
  const ruleGroups = new Map();
  const scannerIps = new Map();
  const authFailCounts = new Map();
  const notFoundCounts = new Map();
  const ipHits = new Map();
  let linesAnalyzed = 0;

  for (let idx = 0; idx < lines.length; idx++) {
    const parsed = parseLogLine(lines[idx]);
    if (!parsed) continue;
    linesAnalyzed += 1;

    const ip = parsed.ip || 'unknown';
    ipHits.set(ip, (ipHits.get(ip) || 0) + 1);

    const decodedTarget = `${safeDecodeUri(parsed.url)} ${safeDecodeUri(parsed.raw)}`;
    for (const rule of ATTACK_RULES) {
      if (rule.pattern.test(decodedTarget)) {
        if (!ruleGroups.has(rule.id)) {
          ruleGroups.set(rule.id, { rule, samples: [], ips: new Set(), lines: [] });
        }
        const grp = ruleGroups.get(rule.id);
        grp.ips.add(ip);
        grp.lines.push(idx + 1);
        if (grp.samples.length < 3) {
          grp.samples.push(`Line ${idx + 1} (${ip}): ${parsed.url.slice(0, 100)}`);
        }
      }
    }

    const uaMatch = parsed.userAgent.match(SCANNER_UA_RE);
    if (uaMatch) {
      const tool = uaMatch[1].toLowerCase();
      if (!scannerIps.has(tool)) scannerIps.set(tool, { ips: new Set(), count: 0 });
      const entry = scannerIps.get(tool);
      entry.ips.add(ip);
      entry.count += 1;
    }

    if (parsed.kind === 'ssh-fail' || parsed.status === 401 || parsed.status === 403) {
      authFailCounts.set(ip, (authFailCounts.get(ip) || 0) + 1);
    }
    if (parsed.status === 404) {
      notFoundCounts.set(ip, (notFoundCounts.get(ip) || 0) + 1);
    }
  }

  for (const { rule, samples, ips, lines: hitLines } of ruleGroups.values()) {
    findings.push(
      createFinding({
        id: rule.id,
        category: 'Log Threats (SIEM)',
        title: `${rule.name} (${hitLines.length} Event${hitLines.length > 1 ? 's' : ''})`,
        severity: rule.severity,
        description: `Detected ${hitLines.length} log event(s) matching ${rule.name} from ${ips.size} source IP(s): ${Array.from(ips).join(', ')}.`,
        evidence: samples.join(' | '),
        remediation: rule.remediation,
        cwe: rule.cwe,
        owasp: rule.owasp,
        location: `${source}:${hitLines[0]}`,
      }),
    );
  }

  for (const [tool, info] of scannerIps.entries()) {
    findings.push(
      createFinding({
        id: `SIEM-SCANNER-${tool.toUpperCase()}`,
        category: 'Log Threats (SIEM)',
        title: `Automated Security Scanner Detected (${tool})`,
        severity: 'MEDIUM',
        description: `Observed ${info.count} request(s) carrying "${tool}" User-Agent from ${Array.from(info.ips).join(', ')}.`,
        evidence: `Tool: ${tool} | IPs: ${Array.from(info.ips).join(', ')}`,
        remediation: 'Rate-limit or block automated scanner traffic and monitor follow-up exploit attempts.',
        cwe: 'CWE-200',
        location: source,
      }),
    );
  }

  for (const [ip, count] of authFailCounts.entries()) {
    if (count >= bruteThreshold) {
      findings.push(
        createFinding({
          id: `SIEM-BRUTEFORCE-${ip.replace(/[^0-9a-zA-Z]/g, '_')}`,
          category: 'Log Threats (SIEM)',
          title: `Brute-Force / Credential Stuffing Burst From ${ip}`,
          severity: 'HIGH',
          description: `Source IP ${ip} generated ${count} failed authentication/unauthorized attempts (threshold ${bruteThreshold}).`,
          evidence: `IP: ${ip} | Failed attempts: ${count}`,
          remediation: 'Enable IP rate limiting / fail2ban, account lockout backoff, and MFA.',
          cwe: 'CWE-307',
          owasp: 'A07:2021 Identification and Authentication Failures',
          location: `${source} (${ip})`,
        }),
      );
    }
  }

  for (const [ip, count] of notFoundCounts.entries()) {
    if (count >= enumThreshold) {
      findings.push(
        createFinding({
          id: `SIEM-DIR-ENUM-${ip.replace(/[^0-9a-zA-Z]/g, '_')}`,
          category: 'Log Threats (SIEM)',
          title: `404 Directory Enumeration Burst From ${ip}`,
          severity: 'MEDIUM',
          description: `Source IP ${ip} triggered ${count} HTTP 404 responses, indicative of automated path fuzzing.`,
          evidence: `IP: ${ip} | 404 responses: ${count}`,
          remediation: 'Apply WAF rate limiting on high-404 sources and monitor accessed paths.',
          location: `${source} (${ip})`,
        }),
      );
    }
  }

  const topIps = Array.from(ipHits.entries())
    .sort((a, b) => b[1] - a[1])
    .slice(0, 10)
    .map(([ip, count]) => ({ ip, count }));

  return {
    source,
    linesAnalyzed,
    uniqueIps: ipHits.size,
    topIps,
    findings,
  };
}

/**
 * Reads a log file from disk and analyzes it for threat indicators.
 * @param {string} filePath
 * @param {object} [options]
 */
export async function analyzeLogFile(filePath, options = {}) {
  const resolved = path.resolve(filePath);
  const raw = await fs.readFile(resolved, 'utf8');
  return analyzeLogText(raw, { ...options, source: resolved });
}
