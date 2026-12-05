import http from 'node:http';
import https from 'node:https';
import { createFinding } from '../core/scoring.js';
import { scanText } from './secretScanner.js';

const MAX_BODY_BYTES = 512 * 1024;
const SENSITIVE_COOKIE_RE = /(sess|sid|auth|token|jwt|csrf|remember|api_?key)/i;
const STACK_TRACE_PATTERNS = [
  /Traceback \(most recent call last\):/,
  /\b(?:TypeError|ReferenceError|SyntaxError|UnhandledPromiseRejection)\b[^\n]{0,120}\n\s+at\s+/,
  /Fatal error:\s+Uncaught\s+/i,
  /SQLSTATE\[\w+\]/,
  /org\.springframework\.|java\.lang\.\w+Exception/,
];

/**
 * Sends a single HTTP/HTTPS request without throwing on non-2xx statuses.
 * Allows inspecting headers on self-signed HTTPS endpoints (cert trust is audited by tlsAuditor).
 * @param {string} targetUrl
 * @param {{ method?: string, headers?: Record<string, string>, timeoutMs?: number }} [options]
 */
export function sendHttpRequest(targetUrl, options = {}) {
  const method = options.method || 'GET';
  const timeoutMs = options.timeoutMs || 5000;
  const parsed = new URL(targetUrl);
  const transport = parsed.protocol === 'https:' ? https : http;

  return new Promise((resolve, reject) => {
    const req = transport.request(
      parsed,
      {
        method,
        headers: {
          'User-Agent': 'AegisProbe-SecurityScanner/1.0',
          Accept: '*/*',
          ...(options.headers || {}),
        },
        timeout: timeoutMs,
        rejectUnauthorized: false,
      },
      (res) => {
        const chunks = [];
        let total = 0;

        res.on('data', (chunk) => {
          if (total < MAX_BODY_BYTES) {
            const slice = total + chunk.length > MAX_BODY_BYTES ? chunk.subarray(0, MAX_BODY_BYTES - total) : chunk;
            chunks.push(slice);
            total += slice.length;
          }
        });

        res.on('end', () => {
          resolve({
            url: targetUrl,
            statusCode: res.statusCode || 0,
            statusMessage: res.statusMessage || '',
            headers: res.headers,
            body: Buffer.concat(chunks).toString('utf8'),
          });
        });
      },
    );

    req.on('timeout', () => {
      req.destroy(new Error(`HTTP request timed out after ${timeoutMs}ms`));
    });

    req.on('error', (err) => {
      reject(err);
    });

    req.end();
  });
}

/**
 * Follows up to maxRedirects HTTP redirects and captures the full redirect chain.
 */
async function fetchWithRedirects(startUrl, options = {}) {
  const maxRedirects = options.maxRedirects ?? 5;
  const chain = [];
  let currentUrl = startUrl;

  for (let hop = 0; hop <= maxRedirects; hop++) {
    const res = await sendHttpRequest(currentUrl, options);
    chain.push({
      url: currentUrl,
      statusCode: res.statusCode,
      location: res.headers.location || null,
    });

    const isRedirect = res.statusCode >= 300 && res.statusCode < 400 && res.headers.location;
    if (!isRedirect || hop === maxRedirects) {
      return { finalResponse: res, finalUrl: currentUrl, redirectChain: chain };
    }

    currentUrl = new URL(res.headers.location, currentUrl).toString();
  }

  throw new Error('Redirect resolution failed unexpectedly.');
}

function parseSetCookie(rawCookie) {
  const parts = String(rawCookie).split(';').map((p) => p.trim());
  const [nameValue, ...attrs] = parts;
  const eqIdx = nameValue.indexOf('=');
  const name = eqIdx > 0 ? nameValue.slice(0, eqIdx).trim() : nameValue;

  const attrSet = new Set();
  let sameSite = null;

  for (const attr of attrs) {
    const lower = attr.toLowerCase();
    if (lower === 'httponly') attrSet.add('httponly');
    else if (lower === 'secure') attrSet.add('secure');
    else if (lower.startsWith('samesite=')) sameSite = attr.split('=')[1]?.trim() || '';
  }

  return {
    name,
    httpOnly: attrSet.has('httponly'),
    secure: attrSet.has('secure'),
    sameSite,
  };
}

function extractSameOriginScripts(html, baseUrl, limit = 5) {
  const urls = [];
  const base = new URL(baseUrl);
  const regex = /<script\b[^>]*\bsrc\s*=\s*['"]([^'"]+)['"]/gi;
  let m;
  while ((m = regex.exec(html)) !== null && urls.length < limit) {
    try {
      const resolved = new URL(m[1], baseUrl);
      if (resolved.origin === base.origin && !urls.includes(resolved.toString())) {
        urls.push(resolved.toString());
      }
    } catch {
      // ignore malformed script src
    }
  }
  return urls;
}

/**
 * Audits HTTP/HTTPS headers, redirect security, cookies, CORS reflection, methods, and client body leaks.
 * @param {{ baseUrl: string, protocol: string, isLocalhost: boolean }} target
 * @param {{ timeoutMs?: number }} [options]
 */
export async function auditHttp(target, options = {}) {
  const timeoutMs = options.timeoutMs || 5000;
  const findings = [];

  let fetchResult;
  try {
    fetchResult = await fetchWithRedirects(target.baseUrl, { timeoutMs });
  } catch (err) {
    return {
      reachable: false,
      error: err.message,
      findings: [
        createFinding({
          id: 'HTTP-UNREACHABLE',
          category: 'HTTP & Headers',
          title: 'HTTP Endpoint Unreachable',
          severity: 'INFO',
          description: `Could not connect to ${target.baseUrl}: ${err.message}`,
          evidence: err.message,
          remediation: 'Verify the web server is running and reachable on the specified host and port.',
          location: target.baseUrl,
        }),
      ],
    };
  }

  const { finalResponse, finalUrl, redirectChain } = fetchResult;
  const headers = finalResponse.headers;
  const finalParsed = new URL(finalUrl);
  const isHttpsFinal = finalParsed.protocol === 'https:';

  // 1. HTTPS enforcement & downgrade checks
  const startedHttps = target.protocol === 'https:';
  if (startedHttps && !isHttpsFinal) {
    findings.push(
      createFinding({
        id: 'HTTP-HTTPS-DOWNGRADE',
        category: 'Transport Security',
        title: 'HTTPS Redirect Downgraded to Cleartext HTTP',
        severity: 'CRITICAL',
        description: `HTTPS target ${target.baseUrl} redirected to unencrypted HTTP (${finalUrl}).`,
        evidence: redirectChain.map((r) => `${r.statusCode} ${r.url}`).join(' -> '),
        remediation: 'Never redirect HTTPS endpoints back to HTTP; enforce HTTPS across all routes.',
        cwe: 'CWE-319',
        owasp: 'A02:2021 Cryptographic Failures',
        location: finalUrl,
      }),
    );
  } else if (!startedHttps && !isHttpsFinal) {
    findings.push(
      createFinding({
        id: 'HTTP-NO-HTTPS-REDIRECT',
        category: 'Transport Security',
        title: 'Unencrypted HTTP Without HTTPS Redirect',
        severity: target.isLocalhost ? 'LOW' : 'MEDIUM',
        description: `Endpoint served content over cleartext HTTP (${finalUrl}) without redirecting to HTTPS.`,
        evidence: `Final URL: ${finalUrl} (Status ${finalResponse.statusCode})`,
        remediation: 'Configure TLS/HTTPS and redirect all HTTP requests (301/308) to HTTPS.',
        cwe: 'CWE-319',
        owasp: 'A02:2021 Cryptographic Failures',
        location: finalUrl,
      }),
    );
  }

  // 2. Security headers audit
  const hsts = headers['strict-transport-security'];
  if (isHttpsFinal) {
    if (!hsts) {
      findings.push(
        createFinding({
          id: 'HDR-MISSING-HSTS',
          category: 'HTTP & Headers',
          title: 'Missing Strict-Transport-Security (HSTS) Header',
          severity: 'MEDIUM',
          description: 'HTTPS endpoint lacks HSTS, leaving first-hop connections susceptible to SSL stripping.',
          evidence: 'strict-transport-security header absent',
          remediation: 'Add "Strict-Transport-Security: max-age=31536000; includeSubDomains".',
          cwe: 'CWE-523',
          owasp: 'A05:2021 Security Misconfiguration',
          location: finalUrl,
        }),
      );
    } else {
      const match = String(hsts).match(/max-age=(\d+)/i);
      const maxAge = match ? Number(match[1]) : 0;
      if (maxAge < 15552000) {
        findings.push(
          createFinding({
            id: 'HDR-WEAK-HSTS',
            category: 'HTTP & Headers',
            title: 'Weak HSTS max-age Value',
            severity: 'LOW',
            description: `HSTS max-age is ${maxAge}s, below the recommended 6-month (15552000s) baseline.`,
            evidence: `Strict-Transport-Security: ${hsts}`,
            remediation: 'Increase HSTS max-age to at least 31536000 (1 year).',
            cwe: 'CWE-523',
            owasp: 'A05:2021 Security Misconfiguration',
            location: finalUrl,
          }),
        );
      }
    }
  }

  const csp = headers['content-security-policy'];
  if (!csp) {
    findings.push(
      createFinding({
        id: 'HDR-MISSING-CSP',
        category: 'HTTP & Headers',
        title: 'Missing Content-Security-Policy (CSP) Header',
        severity: 'MEDIUM',
        description: 'No Content-Security-Policy header found, increasing XSS and script injection blast radius.',
        evidence: 'content-security-policy header absent',
        remediation: "Define a strict Content-Security-Policy (e.g., default-src 'self'; object-src 'none').",
        cwe: 'CWE-693',
        owasp: 'A05:2021 Security Misconfiguration',
        location: finalUrl,
      }),
    );
  } else {
    const cspStr = String(csp);
    if (cspStr.includes("'unsafe-eval'") || /default-src[^;]*\*/.test(cspStr)) {
      findings.push(
        createFinding({
          id: 'HDR-WEAK-CSP',
          category: 'HTTP & Headers',
          title: 'Permissive Content-Security-Policy Directives',
          severity: 'MEDIUM',
          description: 'CSP allows unsafe-eval or wildcard default-src *, weakening XSS mitigation.',
          evidence: `Content-Security-Policy: ${cspStr.slice(0, 180)}`,
          remediation: "Remove 'unsafe-eval' and wildcard origins from CSP; use nonces or hashes.",
          cwe: 'CWE-693',
          owasp: 'A05:2021 Security Misconfiguration',
          location: finalUrl,
        }),
      );
    } else if (cspStr.includes("'unsafe-inline'") && !/nonce-|sha256-/.test(cspStr)) {
      findings.push(
        createFinding({
          id: 'HDR-CSP-UNSAFE-INLINE',
          category: 'HTTP & Headers',
          title: "CSP Permits 'unsafe-inline'",
          severity: 'LOW',
          description: "Content-Security-Policy permits 'unsafe-inline' without cryptographic nonces or hashes.",
          evidence: `Content-Security-Policy: ${cspStr.slice(0, 180)}`,
          remediation: "Replace 'unsafe-inline' with per-request cryptographic nonces.",
          cwe: 'CWE-693',
          owasp: 'A05:2021 Security Misconfiguration',
          location: finalUrl,
        }),
      );
    }
  }

  const xcto = headers['x-content-type-options'];
  if (!xcto || String(xcto).toLowerCase() !== 'nosniff') {
    findings.push(
      createFinding({
        id: 'HDR-MISSING-XCTO',
        category: 'HTTP & Headers',
        title: 'Missing X-Content-Type-Options: nosniff',
        severity: 'LOW',
        description: 'Browsers may MIME-sniff responses away from declared Content-Type.',
        evidence: `X-Content-Type-Options: ${xcto || '(missing)'}`,
        remediation: 'Set "X-Content-Type-Options: nosniff" on all responses.',
        cwe: 'CWE-16',
        owasp: 'A05:2021 Security Misconfiguration',
        location: finalUrl,
      }),
    );
  }

  const xfo = headers['x-frame-options'];
  const hasFrameAncestors = csp && /frame-ancestors\s+/i.test(String(csp));
  if (!xfo && !hasFrameAncestors) {
    findings.push(
      createFinding({
        id: 'HDR-CLICKJACKING',
        category: 'HTTP & Headers',
        title: 'Missing Clickjacking Protection (X-Frame-Options / frame-ancestors)',
        severity: 'MEDIUM',
        description: 'Page can potentially be embedded inside malicious third-party iframes.',
        evidence: 'Neither X-Frame-Options nor CSP frame-ancestors is configured.',
        remediation: 'Set "X-Frame-Options: DENY" (or SAMEORIGIN) and CSP "frame-ancestors \'self\'".',
        cwe: 'CWE-1021',
        owasp: 'A05:2021 Security Misconfiguration',
        location: finalUrl,
      }),
    );
  }

  if (!headers['referrer-policy']) {
    findings.push(
      createFinding({
        id: 'HDR-MISSING-REFERRER',
        category: 'HTTP & Headers',
        title: 'Missing Referrer-Policy Header',
        severity: 'LOW',
        description: 'Without Referrer-Policy, full URLs/query tokens may leak to external origins via Referer.',
        evidence: 'referrer-policy header absent',
        remediation: 'Set "Referrer-Policy: strict-origin-when-cross-origin" or "no-referrer".',
        cwe: 'CWE-200',
        owasp: 'A05:2021 Security Misconfiguration',
        location: finalUrl,
      }),
    );
  }

  if (!headers['permissions-policy']) {
    findings.push(
      createFinding({
        id: 'HDR-MISSING-PERMISSIONS',
        category: 'HTTP & Headers',
        title: 'Missing Permissions-Policy Header',
        severity: 'INFO',
        description: 'Browser feature restrictions (camera, microphone, geolocation) are not explicitly scoped.',
        evidence: 'permissions-policy header absent',
        remediation: 'Configure "Permissions-Policy: geolocation=(), microphone=(), camera=()".',
        owasp: 'A05:2021 Security Misconfiguration',
        location: finalUrl,
      }),
    );
  }

  // 3. Server banner disclosure
  const serverBanner = headers.server;
  const poweredBy = headers['x-powered-by'];
  if (serverBanner && /\d+\.\d+/.test(String(serverBanner))) {
    findings.push(
      createFinding({
        id: 'HDR-SERVER-VERSION-LEAK',
        category: 'Information Disclosure',
        title: 'Server Version Banner Disclosed',
        severity: 'LOW',
        description: 'Server header reveals exact software version, aiding targeted CVE fingerprinting.',
        evidence: `Server: ${serverBanner}`,
        remediation: 'Suppress detailed Server version tokens in production proxy/server config.',
        cwe: 'CWE-200',
        owasp: 'A05:2021 Security Misconfiguration',
        location: finalUrl,
      }),
    );
  }
  if (poweredBy) {
    findings.push(
      createFinding({
        id: 'HDR-POWERED-BY-LEAK',
        category: 'Information Disclosure',
        title: 'X-Powered-By Technology Disclosure',
        severity: 'LOW',
        description: 'Response reveals backend framework/runtime via X-Powered-By.',
        evidence: `X-Powered-By: ${poweredBy}`,
        remediation: 'Disable the X-Powered-By header (e.g., app.disable("x-powered-by") in Express).',
        cwe: 'CWE-200',
        owasp: 'A05:2021 Security Misconfiguration',
        location: finalUrl,
      }),
    );
  }

  // 4. Cookie audit
  const rawCookies = headers['set-cookie'] ? [].concat(headers['set-cookie']) : [];
  for (const rawCookie of rawCookies) {
    const cookie = parseSetCookie(rawCookie);
    const isSensitive = SENSITIVE_COOKIE_RE.test(cookie.name);

    if (!cookie.httpOnly) {
      findings.push(
        createFinding({
          id: `COOKIE-NO-HTTPONLY-${cookie.name.toUpperCase()}`,
          category: 'Session Security',
          title: `Cookie "${cookie.name}" Missing HttpOnly Flag`,
          severity: isSensitive ? 'HIGH' : 'LOW',
          description: `Cookie "${cookie.name}" is accessible to client-side JavaScript via document.cookie.`,
          evidence: rawCookie.slice(0, 180),
          remediation: 'Set the HttpOnly attribute on cookies that do not require client-side JS access.',
          cwe: 'CWE-1004',
          owasp: 'A05:2021 Security Misconfiguration',
          location: finalUrl,
        }),
      );
    }

    if (isHttpsFinal && !cookie.secure) {
      findings.push(
        createFinding({
          id: `COOKIE-NO-SECURE-${cookie.name.toUpperCase()}`,
          category: 'Session Security',
          title: `Cookie "${cookie.name}" Missing Secure Flag Over HTTPS`,
          severity: isSensitive ? 'HIGH' : 'MEDIUM',
          description: `Cookie "${cookie.name}" could be transmitted over cleartext HTTP if navigated.`,
          evidence: rawCookie.slice(0, 180),
          remediation: 'Set the Secure attribute on all cookies served over HTTPS.',
          cwe: 'CWE-614',
          owasp: 'A02:2021 Cryptographic Failures',
          location: finalUrl,
        }),
      );
    }

    if (!cookie.sameSite || cookie.sameSite.toLowerCase() === 'none') {
      findings.push(
        createFinding({
          id: `COOKIE-WEAK-SAMESITE-${cookie.name.toUpperCase()}`,
          category: 'Session Security',
          title: `Cookie "${cookie.name}" Missing Strict/Lax SameSite Protection`,
          severity: isSensitive ? 'MEDIUM' : 'INFO',
          description: `Cookie "${cookie.name}" lacks SameSite=Lax or SameSite=Strict, weakening CSRF defense.`,
          evidence: rawCookie.slice(0, 180),
          remediation: 'Set SameSite=Lax or SameSite=Strict on session cookies.',
          cwe: 'CWE-352',
          owasp: 'A01:2021 Broken Access Control',
          location: finalUrl,
        }),
      );
    }
  }

  // 5. Active CORS Reflection Probe
  const probeOrigin = 'https://evil.aegisprobe.invalid';
  let corsStatus = null;
  try {
    const corsRes = await sendHttpRequest(finalUrl, {
      method: 'GET',
      headers: { Origin: probeOrigin },
      timeoutMs,
    });
    const acao = corsRes.headers['access-control-allow-origin'];
    const acac = String(corsRes.headers['access-control-allow-credentials'] || '').toLowerCase() === 'true';
    corsStatus = { acao: acao || null, allowCredentials: acac };

    if (acao === probeOrigin && acac) {
      findings.push(
        createFinding({
          id: 'CORS-ARBITRARY-ORIGIN-CREDS',
          category: 'Access Control',
          title: 'Critical CORS Arbitrary Origin Reflection With Credentials',
          severity: 'CRITICAL',
          description: 'Server reflects arbitrary Origin headers alongside Access-Control-Allow-Credentials: true, allowing cross-origin data theft.',
          evidence: `Request Origin: ${probeOrigin} -> ACAO: ${acao}, ACAC: true`,
          remediation: 'Validate Origin against a strict static allowlist; never reflect untrusted origins with credentials.',
          cwe: 'CWE-942',
          owasp: 'A01:2021 Broken Access Control',
          location: finalUrl,
        }),
      );
    } else if (acao === probeOrigin) {
      findings.push(
        createFinding({
          id: 'CORS-ARBITRARY-ORIGIN',
          category: 'Access Control',
          title: 'Permissive CORS Arbitrary Origin Reflection',
          severity: 'HIGH',
          description: 'Server dynamically reflects arbitrary Origin headers in Access-Control-Allow-Origin.',
          evidence: `Request Origin: ${probeOrigin} -> ACAO: ${acao}`,
          remediation: 'Restrict Access-Control-Allow-Origin to explicitly trusted origins.',
          cwe: 'CWE-942',
          owasp: 'A01:2021 Broken Access Control',
          location: finalUrl,
        }),
      );
    } else if (acao === '*' && acac) {
      findings.push(
        createFinding({
          id: 'CORS-WILDCARD-CREDS',
          category: 'Access Control',
          title: 'Unsafe CORS Wildcard Combined With Credentials',
          severity: 'HIGH',
          description: 'Server returns Access-Control-Allow-Origin: * with Access-Control-Allow-Credentials: true.',
          evidence: 'ACAO: * | ACAC: true',
          remediation: 'Never pair wildcard origins with Allow-Credentials: true.',
          cwe: 'CWE-942',
          owasp: 'A01:2021 Broken Access Control',
          location: finalUrl,
        }),
      );
    }
  } catch {
    // non-fatal probe error
  }

  // 6. OPTIONS HTTP Methods Probe
  let allowedMethods = [];
  try {
    const optRes = await sendHttpRequest(finalUrl, { method: 'OPTIONS', timeoutMs });
    const allowHeader = optRes.headers.allow || optRes.headers['access-control-allow-methods'] || '';
    allowedMethods = String(allowHeader)
      .split(',')
      .map((m) => m.trim().toUpperCase())
      .filter(Boolean);

    if (allowedMethods.includes('TRACE')) {
      findings.push(
        createFinding({
          id: 'HTTP-TRACE-ENABLED',
          category: 'HTTP & Headers',
          title: 'HTTP TRACE Method Enabled',
          severity: 'MEDIUM',
          description: 'Server advertises HTTP TRACE support, which can assist Cross-Site Tracing (XST) attacks.',
          evidence: `Allow: ${allowHeader}`,
          remediation: 'Disable HTTP TRACE/TRACK methods in web server configuration.',
          cwe: 'CWE-693',
          owasp: 'A05:2021 Security Misconfiguration',
          location: finalUrl,
        }),
      );
    }
  } catch {
    // non-fatal probe error
  }

  // 7. Response body stack trace & secret scanning + linked same-origin scripts
  for (const pat of STACK_TRACE_PATTERNS) {
    if (pat.test(finalResponse.body)) {
      findings.push(
        createFinding({
          id: 'HTTP-STACK-TRACE-LEAK',
          category: 'Information Disclosure',
          title: 'Unhandled Error or Stack Trace Disclosed in Response',
          severity: 'HIGH',
          description: 'Response body contains raw application stack trace or database error details.',
          evidence: finalResponse.body.match(pat)?.[0]?.slice(0, 140) || 'Stack trace pattern matched',
          remediation: 'Return generic error pages in production and log detailed stack traces server-side only.',
          cwe: 'CWE-209',
          owasp: 'A05:2021 Security Misconfiguration',
          location: finalUrl,
        }),
      );
      break;
    }
  }

  const bodySecrets = scanText(finalResponse.body, { source: finalUrl });
  findings.push(...bodySecrets.findings);

  const scriptUrls = extractSameOriginScripts(finalResponse.body, finalUrl, 5);
  for (const scriptUrl of scriptUrls) {
    try {
      const scriptRes = await sendHttpRequest(scriptUrl, { timeoutMs });
      if (scriptRes.statusCode >= 200 && scriptRes.statusCode < 400 && scriptRes.body) {
        const scriptSecrets = scanText(scriptRes.body, { source: scriptUrl });
        findings.push(...scriptSecrets.findings);
      }
    } catch {
      // ignore script fetch failure
    }
  }

  return {
    reachable: true,
    finalUrl,
    statusCode: finalResponse.statusCode,
    redirectChain,
    headers: {
      server: serverBanner || null,
      poweredBy: poweredBy || null,
      strictTransportSecurity: hsts || null,
      contentSecurityPolicy: csp || null,
      xContentTypeOptions: xcto || null,
      xFrameOptions: xfo || null,
      referrerPolicy: headers['referrer-policy'] || null,
      permissionsPolicy: headers['permissions-policy'] || null,
    },
    cors: corsStatus,
    allowedMethods,
    scriptsScanned: scriptUrls.length,
    rawCookies,
    bodyPreview: finalResponse.body.slice(0, 65536),
    findings,
  };
}
