import crypto from 'node:crypto';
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

const BROAD_CSP_CDN_HOSTS = [
  'cdnjs.cloudflare.com',
  'cdn.jsdelivr.net',
  'unpkg.com',
  'ajax.googleapis.com',
  'apis.google.com',
  'raw.githubusercontent.com',
  '*.amazonaws.com',
  '*.s3.amazonaws.com',
  '*.herokuapp.com',
  '*.firebaseapp.com',
];

const DOM_SINK_RE = /\b(?:document\.write(?:ln)?\s*\(|insertAdjacentHTML\s*\(|\beval\s*\(|new\s+Function\s*\()|\.(?:inner|outer)HTML\s*=/i;
const DOM_SOURCE_RE = /(?:location\.(?:search|hash|href|pathname)|document\.(?:URL|documentURI|referrer)|window\.name|event\.data|URLSearchParams)/i;
const VENDOR_SCRIPT_RE = /(?:^|\/)(?:jquery|react(?:-dom)?|vue|angular|bootstrap|lodash|moment|chart|gtm|gtag|analytics|cloudflare|polyfill|chunk-vendors|vendor)(?:[.-][^/]*)?\.js(?:\?|$)/i;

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
          'User-Agent': 'AegisProbe-SecurityScanner/1.3',
          Accept: '*/*',
          ...(options.headers || {}),
        },
        timeout: timeoutMs,
        rejectUnauthorized: false, // aegis-ignore: intentional HTTP probe across targets with invalid/self-signed certs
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

function parseCspDirectives(cspRaw) {
  const directives = new Map();
  for (const part of String(cspRaw || '').split(';')) {
    const tokens = part.trim().split(/\s+/).filter(Boolean);
    if (tokens.length === 0) continue;
    const name = tokens[0].toLowerCase();
    if (!directives.has(name)) directives.set(name, tokens.slice(1));
  }
  return directives;
}

function auditCspHeader(headers, finalUrl, findings) {
  const csp = headers['content-security-policy'];
  const cspReportOnly = headers['content-security-policy-report-only'];

  if (!csp) {
    findings.push(
      createFinding({
        id: 'HDR-MISSING-CSP',
        category: 'HTTP & Headers',
        title: cspReportOnly
          ? 'CSP Set in Report-Only Mode Without Enforcing Policy'
          : 'Missing Content-Security-Policy (CSP) Header',
        severity: 'MEDIUM',
        description: cspReportOnly
          ? 'Only Content-Security-Policy-Report-Only is set; violations are logged without blocking script injection.'
          : 'No Content-Security-Policy header found, increasing XSS and script injection blast radius.',
        evidence: cspReportOnly ? `Report-Only: ${String(cspReportOnly).slice(0, 140)}` : 'content-security-policy header absent',
        remediation: "Define an enforcing Content-Security-Policy (e.g., default-src 'self'; object-src 'none'; base-uri 'self').",
        cwe: 'CWE-693',
        owasp: 'A05:2021 Security Misconfiguration',
        location: finalUrl,
      }),
    );
    return null;
  }

  const cspStr = String(csp);
  const dirs = parseCspDirectives(cspStr);
  const effectiveScriptSrc = dirs.get('script-src') || dirs.get('script-src-elem') || dirs.get('default-src') || [];
  const defaultSrc = dirs.get('default-src') || [];

  const hasWildcardOrEval =
    effectiveScriptSrc.includes('*') ||
    effectiveScriptSrc.includes("'unsafe-eval'") ||
    effectiveScriptSrc.some((t) => /^(?:data:|blob:|http:|https:)$/i.test(t)) ||
    defaultSrc.includes('*');

  if (hasWildcardOrEval) {
    findings.push(
      createFinding({
        id: 'HDR-WEAK-CSP',
        category: 'HTTP & Headers',
        title: 'Permissive Content-Security-Policy Script Directives',
        severity: 'MEDIUM',
        description: 'CSP permits unsafe-eval, wildcard *, or broad scheme sources (data:/blob:/http:) in script-src/default-src.',
        evidence: `Content-Security-Policy: ${cspStr.slice(0, 180)}`,
        remediation: "Remove 'unsafe-eval', wildcard *, and data:/blob: script sources; use strict cryptographic nonces or hashes.",
        cwe: 'CWE-693',
        owasp: 'A05:2021 Security Misconfiguration',
        location: finalUrl,
      }),
    );
  } else if (
    effectiveScriptSrc.includes("'unsafe-inline'") &&
    !effectiveScriptSrc.some((t) => /^'(?:nonce-|sha(?:256|384|512)-)/i.test(t))
  ) {
    findings.push(
      createFinding({
        id: 'HDR-CSP-UNSAFE-INLINE',
        category: 'HTTP & Headers',
        title: "CSP Permits 'unsafe-inline' in Script Execution",
        severity: 'LOW',
        description: "Content-Security-Policy allows 'unsafe-inline' scripts without cryptographic nonces or hashes.",
        evidence: `Content-Security-Policy: ${cspStr.slice(0, 180)}`,
        remediation: "Replace 'unsafe-inline' with per-request cryptographic nonces or SRI hashes.",
        cwe: 'CWE-693',
        owasp: 'A05:2021 Security Misconfiguration',
        location: finalUrl,
      }),
    );
  }

  if (!dirs.has('base-uri')) {
    findings.push(
      createFinding({
        id: 'HDR-CSP-MISSING-BASE-URI',
        category: 'HTTP & Headers',
        title: 'CSP Missing base-uri Directive (<base> Tag Hijack Risk)',
        severity: 'LOW',
        description: 'base-uri does not inherit from default-src in CSP; missing base-uri allows <base href> injection to hijack relative script paths.',
        evidence: `Content-Security-Policy lacks base-uri`,
        remediation: "Add \"base-uri 'self'\" (or \"base-uri 'none'\") to Content-Security-Policy.",
        cwe: 'CWE-693',
        location: finalUrl,
      }),
    );
  }

  const broadCdns = effectiveScriptSrc.filter((src) =>
    BROAD_CSP_CDN_HOSTS.some((cdn) => src.toLowerCase().includes(cdn.replace(/^\*\./, ''))),
  );
  if (broadCdns.length > 0) {
    findings.push(
      createFinding({
        id: 'HDR-CSP-BROAD-CDN',
        category: 'HTTP & Headers',
        title: `CSP script-src Whitelists Broad CDN/Gadget Host (${broadCdns[0]})`,
        severity: 'LOW',
        description: `Allowlisting broad shared CDN origins (${broadCdns.join(', ')}) can permit JSONP/Angular CSP bypass gadgets.`,
        evidence: `script-src hosts: ${broadCdns.join(', ')}`,
        remediation: "Prefer 'strict-dynamic' with per-response nonces instead of broad CDN origin allowlists.",
        cwe: 'CWE-693',
        location: finalUrl,
      }),
    );
  }

  return dirs;
}

async function probeCorsMatrix(finalUrl, finalParsed, timeoutMs, findings) {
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
    const vary = String(corsRes.headers.vary || '').toLowerCase();
    corsStatus = { acao: acao || null, allowCredentials: acac };

    if (acao === probeOrigin) {
      // Second distinct origin check confirms genuine arbitrary reflection rather than static/specific rule
      const confirmOrigin = 'https://verify-cors.aegisprobe.invalid';
      const confirmRes = await sendHttpRequest(finalUrl, {
        method: 'GET',
        headers: { Origin: confirmOrigin },
        timeoutMs,
      }).catch(() => null);
      const confirmedArbitrary = confirmRes?.headers?.['access-control-allow-origin'] === confirmOrigin;

      if (confirmedArbitrary && acac) {
        findings.push(
          createFinding({
            id: 'CORS-ARBITRARY-ORIGIN-CREDS',
            category: 'Access Control',
            title: 'Critical CORS Arbitrary Origin Reflection With Credentials',
            severity: 'CRITICAL',
            confidence: 'CONFIRMED',
            verified: true,
            description: 'Server reflects arbitrary Origin headers alongside Access-Control-Allow-Credentials: true (dual-origin verified), allowing cross-origin authenticated data theft.',
            evidence: `Origins ${probeOrigin} & ${confirmOrigin} -> both reflected in ACAO with ACAC: true`,
            remediation: 'Validate Origin against a strict static allowlist; never reflect untrusted origins with credentials.',
            cwe: 'CWE-942',
            owasp: 'A01:2021 Broken Access Control',
            location: finalUrl,
          }),
        );
      } else if (confirmedArbitrary) {
        findings.push(
          createFinding({
            id: 'CORS-ARBITRARY-ORIGIN',
            category: 'Access Control',
            title: 'Permissive CORS Arbitrary Origin Reflection',
            severity: 'HIGH',
            confidence: 'CONFIRMED',
            verified: true,
            description: 'Server dynamically reflects arbitrary Origin headers in Access-Control-Allow-Origin (dual-origin verified).',
            evidence: `Origins ${probeOrigin} & ${confirmOrigin} -> both reflected in ACAO`,
            remediation: 'Restrict Access-Control-Allow-Origin to explicitly trusted origins.',
            cwe: 'CWE-942',
            owasp: 'A01:2021 Broken Access Control',
            location: finalUrl,
          }),
        );
      }
    } else if (acao === '*' && acac) {
      findings.push(
        createFinding({
          id: 'CORS-WILDCARD-CREDS',
          category: 'Access Control',
          title: 'Unsafe CORS Wildcard Combined With Credentials',
          severity: 'HIGH',
          confidence: 'CONFIRMED',
          verified: true,
          description: 'Server returns Access-Control-Allow-Origin: * with Access-Control-Allow-Credentials: true.',
          evidence: 'ACAO: * | ACAC: true',
          remediation: 'Never pair wildcard origins with Allow-Credentials: true.',
          cwe: 'CWE-942',
          owasp: 'A01:2021 Broken Access Control',
          location: finalUrl,
        }),
      );
    }

    if (acao && acao !== '*' && !vary.includes('origin')) {
      const noOriginRes = await sendHttpRequest(finalUrl, { method: 'GET', timeoutMs }).catch(() => null);
      const isDynamicAcao = noOriginRes && noOriginRes.headers['access-control-allow-origin'] !== acao;
      if (isDynamicAcao) {
        findings.push(
          createFinding({
            id: 'HDR-CORS-MISSING-VARY',
            category: 'Access Control',
            title: 'Dynamic CORS Header Without "Vary: Origin"',
            severity: 'LOW',
            confidence: 'CONFIRMED',
            verified: true,
            description: 'Server dynamically alters Access-Control-Allow-Origin by Origin without sending Vary: Origin, risking shared cache CORS poisoning.',
            evidence: `ACAO (with Origin): ${acao} | ACAO (without Origin): ${noOriginRes.headers['access-control-allow-origin'] || '(none)'} | Vary: ${corsRes.headers.vary || '(missing)'}`,
            remediation: 'Add "Vary: Origin" whenever Access-Control-Allow-Origin is dynamically determined.',
            cwe: 'CWE-444',
            location: finalUrl,
          }),
        );
      }
    }

    // Check Origin: null (sandboxed iframe srcdoc bypass)
    const nullRes = await sendHttpRequest(finalUrl, {
      method: 'GET',
      headers: { Origin: 'null' },
      timeoutMs,
    });
    if (nullRes.headers['access-control-allow-origin'] === 'null') {
      const nullAcac = String(nullRes.headers['access-control-allow-credentials'] || '').toLowerCase() === 'true';
      findings.push(
        createFinding({
          id: nullAcac ? 'CORS-NULL-ORIGIN-CREDS' : 'CORS-NULL-ORIGIN',
          category: 'Access Control',
          title: `Permissive CORS "null" Origin Allowed${nullAcac ? ' With Credentials' : ''}`,
          severity: nullAcac ? 'HIGH' : 'MEDIUM',
          description: 'Server trusts Origin: null, which attackers can trigger from sandboxed <iframe srcdoc> contexts.',
          evidence: `Origin: null -> ACAO: null, ACAC: ${nullAcac}`,
          remediation: 'Reject "null" origins in CORS allowlists.',
          cwe: 'CWE-942',
          owasp: 'A01:2021 Broken Access Control',
          location: finalUrl,
        }),
      );
    }

    // Check regex suffix/prefix bypasses only if arbitrary reflection was NOT already triggered
    if (acao !== probeOrigin && finalParsed.hostname) {
      const bypassOrigins = [
        `https://${finalParsed.hostname}.aegisprobe.invalid`,
        `https://aegisprobe.${finalParsed.hostname}`,
      ];
      for (const candidate of bypassOrigins) {
        const bRes = await sendHttpRequest(finalUrl, {
          method: 'GET',
          headers: { Origin: candidate },
          timeoutMs,
        });
        if (bRes.headers['access-control-allow-origin'] === candidate) {
          findings.push(
            createFinding({
              id: 'CORS-REGEX-BYPASS',
              category: 'Access Control',
              title: 'Weak CORS Origin Regex / Subdomain Trust Bypass',
              severity: 'HIGH',
              description: `Server trusted lookalike origin "${candidate}" due to loose regex anchoring or wildcard subdomain trust.`,
              evidence: `Origin: ${candidate} -> ACAO: ${candidate}`,
              remediation: 'Match Origin against exact URL.origin equality in a static allowlist.',
              cwe: 'CWE-942',
              location: finalUrl,
            }),
          );
          break;
        }
      }
    }
  } catch {
    // non-fatal probe error
  }

  return corsStatus;
}

async function probeHostAndCacheHeaders(finalUrl, headers, timeoutMs, findings) {
  const cacheControl = String(headers['cache-control'] || '').toLowerCase();
  if ((cacheControl.includes('public') || cacheControl.includes('s-maxage')) && headers['set-cookie']) {
    findings.push(
      createFinding({
        id: 'CACHE-PUBLIC-WITH-SET-COOKIE',
        category: 'Cache & Transport Security',
        title: 'Cacheable Public Response Combined With Set-Cookie',
        severity: 'MEDIUM',
        description: 'Response includes both Cache-Control public/s-maxage and Set-Cookie, risking shared cache session leakage.',
        evidence: `Cache-Control: ${headers['cache-control']} | Set-Cookie present`,
        remediation: 'Set "Cache-Control: private, no-store" on responses that emit Set-Cookie or authenticated data.',
        cwe: 'CWE-524',
        location: finalUrl,
      }),
    );
  }

  // Safe cache-busted Host / Override header reflection probe
  const nonce = crypto.randomBytes(4).toString('hex');
  const sep = finalUrl.includes('?') ? '&' : '?';
  const cbUrl = `${finalUrl}${sep}_aegis_cb=${nonce}`;
  const canaryHost = 'canary.aegisprobe.invalid';

  const headerProbes = [
    { name: 'X-Forwarded-Host', value: canaryHost, kind: 'host' },
    { name: 'X-Host', value: canaryHost, kind: 'host' },
    { name: 'Forwarded', value: `host=${canaryHost}`, kind: 'host' },
  ];

  for (const probe of headerProbes) {
    try {
      const res = await sendHttpRequest(cbUrl, {
        method: 'GET',
        headers: { [probe.name]: probe.value },
        timeoutMs,
      });
      const locHeader = String(res.headers.location || '');
      const vary = String(res.headers.vary || '').toLowerCase();
      if (locHeader.includes(canaryHost) || res.body.includes(canaryHost)) {
        // Check a clean follow-up request on the exact same cache-buster URL without override header
        const cleanFollowUp = await sendHttpRequest(cbUrl, { method: 'GET', timeoutMs }).catch(() => null);
        const poisonedHit = Boolean(
          cleanFollowUp &&
            (String(cleanFollowUp.headers.location || '').includes(canaryHost) || cleanFollowUp.body.includes(canaryHost)),
        );
        const resCacheControl = String(res.headers['cache-control'] || '').toLowerCase();
        const isExplicitUncacheable = resCacheControl.includes('no-store') || resCacheControl.includes('private');
        const isUnkeyedCacheCandidate = !vary.includes(probe.name.toLowerCase()) && (poisonedHit || !isExplicitUncacheable);

        findings.push(
          createFinding({
            id: isUnkeyedCacheCandidate ? 'CACHE-UNKEYED-HEADER-REFLECTION' : 'APPSEC-HOST-HEADER-REFLECTION',
            category: 'Access Control',
            title: poisonedHit
              ? `Confirmed Cache Poisoning via "${probe.name}" Header`
              : `Override Header "${probe.name}" Reflected in Response`,
            severity: poisonedHit ? 'HIGH' : 'MEDIUM',
            confidence: poisonedHit ? 'CONFIRMED' : 'MEDIUM',
            verified: poisonedHit,
            description: poisonedHit
              ? `Unkeyed header "${probe.name}: ${probe.value}" persisted into a clean subsequent request for ${cbUrl} (confirmed Web Cache Poisoning).`
              : `Header "${probe.name}: ${probe.value}" reflected in ${locHeader.includes(canaryHost) ? 'Location redirect' : 'response body'}${isUnkeyedCacheCandidate ? ' without Vary (follow-up clean request was uncached locally; verify CDN/proxy cacheability)' : ''}.`,
            evidence: `${probe.name}: ${probe.value} -> reflected at ${cbUrl}${poisonedHit ? ' | Clean follow-up GET returned poisoned output' : ''}`,
            remediation: `Ignore untrusted "${probe.name}" headers at the edge/application or validate Host against a strict allowlist.`,
            cwe: 'CWE-644',
            location: finalUrl,
          }),
        );
        break;
      }
    } catch {
      // non-fatal
    }
  }
}

function extractSameOriginScripts(html, baseUrl, limit = 8) {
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

function extractSsrHydrationBlobs(html) {
  const blobs = [];
  const nextDataRe = /<script[^>]*id=['"]__NEXT_DATA__['"][^>]*>([\s\S]*?)<\/script>/gi;
  let m;
  while ((m = nextDataRe.exec(html)) !== null) {
    blobs.push({ name: '__NEXT_DATA__', content: m[1] });
  }
  const winStateRe = /window\.__?(?:INITIAL_STATE|APOLLO_STATE|NUXT|PRELOADED_STATE)__?\s*=\s*(\{[\s\S]{10,8000}?\})/gi;
  while ((m = winStateRe.exec(html)) !== null) {
    blobs.push({ name: 'SSR Window State', content: m[1] });
  }
  return blobs;
}

/**
 * Audits HTTP/HTTPS headers, CSP directives, redirect security, cookies, CORS matrix,
 * cache/host headers, HTTP methods, SSR state, JS bundles, and exposed source maps.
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

  const cspDirs = auditCspHeader(headers, finalUrl, findings);

  const xcto = headers['x-content-type-options'];
  const xctoNormalized = String(xcto || '').toLowerCase().split(',')[0].trim();
  if (!xcto || xctoNormalized !== 'nosniff') {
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
  const hasFrameAncestors = Boolean(cspDirs?.has('frame-ancestors'));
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
          severity: isSensitive ? 'MEDIUM' : 'LOW',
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

  // 5. Active CORS Matrix Probe
  const corsStatus = await probeCorsMatrix(finalUrl, finalParsed, timeoutMs, findings);

  // 6. Cache & Host Override Header Probe
  await probeHostAndCacheHeaders(finalUrl, headers, timeoutMs, findings);

  // 7. OPTIONS HTTP Methods Probe & Live TRACE Verification
  let allowedMethods = [];
  try {
    const optRes = await sendHttpRequest(finalUrl, { method: 'OPTIONS', timeoutMs });
    // Inspect strictly server Allow header (not CORS Access-Control-Allow-Methods preflight metadata)
    const allowHeader = optRes.headers.allow || '';
    allowedMethods = String(allowHeader)
      .split(',')
      .map((m) => m.trim().toUpperCase())
      .filter(Boolean);

    if (allowedMethods.includes('TRACE') || allowedMethods.includes('TRACK')) {
      const traceCanary = `aegis-trace-${crypto.randomBytes(3).toString('hex')}`;
      const traceRes = await sendHttpRequest(finalUrl, {
        method: 'TRACE',
        headers: { 'X-Aegis-Trace-Canary': traceCanary },
        timeoutMs,
      }).catch(() => null);

      const traceBlocked = traceRes && [403, 405, 501].includes(traceRes.statusCode);
      if (!traceBlocked) {
        const echoedTrace = Boolean(traceRes && traceRes.statusCode === 200 && traceRes.body.includes(traceCanary));
        findings.push(
          createFinding({
            id: 'HTTP-TRACE-ENABLED',
            category: 'HTTP & Headers',
            title: echoedTrace ? 'HTTP TRACE/TRACK Method Verified Active (XST Echo)' : 'HTTP TRACE/TRACK Method Enabled in Allow Header',
            severity: echoedTrace ? 'MEDIUM' : 'LOW',
            confidence: echoedTrace ? 'CONFIRMED' : 'LOW',
            verified: echoedTrace,
            description: echoedTrace
              ? 'Server echoed request headers over HTTP TRACE, confirming Cross-Site Tracing (XST) exposure.'
              : 'OPTIONS Allow header advertises TRACE/TRACK and TRACE / was not rejected with 405/501 (header echo not observed).',
            evidence: echoedTrace ? `Allow: ${allowHeader} | TRACE reflected canary` : `Allow: ${allowHeader} (TRACE status: ${traceRes?.statusCode ?? 'N/A'})`,
            remediation: 'Disable HTTP TRACE/TRACK methods in web server configuration.',
            cwe: 'CWE-693',
            owasp: 'A05:2021 Security Misconfiguration',
            location: finalUrl,
          }),
        );
      }
    }

    const riskyMethods = allowedMethods.filter((m) => ['PUT', 'DELETE', 'CONNECT', 'PROPFIND'].includes(m));
    if (riskyMethods.length > 0) {
      findings.push(
        createFinding({
          id: 'HTTP-RISKY-METHODS-ADVERTISED',
          category: 'HTTP & Headers',
          title: `Potentially Risky HTTP Methods Advertised (${riskyMethods.join(', ')})`,
          severity: 'LOW',
          confidence: 'MEDIUM',
          verified: false,
          description: `OPTIONS Allow response advertises mutating/WebDAV methods: ${riskyMethods.join(', ')}.`,
          evidence: `Allow: ${allowHeader}`,
          remediation: 'Restrict allowed HTTP methods to only those required by the endpoint.',
          cwe: 'CWE-749',
          location: finalUrl,
        }),
      );
    }
  } catch {
    // non-fatal probe error
  }

  // 8. Stack trace, SSR hydration blobs, linked scripts, and exposed source maps
  const isBlogOrDocHtml =
    finalResponse.statusCode === 200 &&
    /<(?:article|code|pre|blockquote)\b/i.test(finalResponse.body);
  for (const pat of STACK_TRACE_PATTERNS) {
    if (pat.test(finalResponse.body) && (!isBlogOrDocHtml || finalResponse.statusCode >= 500)) {
      findings.push(
        createFinding({
          id: 'HTTP-STACK-TRACE-LEAK',
          category: 'Information Disclosure',
          title: 'Unhandled Error or Stack Trace Disclosed in Response',
          severity: 'HIGH',
          confidence: finalResponse.statusCode >= 500 ? 'CONFIRMED' : 'HIGH',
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

  for (const blob of extractSsrHydrationBlobs(finalResponse.body)) {
    const ssrSecrets = scanText(blob.content, { source: `${finalUrl} (${blob.name})` });
    findings.push(...ssrSecrets.findings);
  }

  const scriptUrls = extractSameOriginScripts(finalResponse.body, finalUrl, 8);
  let sourceMapsExposed = 0;

  for (const scriptUrl of scriptUrls) {
    try {
      const scriptRes = await sendHttpRequest(scriptUrl, { timeoutMs });
      if (scriptRes.statusCode >= 200 && scriptRes.statusCode < 400 && scriptRes.body) {
        const isVendorScript = VENDOR_SCRIPT_RE.test(new URL(scriptUrl).pathname);
        if (!isVendorScript) {
          const scriptSecrets = scanText(scriptRes.body, { source: scriptUrl });
          findings.push(...scriptSecrets.findings);

          const pmRe = /(?:window\.)?addEventListener\s*\(\s*['"]message['"]\s*,\s*([A-Za-z_$][\w$]*|\([^)]*\)\s*=>|function\b)/;
          const pmMatch = pmRe.exec(scriptRes.body);
          if (pmMatch) {
            const callbackArg = pmMatch[1];
            let hasOriginCheck = false;
            if (callbackArg.startsWith('function') || callbackArg.includes('=>')) {
              const handlerSlice = scriptRes.body.slice(pmMatch.index, pmMatch.index + 600);
              hasOriginCheck = /\.origin\b/.test(handlerSlice);
            } else {
              const fnDefRe = new RegExp(`(?:function\\s+${callbackArg}|(?:const|let|var)\\s+${callbackArg}\\s*=)[\\s\\S]{0,600}\\.origin\\b`);
              hasOriginCheck = fnDefRe.test(scriptRes.body) || !new RegExp(`function\\s+${callbackArg}\\b`).test(scriptRes.body);
            }

            if (!hasOriginCheck) {
              findings.push(
                createFinding({
                  id: 'HTTP-CLIENT-UNSAFE-POSTMESSAGE',
                  category: 'Client-Side Security',
                  title: 'postMessage Listener Missing Origin Validation',
                  severity: 'MEDIUM',
                  confidence: 'HIGH',
                  cvss: 'CVSS:3.1/AV:N/AC:H/PR:N/UI:R/S:C/C:L/I:L/A:N',
                  description: `Client script ${scriptUrl} registers an inline window "message" listener without checking event.origin.`,
                  evidence: `Script: ${scriptUrl} | addEventListener("message", ...) lacks .origin guard`,
                  remediation: 'Always validate `if (event.origin !== "https://trusted.example") return;` inside message handlers.',
                  cwe: 'CWE-346',
                  location: scriptUrl,
                }),
              );
            }
          }

          if (/(?:localStorage|sessionStorage)\.setItem\s*\(\s*['"][^'"]*(?:token|jwt|auth|secret|session|api_?key)[^'"]*['"]/i.test(scriptRes.body)) {
            findings.push(
              createFinding({
                id: 'HTTP-CLIENT-TOKEN-STORAGE',
                category: 'Client-Side Security',
                title: 'Auth / Session Token Stored in Browser Web Storage',
                severity: 'LOW',
                confidence: 'HIGH',
                cvss: 'CVSS:3.1/AV:N/AC:H/PR:N/UI:R/S:U/C:L/I:N/A:N',
                description: `Client script ${scriptUrl} persists sensitive session/token keys in localStorage or sessionStorage, making them readable by XSS.`,
                evidence: `Script: ${scriptUrl} | localStorage/sessionStorage.setItem with token/auth key`,
                remediation: 'Prefer HttpOnly, Secure, SameSite=Strict session cookies over localStorage/sessionStorage for auth tokens.',
                cwe: 'CWE-922',
                location: scriptUrl,
              }),
            );
          }

          if (DOM_SINK_RE.test(scriptRes.body) && DOM_SOURCE_RE.test(scriptRes.body)) {
            findings.push(
              createFinding({
                id: 'HTTP-CLIENT-DOM-SINK',
                category: 'Client-Side Security',
                title: 'Untrusted Browser Source & DOM Injection Sink Present in Script',
                severity: 'LOW',
                confidence: 'MEDIUM',
                verified: false,
                description: `Client script ${scriptUrl} reads user-controllable browser sources alongside DOM injection sinks (review for DOM-based XSS).`,
                evidence: `Script: ${scriptUrl} combines DOM sink & untrusted source`,
                remediation: 'Validate/sanitize location/postMessage/window.name inputs and use textContent instead of innerHTML.',
                cwe: 'CWE-79',
                location: scriptUrl,
              }),
            );
          }
        }

        // Check source map reference or header
        const smHeader = scriptRes.headers.sourcemap || scriptRes.headers['x-sourcemap'];
        const smComment = scriptRes.body.match(/\/\/[#@]\s*sourceMappingURL\s*=\s*(\S+)/);
        const smRef = smHeader || smComment?.[1];
        if (smRef && !String(smRef).startsWith('data:')) {
          const mapUrl = new URL(String(smRef), scriptUrl).toString();
          const mapRes = await sendHttpRequest(mapUrl, { timeoutMs }).catch(() => null);
          if (
            mapRes &&
            mapRes.statusCode === 200 &&
            mapRes.body.includes('"mappings"') &&
            mapRes.body.includes('"sources"')
          ) {
            sourceMapsExposed += 1;
            findings.push(
              createFinding({
                id: 'EXPOSED-SOURCEMAP',
                category: 'Exposed Assets',
                title: 'JavaScript Source Map Exposed in Production',
                severity: 'MEDIUM',
                description: `Unauthenticated source map at ${mapUrl} reveals original client-side source code and internal comments.`,
                evidence: `GET ${mapUrl} -> HTTP 200 (valid source map JSON)`,
                remediation: 'Generate hidden source maps for error tracking tools only; do not serve .js.map files publicly.',
                cwe: 'CWE-200',
                location: mapUrl,
              }),
            );
            const mapSecrets = scanText(mapRes.body.slice(0, 65536), { source: mapUrl });
            findings.push(...mapSecrets.findings);
          }
        }
      }
    } catch {
      // ignore script fetch failure
    }
  }

  // 9. HTML Subresource Integrity (SRI), Mixed Content & Cleartext Password Form checks
  const htmlBody = finalResponse.body || '';
  if (isHttpsFinal) {
    const mixedRe = /<(?:script|iframe|form)\b[^>]*\b(?:src|action)\s*=\s*['"](http:\/\/(?!127\.0\.0\.1|localhost\b|\[::1\]|www\.w3\.org\/)[^'"]+)['"]/i;
    const mixedMatch = mixedRe.exec(htmlBody);
    if (mixedMatch) {
      findings.push(
        createFinding({
          id: 'HTTP-MIXED-CONTENT',
          category: 'Transport Security',
          title: 'Active Mixed Content Referenced Over Cleartext HTTP',
          severity: 'MEDIUM',
          confidence: 'HIGH',
          description: `HTTPS page ${finalUrl} loads or submits active content (${mixedMatch[1]}) over unencrypted http://.`,
          evidence: mixedMatch[0].slice(0, 140),
          remediation: 'Serve all scripts, iframes, and form action targets exclusively over HTTPS.',
          cwe: 'CWE-311',
          owasp: 'A02:2021 Cryptographic Failures',
          location: finalUrl,
        }),
      );
    }
  }

  const externalSriScripts = [];
  const extScriptRe = /<script\b([^>]*\bsrc\s*=\s*['"](https?:\/\/[^'"]+)['"][^>]*)>/gi;
  let extM;
  while ((extM = extScriptRe.exec(htmlBody)) !== null) {
    const attrs = extM[1] || '';
    const srcUrl = extM[2] || '';
    try {
      const parsedSrc = new URL(srcUrl);
      if (parsedSrc.hostname !== finalParsed.hostname && !/\bintegrity\s*=\s*['"]sha(?:256|384|512)-/i.test(attrs)) {
        externalSriScripts.push(srcUrl);
      }
    } catch {
      // ignore malformed external script URL
    }
  }
  if (externalSriScripts.length > 0) {
    findings.push(
      createFinding({
        id: 'HTTP-MISSING-SRI',
        category: 'Supply Chain & Integrity',
        title: `External Script(s) Loaded Without Subresource Integrity (${externalSriScripts.length})`,
        severity: 'LOW',
        confidence: 'HIGH',
        description: `Page loads external third-party script(s) without an integrity="sha384-..." SRI hash, risking CDN compromise tampering.`,
        evidence: `Missing SRI on: ${externalSriScripts.slice(0, 3).join(', ')}`,
        remediation: 'Add integrity="sha384-..." and crossorigin="anonymous" attributes to all third-party <script> and <link> tags.',
        cwe: 'CWE-353',
        owasp: 'A08:2021 Software and Data Integrity Failures',
        location: finalUrl,
      }),
    );
  }

  const formBlockRe = /<form\b([^>]*)>([\s\S]*?)<\/form>/gi;
  let fb;
  while ((fb = formBlockRe.exec(htmlBody)) !== null) {
    const formAttrs = fb[1] || '';
    const formInner = fb[2] || '';
    if (!/<input\b[^>]*\btype\s*=\s*['"]?password\b/i.test(formInner)) continue;
    const actMatch = formAttrs.match(/\baction\s*=\s*['"]?([^'"\s>]+)/i);
    const actVal = actMatch?.[1] || '';
    const explicitlyHttp = /^http:\/\/(?!127\.0\.0\.1|localhost\b|\[::1\])/i.test(actVal);
    if (explicitlyHttp || (!isHttpsFinal && !target.isLocalhost)) {
      findings.push(
        createFinding({
          id: 'HTTP-CLEARTEXT-PASSWORD-FORM',
          category: 'Transport Security',
          title: 'Password Form Transmits Credentials Over Cleartext HTTP',
          severity: 'HIGH',
          confidence: 'CONFIRMED',
          verified: true,
          description: `Login/password form submits credentials over unencrypted HTTP (${explicitlyHttp ? actVal : finalUrl}).`,
          evidence: `<form ${formAttrs.trim().slice(0, 100)}> contains type="password"`,
          remediation: 'Serve all authentication pages and form action targets exclusively over HTTPS.',
          cwe: 'CWE-319',
          owasp: 'A02:2021 Cryptographic Failures',
          location: finalUrl,
        }),
      );
      break;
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
      contentSecurityPolicy: headers['content-security-policy'] || null,
      xContentTypeOptions: xcto || null,
      xFrameOptions: xfo || null,
      referrerPolicy: headers['referrer-policy'] || null,
      permissionsPolicy: headers['permissions-policy'] || null,
    },
    cors: corsStatus,
    allowedMethods,
    scriptsScanned: scriptUrls.length,
    sourceMapsExposed,
    rawCookies,
    bodyPreview: finalResponse.body.slice(0, 65536),
    findings,
  };
}
