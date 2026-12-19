import crypto from 'node:crypto';
import http from 'node:http';
import https from 'node:https';
import net from 'node:net';
import { createFinding } from '../core/scoring.js';
import { sendHttpRequest } from './httpAuditor.js';

const REDIRECT_PARAM_CANDIDATES = [
  '/login?next=',
  '/?next=',
  '/?redirect=',
  '/?url=',
  '/?returnTo=',
];

const GRAPHQL_ENDPOINTS = ['/graphql', '/api/graphql', '/v1/graphql', '/query'];
const GRAPHQL_IDE_PATHS = ['/graphiql', '/playground', '/explorer', '/altair'];
const SENSITIVE_SCHEMA_FIELD_RE = /\b(password|passhash|passwordHash|secret|api_?key|access_?token|private_?key|ssn|credit_?card|cvv|otp)\b/i;

const WEAK_JWT_SECRETS = [
  '', 'secret', '123456', '12345678', 'password', 'changeme', 'jwt_secret', 'supersecret',
  'admin', 'test', 'default', 'development', 'dev-secret', 'mysecret', 'secret-key',
  'your-256-bit-secret', 'change-this-secret', 'app_secret', 'qwerty', 'key', 'token',
];

const SENSITIVE_JWT_CLAIM_RE = /^(?:password|passwd|pwd|secret|private_key|ssn|credit_card|cvv|api_key|access_key)$/i;
const JWT_TOKEN_RE = /\bey[A-Za-z0-9_-]{8,}\.ey[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]*\b/g;

function sendPostJson(targetUrl, bodyObj, timeoutMs = 3500) {
  const payload = JSON.stringify(bodyObj);
  const parsed = new URL(targetUrl);
  const transport = parsed.protocol === 'https:' ? https : http;

  return new Promise((resolve, reject) => {
    const req = transport.request(
      parsed,
      {
        method: 'POST',
        headers: {
          'Content-Type': 'application/json',
          'Content-Length': Buffer.byteLength(payload),
          'User-Agent': 'AegisProbe-AppSecProber/1.3',
        },
        timeout: timeoutMs,
        rejectUnauthorized: false, // aegis-ignore: intentional AppSec probe across targets with invalid/self-signed certs
      },
      (res) => {
        const chunks = [];
        let total = 0;
        res.on('data', (c) => {
          if (total < 128 * 1024) {
            chunks.push(c);
            total += c.length;
          }
        });
        res.on('end', () => {
          resolve({
            statusCode: res.statusCode || 0,
            headers: res.headers,
            body: Buffer.concat(chunks).toString('utf8'),
          });
        });
      },
    );
    req.on('timeout', () => req.destroy(new Error('POST request timed out')));
    req.on('error', reject);
    req.write(payload);
    req.end();
  });
}

function base64UrlDecode(str) {
  const padded = String(str || '').replace(/-/g, '+').replace(/_/g, '/');
  const padLen = (4 - (padded.length % 4)) % 4;
  return Buffer.from(padded + '='.repeat(padLen), 'base64').toString('utf8');
}

function isInternalOrLoopbackHost(hostname) {
  const h = String(hostname || '').toLowerCase();
  if (h === 'localhost' || h === '::1' || h.endsWith('.localhost')) return true;
  if (net.isIPv4(h)) {
    const parts = h.split('.').map(Number);
    if (parts[0] === 10 || parts[0] === 127) return true;
    if (parts[0] === 169 && parts[1] === 254) return true;
    if (parts[0] === 172 && parts[1] >= 16 && parts[1] <= 31) return true;
    if (parts[0] === 192 && parts[1] === 168) return true;
  }
  return false;
}

/**
 * Inspects a JWT string for alg:none, header injection (kid/jku/x5u/jwk), weak HS256/384/512 secrets,
 * missing/excessive expiration, and sensitive unencrypted payload fields.
 * @param {string} token
 * @param {string} [location='response']
 * @param {{ targetHost?: string }} [options]
 */
export function inspectJwtToken(token, location = 'response', options = {}) {
  const parts = String(token || '').split('.');
  if (parts.length !== 3) return [];

  let rawHeader;
  let header;
  let payload;
  try {
    rawHeader = base64UrlDecode(parts[0]);
    header = JSON.parse(rawHeader);
    payload = JSON.parse(base64UrlDecode(parts[1]));
  } catch {
    return [];
  }

  const findings = [];
  const rawAlg = String(header?.alg || '');
  const alg = rawAlg.toUpperCase();

  // Duplicate "alg" key quirk check
  if ((rawHeader.match(/"alg"\s*:/g) || []).length > 1) {
    findings.push(
      createFinding({
        id: 'JWT-DUPLICATE-ALG-KEY',
        category: 'Authentication & Tokens',
        title: 'JWT Header Contains Duplicate "alg" Keys',
        severity: 'HIGH',
        description: 'Token header defines multiple "alg" keys, risking parser confusion during signature validation.',
        evidence: `Raw header: ${rawHeader.slice(0, 140)}`,
        remediation: 'Use strict JSON parsers that reject duplicate keys and pin the allowed verification algorithm server-side.',
        cwe: 'CWE-347',
        location,
      }),
    );
  }

  // 1. alg: none
  if (alg === 'NONE' || !alg) {
    findings.push(
      createFinding({
        id: 'JWT-ALG-NONE',
        category: 'Authentication & Tokens',
        title: 'JWT Uses Unauthenticated "alg: none"',
        severity: 'CRITICAL',
        description: `Detected JWT with algorithm "${rawAlg || 'empty'}", bypassing signature verification.`,
        evidence: `Header: ${JSON.stringify(header)} | Location: ${location}`,
        remediation: 'Reject "alg: none" strictly in JWT verification middleware and enforce an allowlisted algorithm.',
        cwe: 'CWE-347',
        owasp: 'A07:2021 Identification and Authentication Failures',
        location,
      }),
    );
  }

  // 2. Embedded JWK header (CVE-2018-0114 pattern)
  if (header && typeof header === 'object' && header.jwk) {
    findings.push(
      createFinding({
        id: 'JWT-EMBEDDED-JWK',
        category: 'Authentication & Tokens',
        title: 'JWT Header Embeds Inline Public Key ("jwk")',
        severity: 'HIGH',
        description: 'Token carries an inline "jwk" header; if trusted by the verifier, attackers can self-sign arbitrary tokens.',
        evidence: `Header contains "jwk" at ${location}`,
        remediation: 'Resolve verification keys strictly from server-configured JWKS/secrets and ignore token-supplied "jwk".',
        cwe: 'CWE-347',
        owasp: 'A07:2021 Identification and Authentication Failures',
        location,
      }),
    );
  }

  // 3. External jku / x5u header URL checks
  for (const field of ['jku', 'x5u']) {
    if (!header?.[field]) continue;
    const rawUrl = String(header[field]);
    let parsedUrl = null;
    try {
      parsedUrl = new URL(rawUrl);
    } catch {
      parsedUrl = null;
    }

    if (!parsedUrl || parsedUrl.protocol === 'http:' || isInternalOrLoopbackHost(parsedUrl.hostname)) {
      findings.push(
        createFinding({
          id: field === 'jku' ? 'JWT-EXTERNAL-JKU' : 'JWT-EXTERNAL-X5U',
          category: 'Authentication & Tokens',
          title: `Unsafe JWT "${field}" Key URL (${rawUrl.slice(0, 60)})`,
          severity: 'HIGH',
          description: `Token header specifies "${field}" over cleartext HTTP or pointing to internal/loopback hosts (SSRF/key-spoofing risk).`,
          evidence: `${field}: ${rawUrl}`,
          remediation: `Ignore client-supplied "${field}" headers or enforce strict HTTPS domain allowlists.`,
          cwe: 'CWE-918',
          location,
        }),
      );
    } else if (options.targetHost && parsedUrl.hostname !== options.targetHost) {
      findings.push(
        createFinding({
          id: field === 'jku' ? 'JWT-EXTERNAL-JKU' : 'JWT-EXTERNAL-X5U',
          category: 'Authentication & Tokens',
          title: `JWT "${field}" Points to External Domain (${parsedUrl.hostname})`,
          severity: 'HIGH',
          description: `Token header "${field}" references external host "${parsedUrl.hostname}" rather than "${options.targetHost}".`,
          evidence: `${field}: ${rawUrl}`,
          remediation: `Pin JWKS endpoints server-side instead of trusting token-supplied "${field}" URLs.`,
          cwe: 'CWE-347',
          location,
        }),
      );
    }
  }

  // 4. kid path traversal / SQLi / CMDi heuristics
  if (header?.kid !== undefined) {
    const kid = String(header.kid);
    if (/(?:\.\.\/|\.\.\\|%2e%2e|\x00|['";|`]|--|\bunion\b|\bselect\b)/i.test(kid)) {
      findings.push(
        createFinding({
          id: 'JWT-SUSPICIOUS-KID',
          category: 'Authentication & Tokens',
          title: 'Suspicious / Injectable JWT "kid" Header Value',
          severity: 'HIGH',
          description: `JWT "kid" header contains path traversal or injection metacharacters ("${kid.slice(0, 60)}").`,
          evidence: `kid: ${kid}`,
          remediation: 'Validate "kid" against a strict alphanumeric/UUID allowlist and map to key objects safely.',
          cwe: 'CWE-22',
          location,
        }),
      );
    } else if (kid.includes('/') || kid.includes('\\')) {
      findings.push(
        createFinding({
          id: 'JWT-KID-FILEPATH',
          category: 'Authentication & Tokens',
          title: 'JWT "kid" Header Resembles Filesystem Path',
          severity: 'MEDIUM',
          description: `JWT "kid" uses path separators ("${kid}"), which can risk directory traversal if joined onto disk paths.`,
          evidence: `kid: ${kid}`,
          remediation: 'Use opaque key identifiers instead of filesystem paths in JWT "kid" headers.',
          cwe: 'CWE-22',
          location,
        }),
      );
    }
  }

  // 5. Missing or excessive expiration + sensitive payload fields
  if (payload && typeof payload === 'object') {
    if (payload.exp === undefined) {
      findings.push(
        createFinding({
          id: 'JWT-MISSING-EXP',
          category: 'Authentication & Tokens',
          title: 'JWT Issued Without Expiration ("exp") Claim',
          severity: 'MEDIUM',
          description: 'Token payload lacks an "exp" timestamp, making leaked tokens valid indefinitely.',
          evidence: `Payload keys: ${Object.keys(payload).join(', ') || '(empty)'}`,
          remediation: 'Include short-lived "exp" claims and implement refresh-token rotation.',
          cwe: 'CWE-613',
          owasp: 'A07:2021 Identification and Authentication Failures',
          location,
        }),
      );
    } else if (typeof payload.exp === 'number' && typeof payload.iat === 'number') {
      const ttlSeconds = payload.exp - payload.iat;
      if (ttlSeconds > 7 * 86400) {
        findings.push(
          createFinding({
            id: 'JWT-EXCESSIVE-TTL',
            category: 'Authentication & Tokens',
            title: `Excessive JWT Lifetime (${Math.round(ttlSeconds / 86400)} Days)`,
            severity: 'LOW',
            description: 'JWT validity period exceeds 7 days, widening the impact window of stolen tokens.',
            evidence: `exp - iat = ${ttlSeconds}s`,
            remediation: 'Limit access token lifetimes to minutes/hours and pair with revocable refresh tokens.',
            cwe: 'CWE-613',
            location,
          }),
        );
      }
    }

    const sensitiveKeys = Object.keys(payload).filter((k) => SENSITIVE_JWT_CLAIM_RE.test(k));
    if (sensitiveKeys.length > 0) {
      findings.push(
        createFinding({
          id: 'JWT-SENSITIVE-PAYLOAD-DATA',
          category: 'Authentication & Tokens',
          title: 'Sensitive Credential / PII Keys Stored Inside Unencrypted JWT Payload',
          severity: 'MEDIUM',
          description: `JWT payload is Base64URL-encoded (readable by anyone) and contains sensitive fields: ${sensitiveKeys.join(', ')}.`,
          evidence: `Payload keys: ${sensitiveKeys.join(', ')}`,
          remediation: 'Never store passwords, secrets, or sensitive PII in signed JWS payloads; store only opaque IDs or encrypt with JWE.',
          cwe: 'CWE-312',
          location,
        }),
      );
    }
  }

  // 6. Weak HMAC secret brute-check (HS256 / HS384 / HS512)
  const hmacAlgMap = { HS256: 'sha256', HS384: 'sha384', HS512: 'sha512' };
  const hashAlgo = hmacAlgMap[alg];
  if (hashAlgo && parts[2]) {
    const signingInput = `${parts[0]}.${parts[1]}`;
    for (const candidate of WEAK_JWT_SECRETS) {
      const expected = crypto.createHmac(hashAlgo, candidate).update(signingInput).digest('base64url');
      if (expected === parts[2]) {
        findings.push(
          createFinding({
            id: 'JWT-WEAK-HMAC-SECRET',
            category: 'Authentication & Tokens',
            title: `JWT (${alg}) Signed With Weak Predictable Secret`,
            severity: 'CRITICAL',
            description: `Observed ${alg} JWT signature verified against weak common secret ("${candidate ? `${candidate.slice(0, 2)}****` : '<empty>'}").`,
            evidence: `Algorithm: ${alg} | Location: ${location}`,
            remediation: 'Rotate the JWT signing secret immediately to >= 256 bits of cryptographic randomness (or RS256/EdDSA).',
            cwe: 'CWE-798',
            owasp: 'A07:2021 Identification and Authentication Failures',
            location,
          }),
        );
        break;
      }
    }
  }

  return findings;
}

/**
 * Inspects a JWKS JSON object for leaked private key fields or weak RSA modulus sizes (<2048 bits).
 * @param {object} jwksJson
 * @param {string} location
 */
export function auditJwksDocument(jwksJson, location = '/.well-known/jwks.json') {
  const findings = [];
  const keys = Array.isArray(jwksJson?.keys) ? jwksJson.keys : [];
  for (let i = 0; i < keys.length; i++) {
    const key = keys[i];
    if (!key || typeof key !== 'object') continue;

    const privateFields = ['d', 'p', 'q', 'dp', 'dq', 'qi', 'oth'].filter((f) => key[f] !== undefined);
    if (privateFields.length > 0) {
      findings.push(
        createFinding({
          id: 'JWKS-PRIVATE-KEY-LEAK',
          category: 'Authentication & Tokens',
          title: 'Private Key Material Exposed in Public JWKS Endpoint',
          severity: 'CRITICAL',
          description: `JWKS key #${i + 1} (${key.kid || key.kty || 'unknown'}) leaks private key parameters (${privateFields.join(', ')}).`,
          evidence: `Location: ${location} | Fields: ${privateFields.join(', ')}`,
          remediation: 'Publish ONLY public JWK fields (kty, use, alg, kid, n, e / x, y) and rotate compromised signing keys immediately.',
          cwe: 'CWE-321',
          owasp: 'A02:2021 Cryptographic Failures',
          location,
        }),
      );
    }

    if (key.kty === 'RSA' && typeof key.n === 'string') {
      const nBytes = Buffer.from(key.n, 'base64url').length;
      if (nBytes > 0 && nBytes < 256) {
        findings.push(
          createFinding({
            id: 'JWKS-WEAK-RSA-KEY',
            category: 'Authentication & Tokens',
            title: `Weak RSA Key Size in JWKS (${nBytes * 8}-bit)`,
            severity: 'HIGH',
            description: `JWKS RSA key "${key.kid || i}" uses ${nBytes * 8}-bit modulus, below the 2048-bit minimum.`,
            evidence: `${location} -> key[${i}].n = ${nBytes * 8} bits`,
            remediation: 'Rotate JWT signing key to at least 2048-bit RSA or ECDSA P-256 / Ed25519.',
            cwe: 'CWE-326',
            location,
          }),
        );
      }
    }
  }
  return findings;
}

/**
 * Runs safe active AppSec checks: Open Redirect probing, GraphQL introspection/IDE checks, JWT audit, and JWKS audit.
 * @param {string} baseUrl
 * @param {{ timeoutMs?: number, sampleBody?: string, setCookieHeaders?: string[], responseHeaders?: object }} [options]
 */
const SQL_ERROR_PATTERNS = [
  /SQL syntax.*MySQL/i,
  /Warning:\s*mysql_/i,
  /PostgreSQL.*ERROR/i,
  /pg_query\(\)|pg_exec\(\)/i,
  /SQLite3::SQLException|SQLITE_ERROR/i,
  /ORA-\d{5}/,
  /Unclosed quotation mark after the character string/i,
  /ODBC SQL Server Driver|Microsoft OLE DB Provider for SQL Server/i,
  /PDOException:\s*SQLSTATE\[/i,
];

const SSRF_DNS_ERROR_RE = /ssrf-canary\.aegisprobe\.invalid.*(?:ENOTFOUND|EAI_AGAIN|getaddrinfo|Could not resolve|UnknownHostException|Name or service not known|urlopen error|Connection refused)|(?:ENOTFOUND|EAI_AGAIN|getaddrinfo|Could not resolve|UnknownHostException|Name or service not known)[^<\n]{0,120}ssrf-canary\.aegisprobe\.invalid/i;
const URL_PARAM_NAME_RE = /^(?:url|uri|dest|redirect|next|return|returnTo|callback|webhook|feed|proxy|fetch|src|endpoint|target|img|image|avatar|link)$/i;
const FILE_PARAM_NAME_RE = /^(?:file|path|filepath|template|page|doc|document|include|view|dir|folder|download|filename|asset)$/i;
const REDIRECT_PARAM_NAME_RE = /^(?:next|redirect|redirect_uri|return|returnTo|url|goto|dest|continue|lang)$/i;

function buildCandidateParamUrls(cleanBase, options) {
  const urls = new Set();
  for (const rawUrl of options.parameterizedUrls || []) {
    try {
      const u = new URL(rawUrl, cleanBase);
      if ([...u.searchParams.keys()].length > 0) urls.add(u.toString());
    } catch {
      // ignore invalid URL
    }
    if (urls.size >= 10) break;
  }

  if (urls.size === 0) {
    const fallbackParams = (options.discoveredParams || []).slice(0, 4);
    if (fallbackParams.length > 0) {
      for (const p of fallbackParams) {
        urls.add(`${cleanBase}/?${encodeURIComponent(p)}=test`);
      }
    } else {
      urls.add(`${cleanBase}/?q=test`);
      urls.add(`${cleanBase}/search?q=test`);
    }
  }

  return Array.from(urls).slice(0, 10);
}

function replaceParamValue(rawUrl, paramName, newValue, rawEncode = false) {
  const u = new URL(rawUrl);
  if (rawEncode) {
    const parts = [];
    for (const [k, v] of u.searchParams.entries()) {
      if (k === paramName) parts.push(`${encodeURIComponent(k)}=${newValue}`);
      else parts.push(`${encodeURIComponent(k)}=${encodeURIComponent(v)}`);
    }
    return `${u.origin}${u.pathname}?${parts.join('&')}`;
  }
  u.searchParams.set(paramName, newValue);
  return u.toString();
}

async function probeInjectionAndInputVectors(cleanBase, options, timeoutMs, findings) {
  const candidates = buildCandidateParamUrls(cleanBase, options);
  const baselineCache = new Map();

  const getBaseline = async (urlStr) => {
    if (baselineCache.has(urlStr)) return baselineCache.get(urlStr);
    const res = await sendHttpRequest(urlStr, { method: 'GET', timeoutMs }).catch(() => null);
    baselineCache.set(urlStr, res);
    return res;
  };

  let xssFound = false;
  let sqliFound = false;
  let sstiFound = false;
  let crlfFound = false;
  let lfiFound = false;
  let ssrfFound = false;

  for (const candUrl of candidates) {
    let parsed;
    try {
      parsed = new URL(candUrl);
    } catch {
      continue;
    }
    const baseline = await getBaseline(candUrl);
    if (!baseline || baseline.statusCode === 0) continue;
    const baseBody = String(baseline.body || '');

    for (const paramName of parsed.searchParams.keys()) {
      // A. Reflected XSS Canary (strictly HTML responses, unescaped reflection, absent from baseline)
      if (!xssFound) {
        const xssCanary = 'aegisxss7"\'><probe';
        const xssUrl = replaceParamValue(candUrl, paramName, xssCanary);
        const xssRes = await sendHttpRequest(xssUrl, { method: 'GET', timeoutMs }).catch(() => null);
        const ct = String(xssRes?.headers?.['content-type'] || '').toLowerCase();
        const body = String(xssRes?.body || '');
        if (
          xssRes &&
          xssRes.statusCode === 200 &&
          ct.includes('text/html') &&
          !baseBody.includes('aegisxss7') &&
          (body.includes('aegisxss7"\'><probe') || body.includes('aegisxss7<probe') || body.includes('aegisxss7">') || body.includes("aegisxss7'>"))
        ) {
          xssFound = true;
          findings.push(
            createFinding({
              id: 'APPSEC-REFLECTED-XSS',
              category: 'Injection & XSS',
              title: `Reflected Cross-Site Scripting (XSS) via "${paramName}" Parameter`,
              severity: 'HIGH',
              confidence: 'CONFIRMED',
              verified: true,
              cvss: 'CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:C/C:L/I:L/A:N',
              description: `HTML response reflected unescaped HTML/attribute delimiters from query parameter "${paramName}".`,
              evidence: `GET ${xssUrl} -> HTTP 200 (text/html) echoed unescaped canary`,
              remediation: 'Contextually HTML-encode all untrusted user input and enforce a strict Content-Security-Policy.',
              cwe: 'CWE-79',
              owasp: 'A03:2021 Injection',
              location: xssUrl,
            }),
          );
        }
      }

      // B. SQL Error Disclosure Probe
      if (!sqliFound && !SQL_ERROR_PATTERNS.some((re) => re.test(baseBody))) {
        const sqliUrl = replaceParamValue(candUrl, paramName, "aegis'7\"");
        const sqliRes = await sendHttpRequest(sqliUrl, { method: 'GET', timeoutMs }).catch(() => null);
        const sqliBody = String(sqliRes?.body || '');
        const matchedSqlErr = SQL_ERROR_PATTERNS.find((re) => re.test(sqliBody));
        if (sqliRes && matchedSqlErr) {
          sqliFound = true;
          findings.push(
            createFinding({
              id: 'APPSEC-SQL-ERROR-LEAK',
              category: 'Injection & SQLi',
              title: `SQL Syntax Error / Potential SQL Injection via "${paramName}"`,
              severity: 'CRITICAL',
              confidence: 'CONFIRMED',
              verified: true,
              cvss: 'CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H',
              description: `Injecting quote characters into parameter "${paramName}" triggered a raw database SQL syntax error.`,
              evidence: `GET ${sqliUrl} -> ${sqliBody.match(matchedSqlErr)?.[0]?.slice(0, 120)}`,
              remediation: 'Use parameterized prepared statements for all database queries and suppress raw DB errors.',
              cwe: 'CWE-89',
              owasp: 'A03:2021 Injection',
              location: sqliUrl,
            }),
          );
        }
      }

      // C. Safe Arithmetic SSTI Canary ({{7777*7777}} -> 60481729)
      if (!sstiFound && !baseBody.includes('60481729')) {
        for (const tplPayload of ['{{7777*7777}}', '${7777*7777}']) {
          const sstiUrl = replaceParamValue(candUrl, paramName, tplPayload);
          const sstiRes = await sendHttpRequest(sstiUrl, { method: 'GET', timeoutMs }).catch(() => null);
          const sstiBody = String(sstiRes?.body || '');
          if (sstiRes && sstiRes.statusCode === 200 && sstiBody.includes('60481729') && !sstiBody.includes('7777*7777')) {
            sstiFound = true;
            findings.push(
              createFinding({
                id: 'APPSEC-SSTI-PROBE',
                category: 'Injection & Template',
                title: `Server-Side Template Injection (SSTI) via "${paramName}"`,
                severity: 'CRITICAL',
                confidence: 'CONFIRMED',
                verified: true,
                cvss: 'CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:C/C:H/I:H/A:H',
                description: `Template expression "${tplPayload}" passed in "${paramName}" was evaluated server-side to "60481729".`,
                evidence: `GET ${sstiUrl} -> evaluated 7777*7777 = 60481729`,
                remediation: 'Never pass user-controlled strings into template compilation APIs; render static templates with data context.',
                cwe: 'CWE-1336',
                owasp: 'A03:2021 Injection',
                location: sstiUrl,
              }),
            );
            break;
          }
        }
      }

      // D. CRLF / HTTP Response Header Injection
      if (!crlfFound && (REDIRECT_PARAM_NAME_RE.test(paramName) || parsed.searchParams.size === 1)) {
        const crlfUrl = replaceParamValue(candUrl, paramName, 'ok%0d%0aX-Aegis-Crlf:%20yes', true);
        const crlfRes = await sendHttpRequest(crlfUrl, { method: 'GET', timeoutMs }).catch(() => null);
        if (crlfRes && String(crlfRes.headers?.['x-aegis-crlf'] || '').trim().toLowerCase() === 'yes') {
          crlfFound = true;
          findings.push(
            createFinding({
              id: 'APPSEC-CRLF-INJECTION',
              category: 'Injection & Headers',
              title: `HTTP Response Splitting / CRLF Injection via "${paramName}"`,
              severity: 'MEDIUM',
              confidence: 'CONFIRMED',
              verified: true,
              cvss: 'CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:C/C:L/I:L/A:N',
              description: `CR/LF bytes in "${paramName}" injected an arbitrary HTTP response header (X-Aegis-Crlf).`,
              evidence: `GET ${crlfUrl} -> Response header X-Aegis-Crlf: yes`,
              remediation: 'Strip CR (\\r) and LF (\\n) characters before reflecting input into HTTP response headers.',
              cwe: 'CWE-113',
              owasp: 'A03:2021 Injection',
              location: crlfUrl,
            }),
          );
        }
      }

      // E. Path Traversal / LFI Canary (only on file/path-like params or explicitly matched)
      if (!lfiFound && FILE_PARAM_NAME_RE.test(paramName)) {
        const lfiUrl = replaceParamValue(candUrl, paramName, '../../../../etc/passwd');
        const lfiRes = await sendHttpRequest(lfiUrl, { method: 'GET', timeoutMs }).catch(() => null);
        const lfiBody = String(lfiRes?.body || '');
        if (
          lfiRes &&
          lfiRes.statusCode === 200 &&
          !/(?:^|\n)root:x?:0:0:[^:]*:[^:]*:/.test(baseBody) &&
          /(?:^|\n)root:x?:0:0:[^:]*:[^:]*:/.test(lfiBody)
        ) {
          lfiFound = true;
          findings.push(
            createFinding({
              id: 'APPSEC-PATH-TRAVERSAL',
              category: 'Access Control & Filesystem',
              title: `Path Traversal / Local File Inclusion via "${paramName}"`,
              severity: 'CRITICAL',
              confidence: 'CONFIRMED',
              verified: true,
              cvss: 'CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N',
              description: `Traversal sequence in "${paramName}" exposed local system file contents (/etc/passwd signature).`,
              evidence: `GET ${lfiUrl} -> matched system passwd entry`,
              remediation: 'Map file identifiers via an allowlist and enforce path.resolve(root, input).startsWith(root + path.sep).',
              cwe: 'CWE-22',
              owasp: 'A01:2021 Broken Access Control',
              location: lfiUrl,
            }),
          );
        }
      }

      // F. SSRF Server-Side Fetch Canary (only on URL-like params, non-internal invalid hostname)
      if (!ssrfFound && URL_PARAM_NAME_RE.test(paramName) && !SSRF_DNS_ERROR_RE.test(baseBody)) {
        const ssrfUrl = replaceParamValue(candUrl, paramName, 'http://ssrf-canary.aegisprobe.invalid/ping');
        const ssrfRes = await sendHttpRequest(ssrfUrl, { method: 'GET', timeoutMs }).catch(() => null);
        const ssrfBody = String(ssrfRes?.body || '');
        if (ssrfRes && SSRF_DNS_ERROR_RE.test(ssrfBody)) {
          ssrfFound = true;
          findings.push(
            createFinding({
              id: 'APPSEC-SSRF-SIGNAL',
              category: 'Access Control & SSRF',
              title: `Server-Side Request Forgery (SSRF) Fetch Signal via "${paramName}"`,
              severity: 'HIGH',
              confidence: 'HIGH',
              verified: true,
              cvss: 'CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:C/C:H/I:N/A:N',
              description: `Server attempted an outbound DNS/HTTP request to the canary URL supplied in "${paramName}".`,
              evidence: `GET ${ssrfUrl} -> ${ssrfBody.match(SSRF_DNS_ERROR_RE)?.[0]?.slice(0, 120)}`,
              remediation: 'Validate user-supplied URLs against an explicit domain allowlist and block private/link-local IP ranges.',
              cwe: 'CWE-918',
              owasp: 'A10:2021 Server-Side Request Forgery',
              location: ssrfUrl,
            }),
          );
        }
      }
    }
  }
}

export async function probeAppSec(baseUrl, options = {}) {
  const timeoutMs = options.timeoutMs || 3500;
  const cleanBase = baseUrl.replace(/\/+$/, '');
  const targetHost = new URL(cleanBase).hostname;
  const findings = [];

  // 0. Passive HTML Form Anti-CSRF Audit (skipping cookie-less search/newsletter forms, CAPTCHA, external action, or global meta CSRF tokens)
  if (options.sampleBody) {
    const bodyStr = String(options.sampleBody);
    const hasGlobalCsrfMeta = /<meta\b[^>]*name\s*=\s*['"](?:csrf-token|_csrf|csrf_token|xsrf-token)['"][^>]*>/i.test(bodyStr);
    const hasNoCookiesAtAll = Array.isArray(options.setCookieHeaders) && options.setCookieHeaders.length === 0;
    const cookiesAllSameSite =
      Array.isArray(options.setCookieHeaders) &&
      options.setCookieHeaders.length > 0 &&
      options.setCookieHeaders.every((c) => /SameSite\s*=\s*(?:Strict|Lax)/i.test(String(c)));

    if (!hasGlobalCsrfMeta && !cookiesAllSameSite) {
      const formRe = /<form\b([^>]*)>([\s\S]*?)<\/form>/gi;
      let fm;
      while ((fm = formRe.exec(bodyStr)) !== null) {
        const attrs = fm[1] || '';
        const inner = fm[2] || '';
        if (!/\bmethod\s*=\s*['"]?post\b/i.test(attrs)) continue;
        if (/(?:csrf|_token|xsrf|authenticity_token|__RequestVerificationToken|g-recaptcha|h-captcha|cf-turnstile)/i.test(inner)) {
          continue;
        }
        const actionMatch = attrs.match(/\baction\s*=\s*['"]?([^'"\s>]+)/i);
        const actionVal = actionMatch?.[1] || '';
        if (/^https?:\/\//i.test(actionVal)) {
          try {
            if (new URL(actionVal).hostname !== targetHost) continue;
          } catch {
            // ignore malformed action
          }
        }
        const looksSearchOrNewsletter =
          /(?:\/search|newsletter|subscribe|unsubscribe)/i.test(actionVal) ||
          /type\s*=\s*['"]?search\b/i.test(inner);
        const looksStateChanging = /(?:transfer|delete|password|email|account|admin|update|withdraw|pay|settings|checkout|role)/i.test(
          `${actionVal} ${inner}`,
        );
        if (looksSearchOrNewsletter) continue;
        if (hasNoCookiesAtAll && !looksStateChanging) continue;

        findings.push(
          createFinding({
            id: 'APPSEC-MISSING-CSRF-TOKEN',
            category: 'Session Security',
            title: 'POST Form Lacks Apparent Anti-CSRF Token Field',
            severity: 'MEDIUM',
            confidence: looksStateChanging ? 'HIGH' : 'MEDIUM',
            verified: false,
            cvss: 'CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:U/C:N/I:L/A:N',
            description: 'Detected an HTML <form method="post"> without an anti-CSRF token field or global CSRF meta tag.',
            evidence: `<form ${attrs.trim().slice(0, 100)}> missing CSRF input`,
            remediation: 'Include per-session cryptographic CSRF tokens on state-changing forms alongside SameSite=Lax/Strict cookies.',
            cwe: 'CWE-352',
            owasp: 'A01:2021 Broken Access Control',
            location: cleanBase,
          }),
        );
        break;
      }
    }
  }

  // 0b. Safe Prototype Pollution Query Canary Probe (non-HTML + persistence verification)
  try {
    const ppUrl = `${cleanBase}/?__proto__%5BaegisPolluted%5D=1&constructor%5Bprototype%5D%5BaegisPolluted%5D=1`;
    const ppRes = await sendHttpRequest(ppUrl, { method: 'GET', timeoutMs });
    const ppCt = String(ppRes.headers?.['content-type'] || '').toLowerCase();
    const isHtmlPp = ppCt.includes('text/html') || /^\s*<!doctype\s+html|^\s*<html/i.test(ppRes.body);
    if (ppRes.statusCode === 200 && !isHtmlPp && ppRes.body.includes('"aegisPolluted"') && !ppRes.body.includes('__proto__')) {
      const followUp = await sendHttpRequest(`${cleanBase}/`, { method: 'GET', timeoutMs }).catch(() => null);
      const persistedAcrossRequests = Boolean(followUp && followUp.statusCode === 200 && followUp.body.includes('"aegisPolluted"'));
      findings.push(
        createFinding({
          id: 'APPSEC-PROTOTYPE-POLLUTION-PROBE',
          category: 'Access Control',
          title: 'Potential Query Parameter Prototype Pollution Signal',
          severity: 'HIGH',
          confidence: persistedAcrossRequests ? 'CONFIRMED' : 'HIGH',
          verified: persistedAcrossRequests,
          cvss: 'CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:L/I:H/A:L',
          description: persistedAcrossRequests
            ? 'Server reflected prototype-polluted property key AND persisted it across a clean follow-up request.'
            : 'Endpoint echoed injected prototype-polluted property key in non-HTML response without explicit parameter key.',
          evidence: `GET ${ppUrl} reflected "aegisPolluted"${persistedAcrossRequests ? ' (persisted on subsequent clean GET /)' : ''}`,
          remediation: 'Sanitize __proto__, constructor, and prototype keys when parsing query strings or merging objects.',
          cwe: 'CWE-1321',
          location: ppUrl,
        }),
      );
    }
  } catch {
    // non-fatal probe error
  }

  // 0c. Optional Safe Concurrent Race Condition Probe
  if (options.enableRace) {
    const raceUrl = `${cleanBase}${options.racePath || '/api/coupon/redeem'}`;
    try {
      const results = await Promise.all(
        Array.from({ length: 5 }, () =>
          sendPostJson(raceUrl, { code: 'AEGIS-RACE-PROBE' }, timeoutMs).catch(() => null),
        ),
      );
      const redeemedOk = results.filter(
        (r) => r && r.statusCode === 200 && /"(?:redeemed|accepted|discountApplied)"\s*:\s*true/i.test(r.body),
      );
      if (redeemedOk.length >= 2) {
        findings.push(
          createFinding({
            id: 'APPSEC-RACE-CONDITION',
            category: 'Business Logic & Race',
            title: `Concurrent Request Race Condition (${redeemedOk.length}/5 Simultaneous Redemptions)`,
            severity: 'HIGH',
            cvss: 'CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:U/C:N/I:H/A:N',
            description: `Firing 5 simultaneous POST requests to ${raceUrl} produced ${redeemedOk.length} concurrent success responses.`,
            evidence: `5 concurrent requests -> ${redeemedOk.length} HTTP 200 success responses`,
            remediation: 'Wrap check-and-update state transitions inside atomic database transactions or distributed locks.',
            cwe: 'CWE-362',
            location: raceUrl,
          }),
        );
      }
    } catch {
      // non-fatal race probe error
    }
  }

  // 1. Safe Open Redirect Probe
  const evilRedirectTarget = 'https://evil.aegisprobe.invalid/landing';
  let openRedirectFound = null;

  for (const pathTemplate of REDIRECT_PARAM_CANDIDATES) {
    const probeUrl = `${cleanBase}${pathTemplate}${encodeURIComponent(evilRedirectTarget)}`;
    try {
      const res = await sendHttpRequest(probeUrl, { method: 'GET', timeoutMs });
      if (res.statusCode >= 300 && res.statusCode < 400 && res.headers.location) {
        let locUrl;
        try {
          locUrl = new URL(res.headers.location, probeUrl);
        } catch {
          locUrl = null;
        }
        if (locUrl && (locUrl.protocol === 'https:' || locUrl.protocol === 'http:') && locUrl.hostname === 'evil.aegisprobe.invalid') {
          const basePathOnly = pathTemplate.split('?')[0];
          const baselineRes = await sendHttpRequest(`${cleanBase}${basePathOnly}`, { method: 'GET', timeoutMs }).catch(() => null);
          const baselineLoc = baselineRes?.headers?.location || '';
          if (baselineLoc.includes('evil.aegisprobe.invalid')) continue;

          openRedirectFound = probeUrl;
          findings.push(
            createFinding({
              id: 'APPSEC-OPEN-REDIRECT',
              category: 'Access Control',
              title: 'Unvalidated Open Redirect Vulnerability',
              severity: 'MEDIUM',
              confidence: 'CONFIRMED',
              verified: true,
              description: `Endpoint redirected externally to "${locUrl.toString()}" based on unvalidated query parameter.`,
              evidence: `GET ${probeUrl} -> HTTP ${res.statusCode} Location: ${res.headers.location}`,
              remediation: 'Allow only relative paths or strictly allowlisted destination domains before redirecting.',
              cwe: 'CWE-601',
              owasp: 'A01:2021 Broken Access Control',
              location: probeUrl,
            }),
          );
          break;
        }
      }
    } catch {
      // non-fatal probe error
    }
  }

  // 2. GraphQL Introspection, Sensitive Field Audit, GET Bypass, Field Suggestion & IDE Check
  let graphqlIntrospection = false;
  for (const gqlPath of GRAPHQL_ENDPOINTS) {
    const gqlUrl = `${cleanBase}${gqlPath}`;
    try {
      const gqlRes = await sendPostJson(
        gqlUrl,
        { query: '{ __schema { types { name fields { name } } } }' },
        timeoutMs,
      );
      let parsedGql = null;
      if (gqlRes.statusCode === 200 && gqlRes.body.includes('__schema')) {
        try {
          parsedGql = JSON.parse(gqlRes.body);
        } catch {
          parsedGql = null;
        }
      }
      if (Array.isArray(parsedGql?.data?.__schema?.types)) {
        graphqlIntrospection = true;
        const sensitiveFields = [];
        for (const t of parsedGql.data.__schema.types) {
          if (String(t.name || '').startsWith('__')) continue;
          for (const fld of t.fields || []) {
            if (SENSITIVE_SCHEMA_FIELD_RE.test(fld.name)) {
              sensitiveFields.push(`${t.name}.${fld.name}`);
            }
          }
        }

        findings.push(
          createFinding({
            id: 'APPSEC-GRAPHQL-INTROSPECTION',
            category: 'API Security',
            title: 'GraphQL Introspection Enabled in Endpoint',
            severity: 'MEDIUM',
            confidence: 'CONFIRMED',
            verified: true,
            description: `GraphQL endpoint at ${gqlUrl} exposes full schema introspection (__schema).${sensitiveFields.length > 0 ? ` Sensitive-looking schema fields observed: ${sensitiveFields.slice(0, 6).join(', ')}.` : ''}`,
            evidence: `POST ${gqlUrl} -> HTTP 200 (returned ${parsedGql.data.__schema.types.length} __schema types${sensitiveFields.length ? `; fields: ${sensitiveFields.slice(0, 6).join(', ')}` : ''})`,
            remediation: 'Disable GraphQL introspection in production environments and enforce field-level authorization.',
            cwe: 'CWE-200',
            owasp: 'A05:2021 Security Misconfiguration',
            location: gqlUrl,
          }),
        );
        break;
      }

      // Check GET-based introspection bypass when POST did not return schema
      const getGqlUrl = `${gqlUrl}?query=${encodeURIComponent('{__schema{types{name}}}')}`;
      const getGqlRes = await sendHttpRequest(getGqlUrl, { timeoutMs });
      let parsedGetGql = null;
      if (getGqlRes.statusCode === 200 && getGqlRes.body.includes('__schema')) {
        try {
          parsedGetGql = JSON.parse(getGqlRes.body);
        } catch {
          parsedGetGql = null;
        }
      }
      if (Array.isArray(parsedGetGql?.data?.__schema?.types)) {
        graphqlIntrospection = true;
        findings.push(
          createFinding({
            id: 'APPSEC-GRAPHQL-INTROSPECTION',
            category: 'API Security',
            title: 'GraphQL Introspection Enabled via GET Query',
            severity: 'MEDIUM',
            confidence: 'CONFIRMED',
            verified: true,
            description: `GraphQL endpoint at ${gqlUrl} serves schema introspection over HTTP GET.`,
            evidence: `GET ${getGqlUrl} -> HTTP 200 (${parsedGetGql.data.__schema.types.length} __schema types)`,
            remediation: 'Disable GraphQL introspection across both POST and GET handlers in production.',
            cwe: 'CWE-200',
            location: gqlUrl,
          }),
        );
        break;
      }

      // Field suggestion leak check ("Cannot query field ... Did you mean") strictly on valid GraphQL JSON error responses
      const sugRes = await sendPostJson(gqlUrl, { query: '{ __aegis_probe_field }' }, timeoutMs);
      if (sugRes.body && sugRes.body.includes('Did you mean')) {
        let sugJson = null;
        try {
          sugJson = JSON.parse(sugRes.body);
        } catch {
          sugJson = null;
        }
        const gqlErrors = Array.isArray(sugJson?.errors) ? sugJson.errors : [];
        const hasGqlSuggestion = gqlErrors.some((e) => /Cannot query field/i.test(String(e?.message || '')) && /Did you mean/i.test(String(e?.message || '')));
        if (hasGqlSuggestion) {
          findings.push(
            createFinding({
              id: 'APPSEC-GRAPHQL-SUGGESTIONS',
              category: 'API Security',
              title: 'GraphQL Field Suggestion Leakage ("Did you mean")',
              severity: 'LOW',
              confidence: 'CONFIRMED',
              verified: true,
              description: `GraphQL endpoint at ${gqlUrl} discloses schema field hints when queried with unknown field names.`,
              evidence: sugRes.body.slice(0, 140),
              remediation: 'Disable schema field suggestions in production GraphQL validation errors.',
              cwe: 'CWE-200',
              location: gqlUrl,
            }),
          );
        }
      }
    } catch {
      // non-fatal probe error
    }
  }

  for (const idePath of GRAPHQL_IDE_PATHS) {
    try {
      const ideRes = await sendHttpRequest(`${cleanBase}${idePath}`, { timeoutMs });
      if (
        ideRes.statusCode === 200 &&
        /(?:id=["']graphiql["']|GraphiQL\.createFetcher|GraphQLPlayground\.init|embeddable-sandbox|AltairGraphQL\.init|apollographql\.com\/sandbox)/i.test(
          ideRes.body,
        )
      ) {
        findings.push(
          createFinding({
            id: 'APPSEC-GRAPHQL-IDE-EXPOSED',
            category: 'API Security',
            title: `Interactive GraphQL IDE Exposed (${idePath})`,
            severity: 'LOW',
            description: `Public GraphQL explorer UI is accessible at ${cleanBase}${idePath}.`,
            evidence: `GET ${cleanBase}${idePath} -> HTTP 200`,
            remediation: 'Disable GraphiQL/Playground routes in production builds.',
            cwe: 'CWE-200',
            location: `${cleanBase}${idePath}`,
          }),
        );
        break;
      }
    } catch {
      // ignore
    }
  }

  // 3. JWT Inspection across body, cookies, response headers, and /api/session
  const tokenCandidates = new Set();
  const collectTokens = (text, src) => {
    const regex = new RegExp(JWT_TOKEN_RE.source, 'g');
    let m;
    while ((m = regex.exec(String(text || ''))) !== null) {
      tokenCandidates.add(`${src}::${m[0]}`);
    }
  };

  collectTokens(options.sampleBody || '', cleanBase);
  for (const c of options.setCookieHeaders || []) {
    collectTokens(c, `${cleanBase} (Set-Cookie)`);
  }
  if (options.responseHeaders) {
    collectTokens(JSON.stringify(options.responseHeaders), `${cleanBase} (Headers)`);
  }

  try {
    const sessRes = await sendHttpRequest(`${cleanBase}/api/session`, { timeoutMs });
    if (sessRes.statusCode === 200 && sessRes.body) {
      collectTokens(sessRes.body, `${cleanBase}/api/session`);
    }
  } catch {
    // ignore
  }

  let jwtInspectedCount = 0;
  for (const item of tokenCandidates) {
    const sep = item.indexOf('::');
    const src = item.slice(0, sep);
    const tok = item.slice(sep + 2);
    jwtInspectedCount += 1;
    findings.push(...inspectJwtToken(tok, src, { targetHost }));
  }

  // 4. JWKS Public Endpoint Security Audit
  for (const jwksPath of ['/.well-known/jwks.json', '/jwks.json']) {
    const jwksUrl = `${cleanBase}${jwksPath}`;
    try {
      const jwksRes = await sendHttpRequest(jwksUrl, { timeoutMs });
      if (jwksRes.statusCode === 200 && jwksRes.body.includes('"keys"')) {
        const parsedJwks = JSON.parse(jwksRes.body);
        findings.push(...auditJwksDocument(parsedJwks, jwksUrl));
        break;
      }
    } catch {
      // ignore
    }
  }

  // 5. Crawl-driven Injection, XSS, SQLi, SSTI, CRLF, LFI & SSRF Canary Probes
  await probeInjectionAndInputVectors(cleanBase, options, timeoutMs, findings);

  return {
    openRedirectFound,
    graphqlIntrospection,
    jwtInspectedCount,
    findings,
  };
}
