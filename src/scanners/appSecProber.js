import crypto from 'node:crypto';
import http from 'node:http';
import https from 'node:https';
import { createFinding } from '../core/scoring.js';
import { sendHttpRequest } from './httpAuditor.js';

const REDIRECT_PARAM_CANDIDATES = [
  '/login?next=',
  '/?next=',
  '/?redirect=',
  '/?url=',
  '/?returnTo=',
];

const GRAPHQL_ENDPOINTS = ['/graphql', '/api/graphql'];
const WEAK_JWT_SECRETS = ['secret', '123456', 'password', 'changeme', 'jwt_secret', 'supersecret', 'admin', 'test'];
const JWT_TOKEN_RE = /\beyJ[A-Za-z0-9_-]{8,}\.eyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]*\b/g;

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
          'User-Agent': 'AegisProbe-AppSecProber/1.1',
        },
        timeout: timeoutMs,
        rejectUnauthorized: false,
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

/**
 * Inspects a JWT string for alg:none, missing exp claim, and weak HS256 shared secrets.
 * @param {string} token
 * @param {string} location
 */
export function inspectJwtToken(token, location = 'response') {
  const parts = String(token || '').split('.');
  if (parts.length !== 3) return [];

  let header;
  let payload;
  try {
    header = JSON.parse(base64UrlDecode(parts[0]));
    payload = JSON.parse(base64UrlDecode(parts[1]));
  } catch {
    return [];
  }

  const findings = [];
  const alg = String(header?.alg || '').toUpperCase();

  if (alg === 'NONE' || !alg) {
    findings.push(
      createFinding({
        id: 'JWT-ALG-NONE',
        category: 'Authentication & Tokens',
        title: 'JWT Uses Unauthenticated "alg: none"',
        severity: 'CRITICAL',
        description: `Detected JWT with algorithm "${header?.alg || 'empty'}", bypassing signature verification.`,
        evidence: `Header: ${JSON.stringify(header)} | Location: ${location}`,
        remediation: 'Reject "alg: none" strictly in JWT verification middleware and enforce an allowlisted algorithm.',
        cwe: 'CWE-347',
        owasp: 'A07:2021 Identification and Authentication Failures',
        location,
      }),
    );
  }

  if (payload && typeof payload === 'object' && payload.exp === undefined) {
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
  }

  if (alg === 'HS256' && parts[2]) {
    const signingInput = `${parts[0]}.${parts[1]}`;
    for (const candidate of WEAK_JWT_SECRETS) {
      const expected = crypto
        .createHmac('sha256', candidate)
        .update(signingInput)
        .digest('base64url');
      if (expected === parts[2]) {
        findings.push(
          createFinding({
            id: 'JWT-WEAK-HMAC-SECRET',
            category: 'Authentication & Tokens',
            title: 'JWT Signed With Weak Predictable Secret',
            severity: 'CRITICAL',
            description: `Observed HS256 JWT signature verified with weak common secret ("${candidate.slice(0, 2)}****").`,
            evidence: `Algorithm: HS256 | Location: ${location}`,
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
 * Runs safe active AppSec checks: Open Redirect probing, GraphQL introspection, and JWT audit.
 * @param {string} baseUrl
 * @param {{ timeoutMs?: number, sampleBody?: string, setCookieHeaders?: string[] }} [options]
 */
export async function probeAppSec(baseUrl, options = {}) {
  const timeoutMs = options.timeoutMs || 3500;
  const cleanBase = baseUrl.replace(/\/+$/, '');
  const findings = [];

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
        if (locUrl && locUrl.hostname === 'evil.aegisprobe.invalid') {
          openRedirectFound = probeUrl;
          findings.push(
            createFinding({
              id: 'APPSEC-OPEN-REDIRECT',
              category: 'Access Control',
              title: 'Unvalidated Open Redirect Vulnerability',
              severity: 'HIGH',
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

  // 2. GraphQL Introspection Probe
  let graphqlIntrospection = false;
  for (const gqlPath of GRAPHQL_ENDPOINTS) {
    const gqlUrl = `${cleanBase}${gqlPath}`;
    try {
      const gqlRes = await sendPostJson(
        gqlUrl,
        { query: '{ __schema { types { name } } }' },
        timeoutMs,
      );
      if (gqlRes.statusCode === 200 && gqlRes.body.includes('__schema') && gqlRes.body.includes('"types"')) {
        graphqlIntrospection = true;
        findings.push(
          createFinding({
            id: 'APPSEC-GRAPHQL-INTROSPECTION',
            category: 'API Security',
            title: 'GraphQL Introspection Enabled in Endpoint',
            severity: 'MEDIUM',
            description: `GraphQL endpoint at ${gqlUrl} exposes full schema introspection (__schema).`,
            evidence: `POST ${gqlUrl} -> HTTP 200 (returned __schema types)`,
            remediation: 'Disable GraphQL introspection in production environments.',
            cwe: 'CWE-200',
            owasp: 'A05:2021 Security Misconfiguration',
            location: gqlUrl,
          }),
        );
        break;
      }
    } catch {
      // non-fatal probe error
    }
  }

  // 3. JWT Inspection across body, cookies, and optional /api/session endpoint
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
    findings.push(...inspectJwtToken(tok, src));
  }

  return {
    openRedirectFound,
    graphqlIntrospection,
    jwtInspectedCount,
    findings,
  };
}
