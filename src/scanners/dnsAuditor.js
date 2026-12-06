import dns from 'node:dns/promises';
import net from 'node:net';
import { createFinding } from '../core/scoring.js';
import { fetchCtSubdomains } from '../core/threatIntel.js';
import { sendHttpRequest } from './httpAuditor.js';

const DANGLING_CNAME_PROVIDERS = [
  'herokuapp.com',
  'herokudns.com',
  'github.io',
  'azurewebsites.net',
  'azureedge.net',
  'trafficmanager.net',
  'blob.core.windows.net',
  'cloudapp.net',
  's3.amazonaws.com',
  's3-website',
  'cloudfront.net',
  'fastly.net',
  'myshopify.com',
  'shops.myshopify.com',
  'netlify.app',
  'vercel.app',
  'vercel-dns.com',
  'surge.sh',
  'bitbucket.io',
  'ghost.io',
  'zendesk.com',
  'helpscoutdocs.com',
  'statuspage.io',
  'readthedocs.io',
  'webflow.io',
  'pantheonsite.io',
  'unbouncepages.com',
];

const TAKEOVER_HTTP_FINGERPRINTS = [
  { provider: 'AWS S3', regex: /NoSuchBucket|The specified bucket does not exist/i },
  { provider: 'Heroku', regex: /No such app|herokucdn\.com\/error-pages\/no-such-app\.html/i },
  { provider: 'GitHub Pages', regex: /There isn't a GitHub Pages site here\./i },
  { provider: 'Shopify', regex: /Sorry, this shop is currently unavailable\./i },
  { provider: 'Fastly', regex: /Fastly error: unknown domain:/i },
  { provider: 'Azure', regex: /404 Web Site not found/i },
  { provider: 'Pantheon', regex: /404 error unknown site!|The gods are wise, but do not know of the site which you seek/i },
  { provider: 'Surge.sh', regex: /project not found/i },
  { provider: 'Ghost', regex: /The thing you were looking for is no longer here, or never was/i },
  { provider: 'Zendesk', regex: /Help Center Closed|Oops, this help center no longer exists/i },
  { provider: 'ReadTheDocs', regex: /unknown to Read the Docs/i },
  { provider: 'Bitbucket', regex: /Repository not found/i },
  { provider: 'Vercel', regex: /DEPLOYMENT_NOT_FOUND|The deployment could not be found/i },
];

function createDefaultResolver(timeoutMs) {
  const resolver = new dns.Resolver();
  const safeTimeout = Math.max(1000, Math.min(timeoutMs || 3500, 8000));
  if (typeof resolver.setServers === 'function') {
    // Keep system resolvers; wrap lookup calls cleanly
  }
  return {
    resolveTxt: (name) => withTimeout(resolver.resolveTxt(name), safeTimeout),
    resolveMx: (name) => withTimeout(resolver.resolveMx(name), safeTimeout),
    resolveCname: (name) => withTimeout(resolver.resolveCname(name), safeTimeout),
    resolveCaa: (name) => withTimeout(resolver.resolveCaa(name), safeTimeout),
    resolve4: (name) => withTimeout(resolver.resolve4(name), safeTimeout),
  };
}

function withTimeout(promise, ms) {
  return Promise.race([
    promise,
    new Promise((_, reject) => setTimeout(() => reject(new Error('DNS_TIMEOUT')), ms)),
  ]);
}

async function safeDns(fn) {
  try {
    return { ok: true, data: await fn() };
  } catch (err) {
    return { ok: false, code: err.code || err.message || 'DNS_ERROR', data: null };
  }
}

function getRootDomainHint(hostname) {
  const parts = String(hostname || '').toLowerCase().split('.').filter(Boolean);
  if (parts.length <= 2) return hostname;
  // Common 2-label public-suffix handling (co.uk, org.uk, com.au, co.jp, com.br, etc.)
  const secondLast = parts[parts.length - 2];
  if (parts.length >= 3 && ['co', 'com', 'org', 'net', 'gov', 'edu', 'ac', 'ne', 'or'].includes(secondLast) && parts[parts.length - 1].length === 2) {
    return parts.slice(-3).join('.');
  }
  return parts.slice(-2).join('.');
}

/**
 * Audits DNS security posture: SPF, DMARC, CAA, MX, and dangling CNAME takeover risks.
 * Skips gracefully on raw IP addresses and localhost.
 * @param {string} hostname
 * @param {{ timeoutMs?: number, isLocalhost?: boolean, resolver?: object }} [options]
 */
export async function auditDns(hostname, options = {}) {
  const cleanHost = String(hostname || '').trim().toLowerCase();
  if (!cleanHost || net.isIP(cleanHost) !== 0 || options.isLocalhost || cleanHost === 'localhost' || cleanHost.endsWith('.localhost')) {
    return {
      skipped: true,
      reason: 'DNS posture checks apply to public domain names (skipped for IP/localhost).',
      spf: null,
      dmarc: null,
      caa: [],
      mx: [],
      cname: [],
      ctSubdomains: [],
      findings: [],
    };
  }

  const resolver = options.resolver || createDefaultResolver(options.timeoutMs || 3500);
  const rootDomain = getRootDomainHint(cleanHost);
  const findings = [];

  // 1. TXT / SPF Check
  const txtRes = await safeDns(() => resolver.resolveTxt(rootDomain));
  const txtRecords = txtRes.ok ? txtRes.data.map((chunks) => chunks.join('')) : [];
  const spfRecords = txtRecords.filter((t) => /^v=spf1\b/i.test(t.trim()));
  const spf = spfRecords[0] || null;

  if (txtRes.ok || txtRes.code === 'ENODATA' || txtRes.code === 'ENOTFOUND') {
    if (spfRecords.length === 0) {
      findings.push(
        createFinding({
          id: 'DNS-MISSING-SPF',
          category: 'DNS & Email Security',
          title: 'Missing SPF Record (Email Spoofing Risk)',
          severity: 'MEDIUM',
          description: `Domain "${rootDomain}" has no TXT SPF record defining authorized mail senders.`,
          evidence: `TXT lookup on ${rootDomain}: no v=spf1 record`,
          remediation: 'Publish an SPF TXT record ending in "-all" or "~all" (e.g., "v=spf1 include:_spf.provider.com -all").',
          cwe: 'CWE-290',
          owasp: 'A05:2021 Security Misconfiguration',
          location: rootDomain,
        }),
      );
    } else if (spfRecords.length > 1) {
      findings.push(
        createFinding({
          id: 'DNS-MULTIPLE-SPF',
          category: 'DNS & Email Security',
          title: 'Multiple SPF Records Published (RFC 7208 PermError)',
          severity: 'MEDIUM',
          description: `Domain "${rootDomain}" publishes ${spfRecords.length} SPF records; receivers treat multiple SPF records as invalid.`,
          evidence: spfRecords.join(' | '),
          remediation: 'Merge all authorized mail mechanisms into a single v=spf1 TXT record.',
          cwe: 'CWE-290',
          owasp: 'A05:2021 Security Misconfiguration',
          location: rootDomain,
        }),
      );
    } else if (/\+all\b/i.test(spf)) {
      findings.push(
        createFinding({
          id: 'DNS-SPF-PLUS-ALL',
          category: 'DNS & Email Security',
          title: 'Permissive SPF "+all" Allows Any Host to Spoof Domain',
          severity: 'HIGH',
          description: `SPF record on "${rootDomain}" ends with "+all", authorizing any IP on the internet to send mail as your domain.`,
          evidence: spf,
          remediation: 'Replace "+all" with "-all" (hard fail) or "~all" (soft fail).',
          cwe: 'CWE-290',
          owasp: 'A05:2021 Security Misconfiguration',
          location: rootDomain,
        }),
      );
    } else if (/\?all\b/i.test(spf)) {
      findings.push(
        createFinding({
          id: 'DNS-SPF-NEUTRAL-ALL',
          category: 'DNS & Email Security',
          title: 'Weak Neutral SPF Policy ("?all")',
          severity: 'LOW',
          description: `SPF record on "${rootDomain}" uses neutral "?all", offering minimal spoofing protection.`,
          evidence: spf,
          remediation: 'Tighten SPF qualifier from "?all" to "~all" or "-all".',
          cwe: 'CWE-290',
          location: rootDomain,
        }),
      );
    }
  }

  // 2. DMARC Check
  const dmarcHost = `_dmarc.${rootDomain}`;
  const dmarcRes = await safeDns(() => resolver.resolveTxt(dmarcHost));
  const dmarcRecords = dmarcRes.ok ? dmarcRes.data.map((chunks) => chunks.join('')) : [];
  const dmarc = dmarcRecords.find((t) => /^v=DMARC1\b/i.test(t.trim())) || null;

  if (dmarcRes.ok || dmarcRes.code === 'ENODATA' || dmarcRes.code === 'ENOTFOUND') {
    if (!dmarc) {
      findings.push(
        createFinding({
          id: 'DNS-MISSING-DMARC',
          category: 'DNS & Email Security',
          title: 'Missing DMARC Policy Record',
          severity: 'MEDIUM',
          description: `No DMARC TXT record found at "${dmarcHost}". Receivers cannot enforce alignment or reject spoofed emails.`,
          evidence: `TXT lookup on ${dmarcHost}: not found`,
          remediation: 'Publish a DMARC record (e.g., "v=DMARC1; p=quarantine; rua=mailto:dmarc@yourdomain.com").',
          cwe: 'CWE-290',
          owasp: 'A05:2021 Security Misconfiguration',
          location: dmarcHost,
        }),
      );
    } else if (/;\s*p\s*=\s*none\b|\bp\s*=\s*none\b/i.test(dmarc)) {
      findings.push(
        createFinding({
          id: 'DNS-DMARC-POLICY-NONE',
          category: 'DNS & Email Security',
          title: 'DMARC Policy Set to Monitoring-Only (p=none)',
          severity: 'LOW',
          description: `DMARC at "${dmarcHost}" uses p=none, so spoofed messages are logged rather than quarantined or rejected.`,
          evidence: dmarc,
          remediation: 'After reviewing DMARC reports, upgrade policy from p=none to p=quarantine or p=reject.',
          cwe: 'CWE-290',
          location: dmarcHost,
        }),
      );
    }
  }

  // 3. CAA Check
  const caaRes = await safeDns(() => resolver.resolveCaa(rootDomain));
  const caaRecords = caaRes.ok ? caaRes.data : [];
  if ((caaRes.ok || caaRes.code === 'ENODATA' || caaRes.code === 'ENOTFOUND') && caaRecords.length === 0) {
    findings.push(
      createFinding({
        id: 'DNS-MISSING-CAA',
        category: 'DNS & Email Security',
        title: 'Missing CAA Record (Unrestricted Certificate Issuance)',
        severity: 'LOW',
        description: `No CAA DNS record found on "${rootDomain}", meaning any public CA can issue TLS certificates for your domain.`,
        evidence: `CAA lookup on ${rootDomain}: 0 records`,
        remediation: 'Add a CAA record restricting issuance to your chosen CA (e.g., 0 issue "letsencrypt.org").',
        cwe: 'CWE-295',
        owasp: 'A05:2021 Security Misconfiguration',
        location: rootDomain,
      }),
    );
  }

  // 4. MX Records (informational)
  const mxRes = await safeDns(() => resolver.resolveMx(rootDomain));
  const mxRecords = mxRes.ok ? mxRes.data.sort((a, b) => a.priority - b.priority) : [];

  // 5. Recursive CNAME Chain & Subdomain Takeover Verification on cleanHost
  const cnameChain = [];
  let cursorHost = cleanHost;
  for (let hop = 0; hop < 5; hop++) {
    const cnameRes = await safeDns(() => resolver.resolveCname(cursorHost));
    if (!cnameRes.ok || !Array.isArray(cnameRes.data) || cnameRes.data.length === 0) break;
    const nextTarget = String(cnameRes.data[0]).replace(/\.$/, '');
    if (cnameChain.includes(nextTarget)) break;
    cnameChain.push(nextTarget);
    cursorHost = nextTarget;
  }

  for (const target of cnameChain) {
    const lowerTarget = target.toLowerCase();
    const isKnownSaas = DANGLING_CNAME_PROVIDERS.some((p) => lowerTarget.includes(p));
    const resolveTarget = await safeDns(() => resolver.resolve4(target));
    if (!resolveTarget.ok && (resolveTarget.code === 'ENOTFOUND' || resolveTarget.code === 'ENODATA')) {
      findings.push(
        createFinding({
          id: 'DNS-DANGLING-CNAME',
          category: 'DNS & Email Security',
          title: isKnownSaas
            ? 'Potential Subdomain Takeover (Dangling SaaS CNAME)'
            : 'Dangling Unresolvable CNAME Record',
          severity: isKnownSaas ? 'HIGH' : 'MEDIUM',
          description: `"${cleanHost}" points via CNAME chain (${cnameChain.join(' -> ')}) to "${target}", which does not resolve (${resolveTarget.code}).`,
          evidence: `${cleanHost} CNAME -> ${cnameChain.join(' -> ')} (${resolveTarget.code})`,
          remediation: 'Remove the stale CNAME record or reclaim the target resource immediately.',
          cwe: 'CWE-350',
          owasp: 'A05:2021 Security Misconfiguration',
          location: cleanHost,
        }),
      );
      break;
    }

    // Even when CNAME resolves to a shared SaaS IP, verify HTTP response for unclaimed service fingerprints
    if (isKnownSaas && options.checkTakeoverHttp !== false) {
      const fetcher = options.httpFetcher || ((u) => sendHttpRequest(u, { timeoutMs: 3000 }));
      try {
        const res = await fetcher(`https://${cleanHost}`).catch(() => fetcher(`http://${cleanHost}`));
        const fp =
          res && res.statusCode >= 400 && res.body
            ? TAKEOVER_HTTP_FINGERPRINTS.find((item) => item.regex.test(res.body))
            : null;
        if (fp) {
          findings.push(
            createFinding({
              id: 'DNS-SUBDOMAIN-TAKEOVER',
              category: 'DNS & Email Security',
              title: `Confirmed Subdomain Takeover Fingerprint (${fp.provider})`,
              severity: 'HIGH',
              confidence: 'CONFIRMED',
              verified: true,
              description: `"${cleanHost}" CNAME points to "${target}" and returned HTTP ${res.statusCode} matching unclaimed ${fp.provider} error page.`,
              evidence: `${cleanHost} -> ${target} | HTTP ${res.statusCode} | Fingerprint: ${fp.provider}`,
              remediation: `Deprovision the CNAME record for "${cleanHost}" or re-claim the ${fp.provider} resource immediately.`,
              cwe: 'CWE-350',
              owasp: 'A05:2021 Security Misconfiguration',
              location: cleanHost,
            }),
          );
          break;
        }
      } catch {
        // non-fatal takeover check
      }
    }
  }

  // 6. Optional Passive Certificate Transparency Subdomain Discovery (crt.sh)
  let ctSubdomains = [];
  if (options.enableCt || options.ctFetcher) {
    try {
      const ctRes = await fetchCtSubdomains(rootDomain, {
        timeoutMs: options.timeoutMs || 5000,
        ctFetcher: options.ctFetcher,
      });
      ctSubdomains = ctRes.subdomains;
      if (ctSubdomains.length > 0) {
        findings.push(
          createFinding({
            id: 'DNS-CT-SUBDOMAINS',
            category: 'DNS & Email Security',
            title: `Passive CT Logs Expose ${ctSubdomains.length} Subdomain(s) for ${rootDomain}`,
            severity: 'INFO',
            description: 'Certificate Transparency logs list historically issued TLS certificates/subdomains for this domain.',
            evidence: `Subdomains: ${ctSubdomains.slice(0, 8).join(', ')}${ctSubdomains.length > 8 ? ` (+${ctSubdomains.length - 8} more)` : ''}`,
            remediation: 'Audit all CT-discovered subdomains for forgotten hosts or dangling CNAME records.',
            cwe: 'CWE-200',
            location: rootDomain,
          }),
        );
      }
    } catch {
      // non-fatal CT lookup
    }
  }

  return {
    skipped: false,
    domain: rootDomain,
    queriedHost: cleanHost,
    spf,
    dmarc,
    caa: caaRecords,
    mx: mxRecords,
    cname: cnameChain,
    ctSubdomains,
    findings,
  };
}
