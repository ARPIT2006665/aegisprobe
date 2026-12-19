/**
 * Classifies AegisProbe security findings using Bugcrowd VRT & HackerOne Triage value rules,
 * distinguishing Paid Bug Bounty Leads from Out-of-Scope / Commonly Informative scanner noise.
 */

const BOUNTY_RULES = [
  {
    match: /^CORS-ARBITRARY-ORIGIN-CREDS$/,
    signal: 'PAYOUT_CANDIDATE',
    vrt: 'Cross-Origin Resource Sharing (CORS) > Arbitrary Origin Trusted With Credentials',
    dupeRisk: 'LOW',
    hint: 'Demonstrate reading an authenticated endpoint containing user PII/tokens from an attacker origin to prove real impact.',
  },
  {
    match: /^CORS-ARBITRARY-ORIGIN$|^CORS-REGEX-BYPASS$|^CORS-NULL-ORIGIN-CREDS$/,
    signal: 'PAYOUT_CANDIDATE',
    vrt: 'Cross-Origin Resource Sharing (CORS) > Permissive Origin Reflection',
    dupeRisk: 'LOW',
    hint: 'Verify whether sensitive authenticated or internal JSON data is readable via CORS without custom auth headers.',
  },
  {
    match: /^JWT-ALG-NONE$|^JWT-WEAK-HMAC-SECRET$|^JWT-EMBEDDED-JWK$|^JWT-EXTERNAL-JKU$|^JWT-EXTERNAL-X5U$|^JWT-SUSPICIOUS-KID$|^JWKS-PRIVATE-KEY-LEAK$/,
    signal: 'PAYOUT_CANDIDATE',
    vrt: 'Broken Authentication and Session Management > JWT Misconfiguration',
    dupeRisk: 'LOW',
    hint: 'Show a forged non-admin->admin or cross-account request accepted by an API endpoint for full P1/P2 impact.',
  },
  {
    match: /^DNS-SUBDOMAIN-TAKEOVER$|^DNS-DANGLING-CNAME$/,
    signal: 'PAYOUT_CANDIDATE',
    vrt: 'Server Security Misconfiguration > Subdomain Takeover',
    dupeRisk: 'MEDIUM',
    hint: 'Confirm takeover claimability harmlessly without serving malicious content; verify program subdomain takeover scope first.',
  },
  {
    match: /^APPSEC-IDOR-AUTH-BYPASS$|^RULE-HEADER-ACL-BYPASS$/,
    signal: 'PAYOUT_CANDIDATE',
    vrt: 'Broken Access Control > Insecure Direct Object Reference (IDOR / BOLA)',
    dupeRisk: 'LOW',
    hint: 'Document User-A accessing User-B sensitive data or protected admin actions with clean side-by-side HTTP PoCs.',
  },
  {
    match: /^APPSEC-RACE-CONDITION$/,
    signal: 'PAYOUT_CANDIDATE',
    vrt: 'Application-Level DoS / Business Logic > Race Condition',
    dupeRisk: 'LOW',
    hint: 'Show multiple concurrent state changes (e.g., coupon/vote/transfer) succeeding beyond single-use limits on a test account.',
  },
  {
    match: /^APPSEC-PROTOTYPE-POLLUTION/,
    signal: 'PAYOUT_CANDIDATE',
    vrt: 'Server-Side Injection > Prototype Pollution',
    dupeRisk: 'LOW',
    hint: 'Trace polluted property behavior to observable logic impact or RCE/XSS gadget before submitting.',
  },
  {
    match: /^DEP-CONFUSION-|^DEP-PY-EXTRA-INDEX-URL$/,
    signal: 'PAYOUT_CANDIDATE',
    vrt: 'Supply Chain > Dependency Confusion',
    dupeRisk: 'LOW',
    hint: 'NEVER publish malicious packages — prove unclaimed namespace + internal reference strictly via HTTP 404 evidence.',
  },
  {
    match: /^APPSEC-SQL-ERROR-LEAK$|^APPSEC-SSTI-PROBE$|^APPSEC-PATH-TRAVERSAL$|^APPSEC-SSRF-SIGNAL$/,
    signal: 'PAYOUT_CANDIDATE',
    vrt: 'Server-Side Injection / SSRF / File Inclusion',
    dupeRisk: 'LOW',
    hint: 'Provide a minimal non-destructive proof (e.g., harmless math evaluation, DNS canary, or version query) adhering to program rules.',
  },
  {
    match: /^APPSEC-REFLECTED-XSS$|^APPSEC-CRLF-INJECTION$/,
    signal: 'PAYOUT_CANDIDATE',
    vrt: 'Cross-Site Scripting (XSS) / Response Splitting',
    dupeRisk: 'MEDIUM',
    hint: 'Demonstrate JavaScript execution in the target origin (e.g., document.domain) or cookie/DOM impact beyond plain reflection.',
  },
  {
    match: /^EXPOSED-ENV|^EXPOSED-GIT-|^EXPOSED-SPRING-ACTUATOR|^EXPOSED-TERRAFORM|^EXPOSED-BACKUP-SQL|^EXPOSED-DUMP-SQL|^EXPOSED-NPMRC|^EXPOSED-HTPASSWD|^EXPOSED-AWS-CREDENTIALS|^EXPOSED-WP-CONFIG-BACKUP|^EXPOSED-JAVA-WEBXML|^EXPOSED-ASPNET-ELMAH|^SEC-/,
    signal: 'PAYOUT_CANDIDATE',
    vrt: 'Sensitive Data Exposure > Exposed Credentials / Configuration / Source',
    dupeRisk: 'MEDIUM',
    hint: 'Validate harmlessly that exposed keys/config provide access beyond public info; redact secrets partially in screenshots.',
  },
  {
    match: /^APPSEC-OPEN-REDIRECT$/,
    signal: 'PAYOUT_CANDIDATE',
    vrt: 'Unvalidated Redirects and Forwards > Open Redirect',
    dupeRisk: 'HIGH',
    hint: 'Chain with OAuth redirect_uri or SSRF whenever possible — standalone open redirects are excluded on some H1 programs.',
  },
  {
    match: /^CACHE-UNKEYED-HEADER-REFLECTION$|^APPSEC-HOST-HEADER-REFLECTION$/,
    signal: 'CHAIN_FOR_IMPACT',
    vrt: 'Server Security Misconfiguration > Web Cache / Host Header Poisoning',
    dupeRisk: 'LOW',
    hint: 'Confirm cache HIT (`X-Cache: hit`) with poisoned output affecting another session or password-reset link before reporting.',
  },
  {
    match: /^HTTP-CLIENT-UNSAFE-POSTMESSAGE$/,
    signal: 'CHAIN_FOR_IMPACT',
    vrt: 'Client-Side Issues > Cross-Origin Window postMessage Without Origin Check',
    dupeRisk: 'LOW',
    hint: 'Write a clean HTML PoC demonstrating token theft or DOM XSS triggered through an unchecked postMessage handler.',
  },
  {
    match: /^APPSEC-MISSING-CSRF-TOKEN$|^APPSEC-GRAPHQL-|^EXPOSED-SOURCEMAP$|^EXPOSED-SWAGGER|^EXPOSED-OPENAPI|^RULE-/,
    signal: 'CHAIN_FOR_IMPACT',
    vrt: 'Security Misconfiguration / Access Control > Chainable Attack Surface Lead',
    dupeRisk: 'LOW',
    hint: 'Use discovered schemas, source maps, or state-changing endpoints to find higher-severity auth/logic/injection flaws.',
  },
  {
    match: /^HDR-|^DNS-MISSING-|^DNS-SPF-|^DNS-DMARC-|^PORT-|^INFO-|^TLS-CERT-EXPIRED|^TLS-SELF-SIGNED|^HTTP-CLIENT-|^HTTP-MISSING-SRI$/,
    signal: 'NOISE_OOS',
    vrt: 'Best Practices / Hardening (Typically Out-of-Scope / Informative on Bounty Programs)',
    dupeRisk: 'HIGH',
    hint: 'Do NOT submit standalone missing headers, SPF/DMARC, or banners to Bugcrowd/HackerOne unless explicitly in scope.',
  },
];

/**
 * Computes Bug Bounty classification metadata (`signal`, `vrt`, `dupeRisk`, `hint`) for a finding.
 * @param {object} finding
 */
export function classifyFindingBounty(finding) {
  const id = String(finding?.id || '');
  for (const rule of BOUNTY_RULES) {
    if (rule.match.test(id)) {
      return {
        signal: rule.signal,
        vrt: rule.vrt,
        dupeRisk: rule.dupeRisk,
        hint: rule.hint,
      };
    }
  }

  const sev = String(finding?.severity || 'INFO').toUpperCase();
  if (sev === 'CRITICAL' || sev === 'HIGH') {
    return {
      signal: 'PAYOUT_CANDIDATE',
      vrt: finding?.category || 'Application Security Finding',
      dupeRisk: 'MEDIUM',
      hint: 'Verify concrete cross-user, data-exposure, or privilege-escalation impact manually before submitting.',
    };
  }
  if (sev === 'MEDIUM') {
    return {
      signal: 'CHAIN_FOR_IMPACT',
      vrt: finding?.category || 'Security Misconfiguration',
      dupeRisk: 'MEDIUM',
      hint: 'Check program scope rules and chain with another endpoint for stronger business impact.',
    };
  }
  return {
    signal: 'NOISE_OOS',
    vrt: 'Informational / Best Practice',
    dupeRisk: 'HIGH',
    hint: 'Useful for internal defense/dev hardening, usually marked Informative on paid bug bounty programs.',
  };
}

/**
 * Summarizes Bug Bounty triage potential across a findings array.
 * @param {object[]} findings
 */
export function summarizeBountyPotential(findings) {
  let payoutLeads = 0;
  let chainable = 0;
  let noiseOos = 0;

  for (const f of findings || []) {
    const b = f.bounty || classifyFindingBounty(f);
    if (b.signal === 'PAYOUT_CANDIDATE') payoutLeads += 1;
    else if (b.signal === 'CHAIN_FOR_IMPACT') chainable += 1;
    else noiseOos += 1;
  }

  return { payoutLeads, chainable, noiseOos };
}
