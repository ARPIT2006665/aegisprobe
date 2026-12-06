/**
 * Safely quotes a value for POSIX single-quoted shell execution inside PoC snippets.
 * @param {string} val
 */
export function shellQuote(val) {
  return `'${String(val ?? '').replace(/'/g, "'\\''")}'`;
}

function isHttpUrl(loc) {
  return /^https?:\/\//i.test(String(loc || '').trim());
}

function extractUrlFromLocation(location) {
  const str = String(location || '').trim();
  const match = str.match(/https?:\/\/[^\s)]+/i);
  if (!match) return '';
  const candidate = match[0];
  try {
    const parsed = new URL(candidate);
    if (parsed.pathname && parsed.pathname !== '/' && /:\d+$/.test(parsed.pathname)) {
      return candidate.replace(/:\d+$/, '');
    }
  } catch {
    // keep raw match
  }
  return candidate;
}

/**
 * Builds default impact, numbered reproduction steps, and non-destructive verification PoC metadata
 * for findings that do not explicitly supply them.
 * @param {object} finding
 */
export function enrichFindingReportFields(finding) {
  const id = String(finding.id || '');
  const url = extractUrlFromLocation(finding.location);
  const hasExplicitPoc = Boolean(finding.poc);
  const hasExplicitSteps = Array.isArray(finding.stepsToReproduce) && finding.stepsToReproduce.length > 0;
  const hasExplicitImpact = Boolean(finding.impact);

  let impact = finding.impact || '';
  let stepsToReproduce = hasExplicitSteps ? finding.stepsToReproduce : [];
  let poc = finding.poc || null;

  if (!hasExplicitImpact) {
    if (id.startsWith('CORS-')) {
      impact = 'Untrusted third-party websites can read authenticated cross-origin responses in a victim browser session.';
    } else if (id.startsWith('JWT-')) {
      impact = 'Attackers may forge or extend session tokens to impersonate arbitrary users or escalate privileges.';
    } else if (id.startsWith('EXPOSED-')) {
      impact = 'Public exposure of configuration, source metadata, or secrets enables credential theft and lateral compromise.';
    } else if (id.startsWith('SEC-')) {
      impact = 'Exposed plaintext credentials allow unauthorized API, cloud, or database access.';
    } else if (id.startsWith('APPSEC-OPEN-REDIRECT')) {
      impact = 'Attackers can craft trusted-domain phishing links redirecting victims to malicious sites.';
    } else if (id.startsWith('APPSEC-GRAPHQL')) {
      impact = 'Full GraphQL schema disclosure maps sensitive mutations and internal data types for targeted abuse.';
    } else if (id.startsWith('APPSEC-HOST-HEADER') || id.startsWith('CACHE-')) {
      impact = 'Reflected override headers can enable cache poisoning, password-reset poisoning, or origin spoofing.';
    } else if (id.startsWith('SAST-') || id.startsWith('CICD-')) {
      impact = 'Vulnerable source or CI/CD workflow patterns can allow code execution, data exposure, or supply-chain compromise.';
    } else if (id.startsWith('DEP-')) {
      impact = 'Dependency misconfigurations or unverified packages expose builds to supply-chain hijacking or known CVEs.';
    } else if (id.startsWith('SIEM-')) {
      impact = 'Log telemetry indicates active exploitation attempts or automated reconnaissance targeting application assets.';
    } else if (id.startsWith('DNS-')) {
      impact = 'Missing or misconfigured DNS records enable domain email spoofing, unauthorized cert issuance, or subdomain takeover.';
    } else if (id.startsWith('TLS-')) {
      impact = 'Weak or untrusted TLS settings expose traffic to interception, downgrade attacks, or browser trust errors.';
    } else if (id.startsWith('HDR-') || id.startsWith('COOKIE-')) {
      impact = 'Missing defense-in-depth HTTP/session controls increase XSS, clickjacking, and session hijacking exposure.';
    }
  }

  if (!hasExplicitPoc && isHttpUrl(url)) {
    if (id === 'CORS-ARBITRARY-ORIGIN-CREDS' || id === 'CORS-ARBITRARY-ORIGIN') {
      poc = {
        curl: `curl -i -sS -H 'Origin: https://evil.aegisprobe.invalid' ${shellQuote(url)}`,
      };
    } else if (id === 'CORS-NULL-ORIGIN-CREDS' || id === 'CORS-NULL-ORIGIN') {
      poc = {
        curl: `curl -i -sS -H 'Origin: null' ${shellQuote(url)}`,
      };
    } else if (id === 'HTTP-TRACE-ENABLED') {
      poc = {
        curl: `curl -i -sS -X TRACE ${shellQuote(url)}`,
      };
    } else if (id === 'APPSEC-GRAPHQL-INTROSPECTION') {
      poc = {
        curl: `curl -i -sS -X POST -H 'Content-Type: application/json' -d '{"query":"{ __schema { types { name } } }"}' ${shellQuote(url)}`,
      };
    } else if (id === 'APPSEC-OPEN-REDIRECT') {
      poc = {
        curl: `curl -i -sS --max-redirs 0 ${shellQuote(url)}`,
      };
    } else if (id === 'CACHE-UNKEYED-HEADER-REFLECTION' || id === 'APPSEC-HOST-HEADER-REFLECTION') {
      poc = {
        curl: `curl -i -sS -H 'X-Forwarded-Host: canary.aegisprobe.invalid' ${shellQuote(url)}`,
      };
    } else if (id.startsWith('EXPOSED-')) {
      poc = {
        curl: `curl -i -sS ${shellQuote(url)}`,
      };
    } else if (id.startsWith('HDR-') || id.startsWith('COOKIE-') || id.startsWith('HTTP-')) {
      poc = {
        curl: `curl -i -sS -D - -o /dev/null ${shellQuote(url)}`,
      };
    } else {
      poc = {
        curl: `curl -i -sS ${shellQuote(url)}`,
      };
    }
  }

  if (!hasExplicitSteps) {
    if (poc?.curl) {
      stepsToReproduce = [
        `Send a non-destructive verification request against ${url || finding.location}:`,
        `Run: \`${poc.curl}\``,
        `Observe the confirmed condition (${finding.evidence || finding.title}).`,
      ];
    } else if (finding.location) {
      stepsToReproduce = [
        `Inspect target/artifact at \`${finding.location}\`.`,
        `Verify the observed indicator: ${finding.evidence || finding.description}`,
      ];
    }
  }

  let fixSnippet = finding.fixSnippet || '';
  if (!fixSnippet) {
    if (id.startsWith('CORS-')) {
      fixSnippet = "app.use(cors({ origin: (o, cb) => cb(null, ['https://app.example.com'].includes(o)), credentials: true }));";
    } else if (id.startsWith('HDR-MISSING-CSP') || id.startsWith('HDR-WEAK-CSP') || id.startsWith('HDR-CSP-')) {
      fixSnippet = `add_header Content-Security-Policy "default-src 'self'; object-src 'none'; base-uri 'self'; frame-ancestors 'none'" always;`;
    } else if (id.startsWith('COOKIE-')) {
      fixSnippet = "res.cookie('session', token, { httpOnly: true, secure: true, sameSite: 'strict' });";
    } else if (id === 'APPSEC-MISSING-CSRF-TOKEN') {
      fixSnippet = '<input type="hidden" name="_csrf" value="{{csrfToken}}" />';
    } else if (id.includes('CMD-INJECTION')) {
      fixSnippet = "execFile('fixed-tool', [validatedArg], { shell: false });";
    } else if (id.includes('SQLI')) {
      fixSnippet = "await db.query('SELECT id, name FROM records WHERE id = $1', [validatedId]);";
    } else if (id.startsWith('CICD-GHA-')) {
      fixSnippet = 'on:\n  pull_request:\npermissions:\n  contents: read';
    } else if (id === 'IAC-TF-PUBLIC-S3') {
      fixSnippet = 'block_public_acls = true\nblock_public_policy = true\nrestrict_public_buckets = true';
    } else if (id === 'IAC-DOCKER-ROOT-USER' || id === 'IAC-DOCKER-MISSING-USER') {
      fixSnippet = 'RUN chown -R appuser:appuser /app\nUSER appuser';
    }
  }

  return {
    impact,
    stepsToReproduce,
    poc,
    fixSnippet,
  };
}
