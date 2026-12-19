import { calculateSecurityScore, SEVERITY_ORDER } from './scoring.js';

/**
 * Breach Path Engine
 * ------------------
 * Individual scanners report isolated weaknesses. Real attackers chain them. This module correlates
 * findings from every AegisProbe scanner into multi-step attack paths (each step mapped to MITRE ATT&CK),
 * then derives a "Fix-First" plan: the smallest set of remediations that breaks the most paths and
 * recovers the most posture score.
 *
 * A path only fires when EVERY required step has at least one matching finding. Each step lists the
 * rule-ID patterns that satisfy it, so the logic stays transparent and auditable.
 */

const p = (...patterns) => patterns.map((x) => (x instanceof RegExp ? x : new RegExp(`^${x}`)));

export const ATTACK_PATH_RULES = [
  {
    id: 'AP-CLOUD-TAKEOVER-LEAKED-CONFIG',
    breakStep: 0,
    breakAdvice: 'Stop serving the artifact, then rotate every credential it contained (assume they are already compromised).',
    title: 'Cloud / Data-Store Takeover via Publicly Served Configuration',
    severity: 'CRITICAL',
    impact:
      'An unauthenticated attacker downloads a configuration artifact, extracts live credentials and uses them directly against cloud, database or source-control APIs.',
    steps: [
      {
        label: 'Configuration or source artifact is publicly downloadable',
        tactic: 'Reconnaissance',
        technique: 'T1594 Search Victim-Owned Websites',
        match: p('EXPOSED-ENV', 'EXPOSED-SPRING-ACTUATOR-ENV', 'EXPOSED-ACTUATOR-HEAPDUMP', 'EXPOSED-TERRAFORM-STATE', 'EXPOSED-GIT-', 'EXPOSED-CONFIG-JSON', 'EXPOSED-DOCKER-COMPOSE', 'EXPOSED-BACKUP-SQL', 'EXPOSED-DUMP-SQL', 'EXPOSED-NPMRC', 'EXPOSED-SOURCEMAP', 'EXPOSED-AWS-CREDENTIALS', 'EXPOSED-WP-CONFIG-BACKUP', 'EXPOSED-JAVA-WEBXML', 'EXPOSED-ASPNET-ELMAH'),
      },
      {
        label: 'Live credential material is present in exposed content',
        tactic: 'Credential Access',
        technique: 'T1552.001 Credentials In Files',
        match: p('SEC-AWS-', 'SEC-GCP-', 'SEC-DB-URI-CREDS', 'SEC-GITHUB-PAT', 'SEC-STRIPE-LIVE-KEY', 'SEC-PRIVATE-KEY', 'SEC-SLACK-', 'SEC-NPM', 'SEC-PYPI-', 'SEC-SENDGRID', 'SEC-GENERIC-CREDENTIAL', 'JWKS-PRIVATE-KEY-LEAK'),
      },
    ],
  },
  {
    id: 'AP-CORS-AUTHENTICATED-DATA-THEFT',
    breakStep: 0,
    breakAdvice: 'Replace origin reflection with an explicit allowlist of trusted origins; SameSite=Lax on session cookies is the backup control.',
    title: 'Cross-Origin Theft of Authenticated User Data (CORS + Cross-Site Cookies)',
    severity: 'CRITICAL',
    impact:
      'A malicious website visited by a logged-in victim issues credentialed requests to the target and reads the responses, exfiltrating account data or CSRF tokens.',
    steps: [
      {
        label: 'Server trusts attacker-controlled origins with credentials',
        tactic: 'Initial Access',
        technique: 'T1189 Drive-by Compromise',
        match: p('CORS-ARBITRARY-ORIGIN-CREDS', 'CORS-NULL-ORIGIN', 'CORS-REGEX-BYPASS', 'CORS-WILDCARD-CREDS'),
      },
      {
        label: 'Session cookie is still sent on cross-site requests (SameSite missing / None)',
        tactic: 'Collection',
        technique: 'T1539 Steal Web Session Cookie',
        match: p('COOKIE-WEAK-SAMESITE-'),
      },
    ],
  },
  {
    id: 'AP-XSS-SESSION-HIJACK',
    breakStep: 1,
    breakAdvice: 'Move session tokens into HttpOnly cookies so injected script cannot read them, then fix the injection sink.',
    title: 'Script Injection to Session Hijack',
    severity: 'HIGH',
    impact:
      'Injected script runs in the application origin and reads the session token directly (non-HttpOnly cookie or Web Storage), giving full account takeover.',
    steps: [
      {
        label: 'Attacker-controlled script can execute in the origin',
        tactic: 'Execution',
        technique: 'T1059.007 JavaScript',
        match: p('APPSEC-REFLECTED-XSS', 'HTTP-CLIENT-DOM-SINK', 'HTTP-CLIENT-UNSAFE-POSTMESSAGE', /^SAST-.*XSS/, 'SAST-PY-TEMPLATE-UNSAFE', 'HDR-CSP-UNSAFE-INLINE'),
      },
      {
        label: 'Session token is readable from JavaScript',
        tactic: 'Credential Access',
        technique: 'T1528 Steal Application Access Token',
        match: p('COOKIE-NO-HTTPONLY-', 'HTTP-CLIENT-TOKEN-STORAGE'),
      },
    ],
  },
  {
    id: 'AP-TOKEN-FORGERY-API-ABUSE',
    breakStep: 0,
    breakAdvice: 'Rotate to a strong signing key (>=256-bit random HMAC secret or RSA-2048+/ES256) and pin the accepted algorithm server-side.',
    title: 'Forged Identity Tokens Against a Mapped API Surface',
    severity: 'CRITICAL',
    impact:
      'The attacker mints valid tokens for arbitrary users and replays them against documented endpoints, impersonating any account at scale.',
    steps: [
      {
        label: 'Token signing can be forged or bypassed',
        tactic: 'Defense Evasion',
        technique: 'T1606.001 Forge Web Credentials: Web Cookies',
        match: p('JWT-ALG-NONE', 'JWT-WEAK-HMAC-SECRET', 'JWT-EMBEDDED-JWK', 'JWT-KID-FILEPATH', 'JWT-SUSPICIOUS-KID', 'JWKS-PRIVATE-KEY-LEAK', 'JWKS-WEAK-RSA-KEY', 'RULE-OIDC-WEAK-SIGNING'),
      },
      {
        label: 'API endpoints are enumerable or object references are unchecked',
        tactic: 'Discovery',
        technique: 'T1087 Account Discovery',
        match: p('APPSEC-IDOR-', 'EXPOSED-OPENAPI', 'EXPOSED-SWAGGER', 'APPSEC-GRAPHQL-INTROSPECTION', 'APPSEC-GRAPHQL-SUGGESTIONS'),
      },
    ],
  },
  {
    id: 'AP-ADMIN-BYPASS-MAPPED',
    breakStep: 0,
    breakAdvice: 'Strip override headers (X-Original-URL / X-Rewrite-URL) at the edge and authorize on the final normalized route.',
    title: 'Restricted Admin Surface Reached via Access-Control Bypass',
    severity: 'HIGH',
    impact:
      'Proxy-level path restrictions are bypassed with override headers, and leaked API documentation or source tells the attacker exactly which privileged actions to call.',
    steps: [
      {
        label: 'Path ACL can be bypassed',
        tactic: 'Privilege Escalation',
        technique: 'T1548 Abuse Elevation Control Mechanism',
        match: p('RULE-HEADER-ACL-BYPASS', 'APPSEC-IDOR-AUTH-BYPASS'),
      },
      {
        label: 'Internal routes are documented publicly',
        tactic: 'Discovery',
        technique: 'T1083 File and Directory Discovery',
        match: p('EXPOSED-OPENAPI', 'EXPOSED-SWAGGER', 'EXPOSED-SOURCEMAP', 'APPSEC-GRAPHQL-INTROSPECTION', 'EXPOSED-GIT-'),
      },
    ],
  },
  {
    id: 'AP-REDIRECT-TOKEN-LEAK',
    breakStep: 0,
    breakAdvice: 'Allow only relative or allowlisted redirect destinations.',
    title: 'Credential Phishing / Token Leakage via Trusted-Domain Redirect',
    severity: 'HIGH',
    impact:
      'Links on the real domain bounce victims to attacker pages; tokens carried in URLs or OAuth flows leak to the attacker through redirects and Referer headers.',
    steps: [
      {
        label: 'Unvalidated redirect on the trusted domain',
        tactic: 'Initial Access',
        technique: 'T1566.002 Spearphishing Link',
        match: p('APPSEC-OPEN-REDIRECT', 'SAST-JS-OPEN-REDIRECT', 'SAST-TAINT-JS-REDIRECT'),
      },
      {
        label: 'Tokens travel in URLs or an OAuth/OIDC flow is present',
        tactic: 'Credential Access',
        technique: 'T1528 Steal Application Access Token',
        match: p('SEC-URL-QUERY-TOKEN', 'RULE-OIDC-', 'JWT-'),
      },
    ],
  },
  {
    id: 'AP-RCE-CONTAINER-ESCAPE',
    breakStep: 1,
    breakAdvice: 'Drop privileged mode, host namespaces and docker.sock mounts so a compromised app stays inside its container; then fix the sink.',
    title: 'Application Code Execution Escalating to Host / Cluster Takeover',
    severity: 'CRITICAL',
    impact:
      'An injection flaw yields code execution inside the container; privileged pods, host namespaces or a mounted Docker socket let the attacker escape to the node and pivot across the cluster.',
    steps: [
      {
        label: 'Code / command execution in the application',
        tactic: 'Execution',
        technique: 'T1059 Command and Scripting Interpreter',
        match: p(/^SAST-.*CMD/, /^SAST-.*CODE-EXEC/, /^SAST-.*DESERIALIZE/, /^SAST-.*SSTI/, 'SAST-TAINT-JS-EXEC'),
      },
      {
        label: 'Workload runs with container-escape privileges',
        tactic: 'Privilege Escalation',
        technique: 'T1611 Escape to Host',
        match: p('IAC-K8S-PRIVILEGED', 'IAC-CONTAINER-DOCKER-SOCK', 'IAC-K8S-HOST-NS', 'IAC-K8S-PRIV-ESCALATION', 'IAC-K8S-RBAC-WILDCARD'),
      },
    ],
  },
  {
    id: 'AP-CICD-SUPPLY-CHAIN',
    breakStep: 0,
    breakAdvice: 'Never check out or execute pull-request code in pull_request_target / privileged workflows; pass untrusted input via env vars.',
    title: 'Pull-Request to Repository / Release Takeover (CI/CD Poisoning)',
    severity: 'CRITICAL',
    impact:
      'An outside contributor gets code executed in a privileged workflow and uses its write token or secrets to push malicious commits or releases.',
    steps: [
      {
        label: 'Untrusted input executes in a workflow',
        tactic: 'Initial Access',
        technique: 'T1195.002 Compromise Software Supply Chain',
        match: p('CICD-GHA-PWN-REQUEST', 'CICD-GHA-SCRIPT-INJECTION', 'CICD-GHA-WORKFLOW-CMD-INJECTION', 'CICD-GHA-SELF-HOSTED-PR'),
      },
      {
        label: 'Workflow holds write tokens or secrets',
        tactic: 'Credential Access',
        technique: 'T1552 Unsecured Credentials',
        match: p('CICD-GHA-PERMISSIVE-TOKEN', 'CICD-GHA-SECRET-EXFIL'),
      },
    ],
  },
  {
    id: 'AP-DEPENDENCY-CONFUSION',
    breakStep: 1,
    breakAdvice: 'Bind internal scopes to the private registry and commit a lockfile so the resolver never falls back to the public registry.',
    title: 'Build-Time Code Execution via Dependency Confusion',
    severity: 'CRITICAL',
    impact:
      'Internal package names are known to outsiders and the resolver can be tricked into installing a same-named public package whose install script runs on developer and CI machines.',
    steps: [
      {
        label: 'Internal package names are disclosed or resolvable publicly',
        tactic: 'Reconnaissance',
        technique: 'T1592.002 Gather Victim Host Information: Software',
        match: p('EXPOSED-INTERNAL-DEP-NAMES', 'EXPOSED-PACKAGE-JSON', 'DEP-CONFUSION-UNCLAIMED-PUBLIC-', 'DEP-NPM-UNBOUND-SCOPE-'),
      },
      {
        label: 'Resolver may prefer the public registry',
        tactic: 'Initial Access',
        technique: 'T1195.001 Compromise Software Dependencies',
        match: p('DEP-CONFUSION-', 'DEP-PY-EXTRA-INDEX-URL', 'DEP-LOCK-MIXED-REGISTRIES', 'DEP-MISSING-LOCKFILE'),
      },
    ],
  },
  {
    id: 'AP-EMAIL-SPOOFING',
    breakStep: 1,
    breakAdvice: 'Publish DMARC with p=quarantine or p=reject after aligning SPF/DKIM.',
    title: 'Exact-Domain Email Spoofing for Phishing / BEC',
    severity: 'HIGH',
    impact:
      'Attackers send mail as the organisation\'s own domain and receiving servers have no policy telling them to reject it.',
    steps: [
      {
        label: 'SPF does not restrict senders',
        tactic: 'Resource Development',
        technique: 'T1585.002 Email Accounts',
        match: p('DNS-SPF-PLUS-ALL', 'DNS-SPF-NEUTRAL-ALL', 'DNS-MISSING-SPF', 'DNS-MULTIPLE-SPF'),
      },
      {
        label: 'DMARC does not enforce rejection',
        tactic: 'Initial Access',
        technique: 'T1566 Phishing',
        match: p('DNS-MISSING-DMARC', 'DNS-DMARC-POLICY-NONE'),
      },
    ],
  },
  {
    id: 'AP-SUBDOMAIN-SESSION-THEFT',
    breakStep: 0,
    breakAdvice: 'Delete the dangling DNS record or reclaim the cloud resource it points to.',
    title: 'Subdomain Takeover to Parent-Domain Session Theft',
    severity: 'CRITICAL',
    impact:
      'The attacker claims a dangling subdomain, serves content from it, and abuses trust the main site grants to its subdomains (cookies, CORS) to steal sessions.',
    steps: [
      {
        label: 'Subdomain can be claimed by an outsider',
        tactic: 'Resource Development',
        technique: 'T1584.001 Compromise Infrastructure: Domains',
        match: p('DNS-SUBDOMAIN-TAKEOVER', 'DNS-DANGLING-CNAME'),
      },
      {
        label: 'Main site trusts subdomains',
        tactic: 'Credential Access',
        technique: 'T1539 Steal Web Session Cookie',
        match: p('CORS-REGEX-BYPASS', 'CORS-ARBITRARY-ORIGIN', 'COOKIE-NO-SECURE-', 'COOKIE-WEAK-SAMESITE-'),
      },
    ],
  },
  {
    id: 'AP-KNOWN-EXPLOIT-VERSION',
    breakStep: 1,
    breakAdvice: 'Upgrade the affected software; hiding the version banner alone does not remove the vulnerability.',
    title: 'Public Exploit Against a Fingerprinted Software Version',
    severity: 'CRITICAL',
    impact:
      'The exact server version is advertised and matches a vulnerability with public exploit code, so exploitation needs no custom research.',
    steps: [
      {
        label: 'Server advertises its exact version',
        tactic: 'Reconnaissance',
        technique: 'T1595.002 Vulnerability Scanning',
        match: p('HDR-SERVER-VERSION-LEAK', 'HDR-POWERED-BY-LEAK', 'PORT-OPEN-SUMMARY', 'PORT-EXPOSED-'),
      },
      {
        label: 'Version matches a known-exploited vulnerability',
        tactic: 'Initial Access',
        technique: 'T1190 Exploit Public-Facing Application',
        match: p('FP-KNOWN-EXPLOITED-'),
      },
    ],
  },
  {
    id: 'AP-SSRF-INTERNAL-PIVOT',
    breakStep: 0,
    breakAdvice: 'Enforce strict URL host allowlists and block private/link-local metadata IPs on server-side fetchers.',
    title: 'Server-Side Request Forgery to Internal Infrastructure Pivot',
    severity: 'CRITICAL',
    impact:
      'An SSRF-capable parameter lets external attackers reach internal admin ports, cloud metadata, or exposed internal services.',
    steps: [
      {
        label: 'Application performs outbound requests from user-supplied URLs',
        tactic: 'Initial Access',
        technique: 'T1190 Exploit Public-Facing Application',
        match: p('APPSEC-SSRF-SIGNAL', /^SAST-.*SSRF/, /^SAST-TAINT-.*SSRF/),
      },
      {
        label: 'Internal services, registries, or metadata surfaces are exposed',
        tactic: 'Discovery',
        technique: 'T1046 Network Service Discovery',
        match: p('PORT-EXPOSED-', 'RULE-K8S-API-UNAUTH', 'RULE-CONSUL-EXPOSED', 'RULE-ETCD-EXPOSED', 'RULE-ELASTICSEARCH-EXPOSED', 'EXPOSED-SPRING-ACTUATOR'),
      },
    ],
  },
  {
    id: 'AP-CLEARTEXT-CREDENTIAL-INTERCEPT',
    breakStep: 0,
    breakAdvice: 'Serve all login pages over HTTPS with HSTS and enforce TLS certificate validation.',
    title: 'Credential Interception via Cleartext Login or Broken Transport Security',
    severity: 'HIGH',
    impact:
      'Passwords or session tokens travel without enforced HTTPS/TLS verification, allowing on-path network interception.',
    steps: [
      {
        label: 'Credentials are submitted over unencrypted HTTP or downgraded',
        tactic: 'Credential Access',
        technique: 'T1040 Network Sniffing',
        match: p('HTTP-CLEARTEXT-PASSWORD-FORM', 'HTTP-HTTPS-DOWNGRADE', 'HTTP-NO-HTTPS-REDIRECT', /^SAST-.*TLS-BYPASS/),
      },
      {
        label: 'Transport lacks HSTS or uses weak/expired TLS',
        tactic: 'Defense Evasion',
        technique: 'T1557 Adversary-in-the-Middle',
        match: p('HDR-MISSING-HSTS', 'TLS-CERT-EXPIRED', 'TLS-SELF-SIGNED', 'TLS-WEAK-PROTOCOL', 'HTTP-MIXED-CONTENT'),
      },
    ],
  },
];

function matchesStep(step, finding) {
  return step.match.some((re) => re.test(String(finding.id || '')));
}

const RISK_WEIGHT = { CRITICAL: 20, HIGH: 8, MEDIUM: 3, LOW: 1, INFO: 0 };

function findingKey(f) {
  return `${f.id}::${f.title}::${f.location || ''}`;
}

function fixGroupKey(finding) {
  // Findings that share a remediation are fixed by a single change (e.g. the same header or cookie flag).
  return String(finding.remediation || finding.id || '').trim().toLowerCase();
}

/**
 * Correlates findings into multi-step attack paths.
 * @param {Array<object>} findings
 * @returns {Array<object>}
 */
export function buildAttackPaths(findings) {
  const actionable = (findings || []).filter((f) => f && f.severity !== 'INFO');
  const paths = [];

  for (const rule of ATTACK_PATH_RULES) {
    const steps = [];
    let complete = true;
    for (const step of rule.steps) {
      const hits = actionable.filter((f) => matchesStep(step, f));
      if (hits.length === 0) {
        complete = false;
        break;
      }
      steps.push({
        label: step.label,
        tactic: step.tactic,
        technique: step.technique,
        findings: hits.map((f) => ({ id: f.id, title: f.title, severity: f.severity, location: f.location || '' })),
      });
    }
    if (!complete) continue;

    const breakStep = steps[rule.breakStep ?? 0] || steps[0];

    paths.push({
      id: rule.id,
      title: rule.title,
      severity: rule.severity,
      impact: rule.impact,
      steps,
      breakPoint: {
        step: breakStep.label,
        findingIds: breakStep.findings.map((f) => f.id),
        advice: rule.breakAdvice || `Remove every finding in "${breakStep.label}" (eliminating any one step breaks the path).`,
      },
      mitre: steps.map((s) => s.technique),
    });
  }

  return paths.sort((a, b) => (SEVERITY_ORDER[b.severity] || 0) - (SEVERITY_ORDER[a.severity] || 0));
}

/**
 * Builds a prioritised remediation plan: which single change gives the biggest risk reduction.
 * Ranking = weighted risk removed (finding severities + 0.75x the weight of every breach path broken),
 * then paths broken, then posture-score gain.
 * @param {Array<object>} findings
 * @param {Array<object>} [attackPaths]
 * @param {{ limit?: number }} [options]
 */
export function buildFixPlan(findings, attackPaths = buildAttackPaths(findings), options = {}) {
  const limit = options.limit ?? 10;
  const actionable = (findings || []).filter((f) => f && f.severity !== 'INFO');
  if (actionable.length === 0) return [];

  const baseScore = calculateSecurityScore(findings).score;
  const groups = new Map();
  for (const f of actionable) {
    const key = fixGroupKey(f);
    if (!groups.has(key)) groups.set(key, []);
    groups.get(key).push(f);
  }

  const plan = [];
  for (const [, group] of groups) {
    const groupSet = new Set(group);
    const remaining = findings.filter((f) => !groupSet.has(f));
    const scoreAfter = calculateSecurityScore(remaining).score;

    const stillPresent = new Set(remaining.map(findingKey));
    const brokenPaths = attackPaths.filter((path) =>
      path.steps.some((step) => step.findings.every((sf) => !stillPresent.has(findingKey(sf)))),
    );

    const resolvedWeight = group.reduce((sum, f) => sum + (RISK_WEIGHT[f.severity] || 0), 0);
    const pathWeight = brokenPaths.reduce((sum, path) => sum + (RISK_WEIGHT[path.severity] || 0) * 0.75, 0);
    const worst = group.reduce((acc, f) => ((SEVERITY_ORDER[f.severity] || 0) > (SEVERITY_ORDER[acc.severity] || 0) ? f : acc), group[0]);
    plan.push({
      action: worst.remediation || `Resolve ${worst.title}`,
      resolves: group.map((f) => ({ id: f.id, title: f.title, severity: f.severity })),
      worstSeverity: worst.severity,
      scoreGain: Math.max(0, scoreAfter - baseScore),
      priority: Math.round((resolvedWeight + pathWeight) * 10) / 10,
      breaksAttackPaths: brokenPaths.map((path) => path.id),
    });
  }

  plan.sort(
    (a, b) =>
      b.priority - a.priority ||
      b.breaksAttackPaths.length - a.breaksAttackPaths.length ||
      b.scoreGain - a.scoreGain ||
      b.resolves.length - a.resolves.length,
  );

  return plan.slice(0, limit).map((item, idx) => ({ rank: idx + 1, ...item }));
}
