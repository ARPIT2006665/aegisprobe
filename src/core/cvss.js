const METRIC_WEIGHTS = {
  AV: { N: 0.85, A: 0.62, L: 0.55, P: 0.2 },
  AC: { L: 0.77, H: 0.44 },
  UI: { N: 0.85, R: 0.62 },
  C: { N: 0.0, L: 0.22, H: 0.56 },
  I: { N: 0.0, L: 0.22, H: 0.56 },
  A: { N: 0.0, L: 0.22, H: 0.56 },
};

const PR_WEIGHTS_UNCHANGED = { N: 0.85, L: 0.62, H: 0.27 };
const PR_WEIGHTS_CHANGED = { N: 0.85, L: 0.68, H: 0.5 };

const DEFAULT_CVSS_VECTORS = [
  [/^CORS-ARBITRARY-ORIGIN-CREDS$/, 'CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:C/C:H/I:H/A:N'],
  [/^CORS-ARBITRARY-ORIGIN$|^CORS-NULL-ORIGIN-CREDS$/, 'CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:U/C:H/I:L/A:N'],
  [/^CORS-/, 'CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:U/C:L/I:L/A:N'],
  [/^JWT-ALG-NONE$|^JWT-WEAK-HMAC-SECRET$|^JWT-EMBEDDED-JWK$/, 'CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:N'],
  [/^JWT-SUSPICIOUS-KID$|^JWT-EXTERNAL-JKU$|^JWT-EXTERNAL-X5U$/, 'CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:L/A:N'],
  [/^JWT-/, 'CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:U/C:L/I:L/A:N'],
  [/^SAST-.*CMD-INJECTION|^SAST-.*SQLI|^SAST-.*DESERIALIZE|^SAST-.*SSTI|^SAST-PHP-LFI|^SAST-TAINT-.*SQLI|^SAST-TAINT-.*CMD|^SAST-TAINT-.*SSTI|^SAST-TAINT-.*DESERIALIZE/, 'CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H'],
  [/^SAST-.*CODE-EXEC|^SAST-.*SSRF|^SAST-.*PATH-TRAVERSAL|^SAST-.*XXE|^SAST-.*TLS-BYPASS|^SAST-.*JWT-NO-VERIFY|^SAST-.*MASS-ASSIGNMENT|^SAST-TAINT-/, 'CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:N'],
  [/^SAST-SOL-UNCHECKED-DELEGATECALL|^SAST-SOL-LOW-LEVEL-CALL/, 'CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:C/C:H/I:H/A:H'],
  [/^SAST-.*XSS/, 'CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:C/C:L/I:L/A:N'],
  [/^SAST-.*WEAK-(?:CRYPTO|HASH)|^SAST-.*REDOS/, 'CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:U/C:L/I:L/A:N'],
  [/^SAST-/, 'CVSS:3.1/AV:N/AC:H/PR:L/UI:N/S:U/C:L/I:L/A:N'],
  [/^CICD-GHA-PWN-REQUEST|^CICD-GHA-SECRET-EXFIL/, 'CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:C/C:H/I:H/A:N'],
  [/^CICD-GHA-SCRIPT-INJECTION|^CICD-GHA-WORKFLOW-CMD/, 'CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:C/C:H/I:H/A:N'],
  [/^CICD-/, 'CVSS:3.1/AV:N/AC:H/PR:L/UI:N/S:U/C:L/I:L/A:N'],
  [/^IAC-.*DOCKER-SOCK|^IAC-K8S-PRIVILEGED|^IAC-TF-PUBLIC-S3/, 'CVSS:3.1/AV:L/AC:L/PR:L/UI:N/S:C/C:H/I:H/A:H'],
  [/^IAC-/, 'CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:U/C:H/I:L/A:N'],
  [/^RULE-.*UNAUTH|^RULE-.*EXPOSED/, 'CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:C/C:H/I:H/A:N'],
  [/^RULE-HEADER-ACL-BYPASS|^APPSEC-IDOR-AUTH-BYPASS|^APPSEC-PROTOTYPE-POLLUTION/, 'CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:L/A:N'],
  [/^APPSEC-SQL-ERROR-LEAK$|^APPSEC-SSTI-PROBE$|^APPSEC-PATH-TRAVERSAL$/, 'CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:C/C:H/I:H/A:H'],
  [/^APPSEC-SSRF-SIGNAL$/, 'CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:C/C:H/I:N/A:N'],
  [/^APPSEC-REFLECTED-XSS$|^APPSEC-CRLF-INJECTION$/, 'CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:C/C:L/I:L/A:N'],
  [/^APPSEC-RACE-CONDITION/, 'CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:U/C:N/I:H/A:N'],
  [/^APPSEC-MISSING-CSRF-TOKEN/, 'CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:U/C:N/I:L/A:N'],
  [/^RULE-/, 'CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:U/C:L/I:L/A:N'],
  [/^SEC-(?:AWS|GITHUB|STRIPE-LIVE|PRIVATE-KEY|DB-URI|NPMRC)/, 'CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:N'],
  [/^SEC-/, 'CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N'],
  [/^EXPOSED-(?:ENV|BACKUP-SQL|SPRING-ACTUATOR-ENV|ACTUATOR-HEAPDUMP|TERRAFORM|NPMRC|HTPASSWD|AWS-CREDENTIALS|WP-CONFIG-BACKUP)/, 'CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:L/A:N'],
  [/^EXPOSED-(?:GIT-|JAVA-WEBXML|SVN-METADATA|ASPNET-ELMAH)/, 'CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N'],
  [/^EXPOSED-(?:SOURCEMAP|SPRING-ACTUATOR-MAPPINGS|PERMISSIVE-CROSSDOMAIN)/, 'CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:L/I:N/A:N'],
  [/^EXPOSED-/, 'CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:L/I:N/A:N'],
  [/^APPSEC-OPEN-REDIRECT$/, 'CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:C/C:L/I:L/A:N'],
  [/^APPSEC-GRAPHQL-INTROSPECTION$/, 'CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:L/I:N/A:N'],
  [/^APPSEC-HOST-HEADER-REFLECTION|^CACHE-UNKEYED-HEADER/, 'CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:C/C:L/I:L/A:N'],
  [/^DNS-DANGLING-CNAME|^DNS-SUBDOMAIN-TAKEOVER/, 'CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:C/C:H/I:H/A:N'],
  [/^DNS-SPF-PLUS-ALL/, 'CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:H/A:N'],
  [/^DNS-/, 'CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:U/C:N/I:L/A:N'],
  [/^DEP-PY-EXTRA-INDEX-URL|^DEP-CONFUSION-|^DEP-LOCK-INTEGRITY-MISMATCH/, 'CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H'],
  [/^DEP-RISKY-SCRIPT-|^DEP-INSECURE-URL-|^DEP-LOCK-HTTP/, 'CVSS:3.1/AV:N/AC:H/PR:N/UI:R/S:U/C:H/I:H/A:N'],
  [/^DEP-/, 'CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:U/C:L/I:L/A:N'],
  // SIEM-* log detections are observed attack *attempts*, not vulnerabilities: CVSS does not apply (see NO_CVSS_RULES).
  [/^TLS-CERT-EXPIRED$/, 'CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:N'],
  [/^TLS-/, 'CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:U/C:H/I:N/A:N'],
  [/^PORT-EXPOSED-(?:23|6379|27017)/, 'CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H'],
  [/^PORT-EXPOSED-/, 'CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:L/A:N'],
  [/^HTTP-HTTPS-DOWNGRADE$|^HTTP-CLEARTEXT-PASSWORD-FORM$/, 'CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:N'],
  [/^HTTP-MIXED-CONTENT$/, 'CVSS:3.1/AV:N/AC:H/PR:N/UI:R/S:U/C:L/I:L/A:N'],
  [/^HTTP-MISSING-SRI$/, 'CVSS:3.1/AV:N/AC:H/PR:N/UI:R/S:U/C:N/I:L/A:N'],
  [/^HDR-CLICKJACKING$/, 'CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:U/C:N/I:L/A:N'],
  [/^HDR-MISSING-HSTS$|^HDR-MISSING-CSP$|^HDR-WEAK-CSP/, 'CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:U/C:L/I:L/A:N'],
  [/^COOKIE-NO-HTTPONLY|^COOKIE-NO-SECURE/, 'CVSS:3.1/AV:N/AC:H/PR:N/UI:R/S:U/C:H/I:N/A:N'],
];

// Rule families for which a CVSS base score is not meaningful (observed events, not weaknesses).
const NO_CVSS_RULES = /^SIEM-/;

const SEVERITY_FALLBACK_VECTORS = {
  CRITICAL: 'CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H',
  HIGH: 'CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N',
  MEDIUM: 'CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:U/C:L/I:L/A:N',
  LOW: 'CVSS:3.1/AV:N/AC:H/PR:N/UI:R/S:U/C:L/I:N/A:N',
  INFO: null,
};

function roundupCvss(val) {
  const intVal = Math.round(val * 100000);
  if (intVal % 10000 === 0) return intVal / 100000;
  return (Math.floor(intVal / 10000) + 1) / 10;
}

/**
 * Parses a CVSS v3.0 / v3.1 vector string into its base metric keys.
 * @param {string} vector
 */
export function parseCvss31Vector(vector) {
  const raw = String(vector || '').trim();
  const match = raw.match(/^CVSS:3\.[01]\/(.+)$/);
  if (!match) {
    throw new Error(`Invalid CVSS v3 vector: "${vector}"`);
  }

  const metrics = {};
  for (const part of match[1].split('/')) {
    const [k, v] = part.split(':');
    if (k && v) metrics[k] = v;
  }

  for (const req of ['AV', 'AC', 'PR', 'UI', 'S', 'C', 'I', 'A']) {
    if (!metrics[req]) {
      throw new Error(`Missing CVSS metric "${req}" in vector "${vector}"`);
    }
  }
  return metrics;
}

/**
 * Maps a numeric CVSS v3.1 score (0.0-10.0) to a qualitative severity label.
 * @param {number} score
 */
export function scoreToSeverity(score) {
  if (score >= 9.0) return 'CRITICAL';
  if (score >= 7.0) return 'HIGH';
  if (score >= 4.0) return 'MEDIUM';
  if (score >= 0.1) return 'LOW';
  return 'INFO';
}

/**
 * Computes the official FIRST.org CVSS v3.1 Base Score for a vector string.
 * @param {string} vector
 */
export function calculateCvss31Score(vector) {
  const m = parseCvss31Vector(vector);
  const scopeChanged = m.S === 'C';

  const av = METRIC_WEIGHTS.AV[m.AV];
  const ac = METRIC_WEIGHTS.AC[m.AC];
  const pr = scopeChanged ? PR_WEIGHTS_CHANGED[m.PR] : PR_WEIGHTS_UNCHANGED[m.PR];
  const ui = METRIC_WEIGHTS.UI[m.UI];
  const c = METRIC_WEIGHTS.C[m.C];
  const i = METRIC_WEIGHTS.I[m.I];
  const a = METRIC_WEIGHTS.A[m.A];

  if ([av, ac, pr, ui, c, i, a].some((v) => v === undefined)) {
    throw new Error(`Unsupported metric value in CVSS vector: "${vector}"`);
  }

  const iss = 1 - (1 - c) * (1 - i) * (1 - a);
  if (iss <= 0) {
    return { version: '3.1', score: 0.0, severity: 'INFO', vector };
  }

  const impact = scopeChanged
    ? 7.52 * (iss - 0.029) - 3.25 * Math.pow(iss - 0.02, 15)
    : 6.42 * iss;

  if (impact <= 0) {
    return { version: '3.1', score: 0.0, severity: 'INFO', vector };
  }

  const exploitability = 8.22 * av * ac * pr * ui;
  const rawBase = scopeChanged
    ? Math.min(1.08 * (impact + exploitability), 10)
    : Math.min(impact + exploitability, 10);

  const score = roundupCvss(rawBase);
  return {
    version: '3.1',
    score,
    severity: scoreToSeverity(score),
    vector,
  };
}

// Order in which metrics may be adjusted when calibrating a catalog vector:
// impact first (most context-dependent), then attack complexity / interaction / scope, then privileges, then vector.
const CALIBRATION_METRIC_COST = { C: 1, I: 1.1, A: 1.3, AC: 2, UI: 2, S: 2, PR: 3, AV: 4 };
const METRIC_VALUES = {
  AV: ['N', 'A', 'L', 'P'],
  AC: ['L', 'H'],
  PR: ['N', 'L', 'H'],
  UI: ['N', 'R'],
  S: ['U', 'C'],
  C: ['N', 'L', 'H'],
  I: ['N', 'L', 'H'],
  A: ['N', 'L', 'H'],
};
const BASE_METRIC_KEYS = ['AV', 'AC', 'PR', 'UI', 'S', 'C', 'I', 'A'];
const calibrationCache = new Map();

function vectorFromMetrics(m) {
  return `CVSS:3.1/${BASE_METRIC_KEYS.map((k) => `${k}:${m[k]}`).join('/')}`;
}

/**
 * Finds the CVSS v3.1 vector closest to `vector` (fewest / cheapest metric changes) whose
 * qualitative band equals `targetSeverity`. Used so that a finding's severity label and its
 * CVSS score never contradict each other when the scanner raised or lowered severity from context.
 * @param {string} vector
 * @param {string} targetSeverity
 * @returns {string | null}
 */
export function calibrateVectorToSeverity(vector, targetSeverity) {
  const key = `${vector}=>${targetSeverity}`;
  if (calibrationCache.has(key)) return calibrationCache.get(key);

  const origin = parseCvss31Vector(vector);
  const originScore = calculateCvss31Score(vector).score;
  let best = null;

  const walk = (idx, current) => {
    if (idx === BASE_METRIC_KEYS.length) {
      const candidate = vectorFromMetrics(current);
      const { score, severity } = calculateCvss31Score(candidate);
      if (severity !== targetSeverity) return;
      let cost = 0;
      for (const k of BASE_METRIC_KEYS) if (current[k] !== origin[k]) cost += CALIBRATION_METRIC_COST[k];
      const drift = Math.abs(score - originScore);
      if (!best || cost < best.cost || (cost === best.cost && drift < best.drift)) {
        best = { cost, drift, candidate };
      }
      return;
    }
    const k = BASE_METRIC_KEYS[idx];
    for (const v of METRIC_VALUES[k]) {
      current[k] = v;
      walk(idx + 1, current);
    }
  };
  walk(0, {});

  const result = best ? best.candidate : null;
  calibrationCache.set(key, result);
  return result;
}

/**
 * Resolves a CVSS v3.1 assessment object for a finding by explicit vector, rule ID catalog, or severity fallback.
 * Catalog vectors are calibrated to the finding's contextual severity so labels and scores stay consistent;
 * the result records its `source` ('explicit' | 'catalog' | 'calibrated' | 'severity-default').
 * @param {{ id?: string, severity?: string, cvss?: string | object | null }} finding
 */
export function resolveFindingCvss(finding) {
  if (finding?.cvss === null) return null;

  if (finding?.cvss && typeof finding.cvss === 'object' && typeof finding.cvss.score === 'number') {
    return finding.cvss;
  }

  if (typeof finding?.cvss === 'string' && finding.cvss.startsWith('CVSS:3.')) {
    try {
      return { ...calculateCvss31Score(finding.cvss), source: 'explicit' };
    } catch {
      // fall through
    }
  }

  const sev = String(finding?.severity || 'INFO').toUpperCase();
  if (sev === 'INFO') return null;

  const id = String(finding?.id || '');
  if (NO_CVSS_RULES.test(id)) return null;
  let vector = null;
  for (const [pattern, mappedVector] of DEFAULT_CVSS_VECTORS) {
    if (pattern.test(id)) {
      vector = mappedVector;
      break;
    }
  }

  if (!vector) {
    const fallback = SEVERITY_FALLBACK_VECTORS[sev] || null;
    return fallback ? { ...calculateCvss31Score(fallback), source: 'severity-default' } : null;
  }

  const catalog = calculateCvss31Score(vector);
  if (catalog.severity === sev) {
    return { ...catalog, source: 'catalog' };
  }

  const calibrated = calibrateVectorToSeverity(vector, sev);
  if (!calibrated) return { ...catalog, source: 'catalog' };
  return { ...calculateCvss31Score(calibrated), source: 'calibrated', catalogVector: vector };
}
