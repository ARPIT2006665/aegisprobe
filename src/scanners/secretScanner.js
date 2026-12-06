import fs from 'node:fs/promises';
import path from 'node:path';
import { execFile } from 'node:child_process';
import { promisify } from 'node:util';
import { createFinding } from '../core/scoring.js';

const execFileAsync = promisify(execFile);

const IGNORED_DIRS = new Set([
  '.git',
  'node_modules',
  '.next',
  'dist',
  'build',
  'coverage',
  '.aegisprobe',
  '__pycache__',
  '.venv',
  'venv',
]);

const BINARY_EXTENSIONS = new Set([
  '.png', '.jpg', '.jpeg', '.gif', '.webp', '.ico', '.svg',
  '.woff', '.woff2', '.ttf', '.eot', '.otf',
  '.pdf', '.zip', '.tar', '.gz', '.7z', '.rar',
  '.exe', '.dll', '.so', '.dylib', '.bin', '.lock',
  '.mp3', '.mp4', '.wav', '.avi', '.mov',
]);

const PLACEHOLDER_INDICATORS = [
  'example',
  'placeholder',
  'changeme',
  'change_me',
  'your_api_key',
  'your-api-key',
  'your_token',
  'your-secret',
  'replace_me',
  'dummy',
  'sample',
  'xxxxxx',
  '00000000',
  '12345678',
  'test_key',
  '<your',
];

const SECRET_RULES = [
  {
    id: 'SEC-AWS-ACCESS-KEY',
    name: 'AWS Access Key ID',
    severity: 'CRITICAL',
    pattern: /\b((?:AKIA|ASIA|AROA|AIDA)[0-9A-Z]{16})\b/g,
    cwe: 'CWE-798',
    remediation: 'Revoke the exposed AWS IAM access key immediately, rotate credentials, and use IAM roles or environment secrets.',
  },
  {
    id: 'SEC-AWS-SECRET-KEY',
    name: 'AWS Secret Access Key Assignment',
    severity: 'CRITICAL',
    pattern: /(?:aws_secret_access_key|aws_secret_key|secret_access_key)\s*[:=]\s*['"]?([A-Za-z0-9/+=]{40})['"]?/gi,
    cwe: 'CWE-798',
    remediation: 'Remove the AWS secret key from source/output, rotate it in AWS IAM immediately, and store secrets in AWS Secrets Manager.',
  },
  {
    id: 'SEC-GITHUB-PAT',
    name: 'GitHub Personal Access Token',
    severity: 'CRITICAL',
    pattern: /\b(gh[pousr]_[A-Za-z0-9_]{36,}|github_pat_[A-Za-z0-9_]{22,})\b/g,
    cwe: 'CWE-798',
    remediation: 'Revoke the GitHub token in Developer Settings immediately and use GitHub Actions OIDC or fine-grained secrets.',
  },
  {
    id: 'SEC-STRIPE-LIVE-KEY',
    name: 'Stripe Live Secret Key',
    severity: 'CRITICAL',
    pattern: /\b([rs]k_live_[0-9a-zA-Z]{24,})\b/g,
    cwe: 'CWE-798',
    remediation: 'Roll the Stripe live key immediately in the Stripe Dashboard and never commit payment keys to code or client assets.',
  },
  {
    id: 'SEC-STRIPE-TEST-KEY',
    name: 'Stripe Test Secret Key',
    severity: 'MEDIUM',
    pattern: /\b([rs]k_test_[0-9a-zA-Z]{24,})\b/g,
    cwe: 'CWE-798',
    remediation: 'Move Stripe test keys to environment variables instead of hardcoding them in repositories or web responses.',
  },
  {
    id: 'SEC-GOOGLE-API-KEY',
    name: 'Google / Firebase API Key',
    severity: 'HIGH',
    pattern: /\b(AIza[0-9A-Za-z\-_]{35})\b/g,
    cwe: 'CWE-798',
    remediation: 'Restrict the API key by HTTP referrer/IP and API scope in Google Cloud Console, or move it server-side.',
  },
  {
    id: 'SEC-SLACK-TOKEN',
    name: 'Slack API / Bot Token',
    severity: 'HIGH',
    pattern: /\b(xox[baprs]-[0-9]{8,14}-[0-9A-Za-z-]{10,64})\b/g,
    cwe: 'CWE-798',
    remediation: 'Revoke the Slack token in the Slack App dashboard and store tokens securely in server environment secrets.',
  },
  {
    id: 'SEC-SLACK-APP-TOKEN',
    name: 'Slack App-Level Token',
    severity: 'HIGH',
    pattern: /\b(xapp-\d+-[A-Z0-9]+-\d+-[a-z0-9]+)\b/g,
    cwe: 'CWE-798',
    remediation: 'Revoke the Slack app-level token in Slack App Settings and store it securely in server secrets.',
  },
  {
    id: 'SEC-SLACK-WEBHOOK',
    name: 'Slack Incoming Webhook URL',
    severity: 'MEDIUM',
    pattern: /(https:\/\/hooks\.slack\.com\/services\/T[A-Z0-9]+\/B[A-Z0-9]+\/[A-Za-z0-9]+)/g,
    cwe: 'CWE-200',
    remediation: 'Regenerate the Slack webhook URL and keep webhook endpoints out of public repositories and client bundles.',
  },
  {
    id: 'SEC-GOOGLE-OAUTH-TOKEN',
    name: 'Google OAuth2 Access Token',
    severity: 'HIGH',
    pattern: /\b(ya29\.[0-9A-Za-z\-_.]{20,})\b/g,
    cwe: 'CWE-798',
    remediation: 'Revoke the exposed Google OAuth token and never log or commit runtime access tokens.',
  },
  {
    id: 'SEC-SQUARE-TOKEN',
    name: 'Square OAuth / Access Token',
    severity: 'CRITICAL',
    pattern: /\b(sq0atp-[0-9A-Za-z_-]{22}|sq0csp-[0-9A-Za-z_-]{43})\b/g,
    cwe: 'CWE-798',
    remediation: 'Revoke the Square token in the Square Developer Dashboard immediately.',
  },
  {
    id: 'SEC-NPM-TOKEN',
    name: 'npm Access Token',
    severity: 'CRITICAL',
    pattern: /\b(npm_[A-Za-z0-9]{36})\b/g,
    cwe: 'CWE-798',
    remediation: 'Revoke the npm automation/publish token immediately and use granular OIDC/CI secrets.',
  },
  {
    id: 'SEC-PYPI-TOKEN',
    name: 'PyPI API Token',
    severity: 'CRITICAL',
    pattern: /\b(pypi-AgEIcHlwaS5vcmc[A-Za-z0-9\-_]{50,})\b/g,
    cwe: 'CWE-798',
    remediation: 'Revoke the PyPI token in Account Settings and migrate to PyPI Trusted Publishers (OIDC).',
  },
  {
    id: 'SEC-HUGGINGFACE-TOKEN',
    name: 'Hugging Face Access Token',
    severity: 'HIGH',
    pattern: /\b(hf_[A-Za-z0-9]{34})\b/g,
    cwe: 'CWE-798',
    remediation: 'Revoke the Hugging Face token and pass runtime tokens via environment variables.',
  },
  {
    id: 'SEC-MAILGUN-KEY',
    name: 'Mailgun API Key',
    severity: 'HIGH',
    pattern: /\b(key-[0-9a-zA-Z]{32})\b/g,
    minEntropy: 3.4,
    cwe: 'CWE-798',
    remediation: 'Rotate the Mailgun API key immediately.',
  },
  {
    id: 'SEC-PRIVATE-KEY',
    name: 'Private Cryptographic Key Block',
    severity: 'CRITICAL',
    pattern: /(-----BEGIN (?:[A-Z0-9 ]+ )?PRIVATE KEY-----[\s\S]{0,120})/g,
    cwe: 'CWE-321',
    remediation: 'Remove the private key immediately, revoke/reissue any associated certificates or SSH keys, and purge from git history.',
  },
  {
    id: 'SEC-GCP-SERVICE-ACCOUNT',
    name: 'GCP Service Account JSON Credentials',
    severity: 'CRITICAL',
    pattern: /("type"\s*:\s*"service_account"[\s\S]{0,300}"private_key_id"\s*:\s*"[^"]+")/g,
    cwe: 'CWE-798',
    remediation: 'Revoke the GCP service account key in IAM and use Workload Identity Federation instead of JSON key files.',
  },
  {
    id: 'SEC-SENDGRID-KEY',
    name: 'SendGrid API Key',
    severity: 'HIGH',
    pattern: /\b(SG\.[A-Za-z0-9_-]{20,}\.[A-Za-z0-9_-]{30,})\b/g,
    cwe: 'CWE-798',
    remediation: 'Revoke the SendGrid API key and load mail provider credentials exclusively from runtime secrets.',
  },
  {
    id: 'SEC-DB-URI-CREDS',
    name: 'Database Connection URI With Embedded Credentials',
    severity: 'CRITICAL',
    pattern: /\b((?:postgres|postgresql|mysql|mongodb(?:\+srv)?|redis|amqp):\/\/[A-Za-z0-9._-]+:[^@\s'"`]{3,}@[A-Za-z0-9.-]+(?::\d+)?[^\s'"`]*)/gi,
    cwe: 'CWE-798',
    remediation: 'Rotate the database password immediately and supply connection strings via secret management or environment variables.',
  },
  {
    id: 'SEC-URL-QUERY-TOKEN',
    name: 'Secret or Token Embedded in URL Query String',
    severity: 'HIGH',
    pattern: /[?&](?:token|api_key|apikey|access_token|auth_token|client_secret|secret)=([A-Za-z0-9._\-~+/]{16,})/gi,
    minEntropy: 3.3,
    cwe: 'CWE-598',
    remediation: 'Pass tokens in Authorization headers or POST bodies rather than URL query parameters that leak in logs and Referer headers.',
  },
  {
    id: 'SEC-JWT-TOKEN',
    name: 'Hardcoded JSON Web Token (JWT)',
    severity: 'MEDIUM',
    pattern: /\b(eyJ[A-Za-z0-9_-]{12,}\.eyJ[A-Za-z0-9_-]{12,}\.[A-Za-z0-9_-]{12,})\b/g,
    cwe: 'CWE-200',
    remediation: 'Ensure JWTs are never hardcoded in source files, logs, or public configurations; revoke active sessions if sensitive.',
  },
  {
    id: 'SEC-GENERIC-CREDENTIAL',
    name: 'Hardcoded Secret or Password Assignment',
    severity: 'HIGH',
    pattern: /\b(?:api_?key|secret_?key|access_?token|auth_?token|client_?secret|jwt_?secret|private_?key|db_?password|password|passwd)\b\s*[:=]\s*['"]([A-Za-z0-9!@#$%^&*()_+\-=\[\]{}|;:,.<>?/~`]{8,})['"]/gi,
    cwe: 'CWE-798',
    remediation: 'Replace hardcoded credentials with environment variables or a secret vault, and rotate any exposed values.',
  },
  {
    id: 'SEC-ENV-UNQUOTED-SECRET',
    name: 'Unquoted Secret Assignment in Config / Env',
    severity: 'HIGH',
    pattern: /^[A-Z0-9_]*(?:API_?KEY|SECRET_?KEY|ACCESS_?TOKEN|AUTH_?TOKEN|CLIENT_?SECRET|JWT_?SECRET|DB_?PASSWORD|PASSWORD|PASSWD)\s*=\s*([^\s'"`#${}<>]{8,})/gm,
    cwe: 'CWE-798',
    remediation: 'Do not store unquoted plaintext secrets in tracked files; load credentials via runtime environment variables.',
  },
];

/**
 * Redacts the middle section of a sensitive value so reports never leak raw secrets.
 * @param {string} value
 * @returns {string}
 */
export function redactSecret(value) {
  const clean = String(value || '').replace(/\s+/g, ' ').trim();
  if (clean.length <= 8) {
    return `${clean.slice(0, 2)}****`;
  }
  if (clean.length <= 14) {
    return `${clean.slice(0, 3)}****${clean.slice(-2)}`;
  }
  return `${clean.slice(0, 5)}****${clean.slice(-4)}`;
}

/**
 * Computes Shannon entropy (bits per character) of a string.
 * @param {string} str
 * @returns {number}
 */
export function calculateShannonEntropy(str) {
  if (!str || str.length === 0) return 0;
  const freq = new Map();
  for (const ch of str) {
    freq.set(ch, (freq.get(ch) || 0) + 1);
  }
  let entropy = 0;
  const len = str.length;
  for (const count of freq.values()) {
    const p = count / len;
    entropy -= p * Math.log2(p);
  }
  return entropy;
}

function isLikelyPlaceholder(secret, isGeneric = false) {
  const lower = secret.toLowerCase();
  if (PLACEHOLDER_INDICATORS.some((p) => lower.includes(p))) {
    return true;
  }
  if (/^(.)\1{5,}$/.test(secret)) {
    return true;
  }
  if (lower.startsWith('${') || lower.startsWith('process.env')) {
    return true;
  }
  if (isGeneric) {
    // Reject English UI labels/error keys like "forgot-your-password" or "invalid_api_key"
    if (/^[a-z]{2,}(?:[-_][a-z]{2,}){1,}$/.test(secret)) {
      return true;
    }
    if (calculateShannonEntropy(secret) < 2.6) {
      return true;
    }
  }
  return false;
}

function getLineNumber(text, index) {
  let line = 1;
  for (let i = 0; i < index && i < text.length; i++) {
    if (text.charCodeAt(i) === 10) line += 1;
  }
  return line;
}

/**
 * Scans text for hardcoded secrets, tokens, private keys, and high-entropy assignments.
 * @param {string} text
 * @param {{ source?: string, baseLineNumber?: number }} [options]
 */
export function scanText(text, options = {}) {
  const source = options.source || 'inline';
  const baseLine = options.baseLineNumber || 0;

  if (!text || typeof text !== 'string') {
    return { matches: [], findings: [] };
  }

  const isWebSource = /^https?:\/\//i.test(source);
  const matches = [];
  const seenKeys = new Set();

  for (const rule of SECRET_RULES) {
    const regex = new RegExp(rule.pattern.source, rule.pattern.flags);
    const isGenericRule =
      rule.id === 'SEC-GENERIC-CREDENTIAL' ||
      rule.id === 'SEC-ENV-UNQUOTED-SECRET' ||
      rule.id === 'SEC-JWT-TOKEN';
    let m;
    while ((m = regex.exec(text)) !== null) {
      const captured = m[1] || m[0];
      if (!captured || isLikelyPlaceholder(captured, isGenericRule)) {
        continue;
      }

      const entropyVal = Number(calculateShannonEntropy(captured).toFixed(2));
      if (rule.minEntropy && entropyVal < rule.minEntropy) {
        continue;
      }

      const line = baseLine + getLineNumber(text, m.index);
      const dedupeKey = `${rule.id}:${line}:${captured.slice(0, 12)}`;
      if (seenKeys.has(dedupeKey)) continue;
      seenKeys.add(dedupeKey);

      const isPublicGoogleWebKey = rule.id === 'SEC-GOOGLE-API-KEY' && isWebSource;
      const confidence = isPublicGoogleWebKey
        ? 'MEDIUM'
        : isGenericRule || rule.id === 'SEC-URL-QUERY-TOKEN'
          ? 'MEDIUM'
          : 'CONFIRMED';

      matches.push({
        ruleId: rule.id,
        ruleName: rule.name,
        severity: rule.severity,
        confidence,
        verified: confidence === 'CONFIRMED',
        note: isPublicGoogleWebKey
          ? ' Note: Browser JS often intentionally embeds Firebase/Google Maps API keys — verify unrestricted API billing/scopes before submitting.'
          : '',
        source,
        line,
        redacted: redactSecret(captured),
        entropy: entropyVal,
        cwe: rule.cwe,
        remediation: rule.remediation,
      });

      if (m.index === regex.lastIndex) regex.lastIndex += 1;
    }
  }

  // Heuristic high-entropy check on env/config token assignments (excluding public keys, site keys, hashes, and UUIDs)
  const PUBLIC_KEY_NAME_RE = /(?:public|pub_?key|publishable|site_?key|sitekey|recaptcha|captcha|turnstile|hcaptcha|vapid|client_?id|analytics|tracking|gtm|ga_|integrity|sha(?:256|384|512)|checksum|nonce|fingerprint|hash|webpack|chunk|version)/i;
  const entropyRegex = /\b([A-Z0-9_]*(?:TOKEN|SECRET|KEY|CREDENTIAL|AUTH|API|SIGNING)[A-Z0-9_]*)\s*[:=]\s*['"]?([A-Za-z0-9+/_=-]{24,})['"]?/gi;
  let em;
  while ((em = entropyRegex.exec(text)) !== null) {
    const keyName = em[1] || '';
    const candidate = em[2];
    if (!candidate || PUBLIC_KEY_NAME_RE.test(keyName) || isLikelyPlaceholder(candidate, true)) continue;
    if (/^[0-9a-f]{32,64}$/i.test(candidate) && !/(?:SECRET|TOKEN|PRIVATE)/i.test(keyName)) continue;
    const entropy = calculateShannonEntropy(candidate);
    if (entropy < 4.3) continue;

    const line = baseLine + getLineNumber(text, em.index);
    const alreadyCovered = matches.some((item) => item.line === line);
    if (alreadyCovered) continue;

    matches.push({
      ruleId: 'SEC-HIGH-ENTROPY',
      ruleName: 'High-Entropy Secret Token',
      severity: 'MEDIUM',
      confidence: 'MEDIUM',
      verified: false,
      note: '',
      source,
      line,
      redacted: redactSecret(candidate),
      entropy: Number(entropy.toFixed(2)),
      cwe: 'CWE-798',
      remediation: 'Verify whether this high-entropy value is an active credential; if so, rotate it and load via environment secrets.',
    });
  }

  const findings = matches.map((match) =>
    createFinding({
      id: match.ruleId,
      category: 'Secrets & Leaks',
      title: `${match.ruleName} Exposed`,
      severity: match.severity,
      confidence: match.confidence,
      verified: match.verified,
      description: `Detected ${match.verified ? 'confirmed-pattern' : 'potential'} ${match.ruleName} in ${match.source} at line ${match.line} (entropy ${match.entropy}).${match.note || ''}`,
      evidence: `Location: ${match.source}:${match.line} | Value: ${match.redacted}`,
      remediation: match.remediation,
      cwe: match.cwe,
      owasp: 'A02:2021 Cryptographic Failures',
      location: `${match.source}:${match.line}`,
    }),
  );

  return { matches, findings };
}

/**
 * Recursively scans a local directory and optionally recent git history for secret leaks.
 * @param {string} rootDir
 * @param {{ includeGitHistory?: boolean, maxCommits?: number, maxFileSizeBytes?: number }} [options]
 */
export async function scanDirectory(rootDir, options = {}) {
  const resolvedRoot = path.resolve(rootDir);
  const includeGitHistory = Boolean(options.includeGitHistory);
  const maxCommits = Number.isInteger(options.maxCommits) && options.maxCommits > 0 ? options.maxCommits : 20;
  const maxFileSizeBytes = options.maxFileSizeBytes || 1024 * 1024;

  const stat = await fs.stat(resolvedRoot).catch(() => null);
  if (!stat || !stat.isDirectory()) {
    throw new Error(`Directory not found: "${resolvedRoot}"`);
  }

  let filesScanned = 0;
  let skippedFiles = 0;
  let commitsScanned = 0;
  const allMatches = [];
  const allFindings = [];

  async function walk(currentDir) {
    const entries = await fs.readdir(currentDir, { withFileTypes: true });
    for (const entry of entries) {
      if (entry.isSymbolicLink()) continue;
      const fullPath = path.join(currentDir, entry.name);

      if (entry.isDirectory()) {
        if (IGNORED_DIRS.has(entry.name)) continue;
        await walk(fullPath);
        continue;
      }

      if (!entry.isFile()) continue;

      const ext = path.extname(entry.name).toLowerCase();
      if (BINARY_EXTENSIONS.has(ext)) {
        skippedFiles += 1;
        continue;
      }

      const fileStat = await fs.stat(fullPath).catch(() => null);
      if (!fileStat || fileStat.size > maxFileSizeBytes || fileStat.size === 0) {
        skippedFiles += 1;
        continue;
      }

      const buffer = await fs.readFile(fullPath).catch(() => null);
      if (!buffer || buffer.includes(0)) {
        skippedFiles += 1;
        continue;
      }

      const relativePath = path.relative(resolvedRoot, fullPath).replace(/\\/g, '/');
      const baseName = entry.name.toLowerCase();
      if (
        (baseName === '.env' || (baseName.startsWith('.env.') && !/(?:example|sample|template)$/.test(baseName))) ||
        baseName === 'terraform.tfstate' ||
        baseName === '.htpasswd' ||
        baseName === 'id_rsa' ||
        baseName === 'id_ed25519' ||
        ext === '.pem' ||
        ext === '.key'
      ) {
        allFindings.push(
          createFinding({
            id: 'SEC-SENSITIVE-ARTIFACT-FILE',
            category: 'Secrets & Leaks',
            title: `Sensitive Secret / Key Artifact Present (${entry.name})`,
            severity: 'HIGH',
            description: `Potentially sensitive file "${relativePath}" exists inside the repository directory.`,
            evidence: `Artifact path: ${relativePath}`,
            remediation: 'Keep private key, env, and state files out of repositories and exclude them in .gitignore.',
            cwe: 'CWE-200',
            owasp: 'A02:2021 Cryptographic Failures',
            location: relativePath,
          }),
        );
      }

      filesScanned += 1;
      const result = scanText(buffer.toString('utf8'), { source: relativePath });
      allMatches.push(...result.matches);
      allFindings.push(...result.findings);
    }
  }

  await walk(resolvedRoot);

  if (includeGitHistory) {
    const gitHistory = await scanGitHistory(resolvedRoot, maxCommits);
    commitsScanned = gitHistory.commitsScanned;
    allMatches.push(...gitHistory.matches);
    allFindings.push(...gitHistory.findings);
  }

  return {
    rootDir: resolvedRoot,
    filesScanned,
    skippedFiles,
    commitsScanned,
    matches: allMatches,
    findings: allFindings,
  };
}

async function scanGitHistory(repoDir, maxCommits) {
  try {
    const { stdout } = await execFileAsync(
      'git',
      ['-C', repoDir, 'log', '-n', String(maxCommits), '-p', '--no-color'],
      { maxBuffer: 10 * 1024 * 1024 },
    );

    if (!stdout) return { commitsScanned: 0, matches: [], findings: [] };

    const commits = stdout.split(/^commit ([0-9a-f]{7,40})\b/m);
    const matches = [];
    const findings = [];
    let commitsScanned = 0;

    for (let i = 1; i < commits.length; i += 2) {
      const commitHash = commits[i].slice(0, 8);
      const diffBody = commits[i + 1] || '';
      commitsScanned += 1;

      // Only scan added lines (+) excluding diff metadata headers (+++)
      const addedLines = diffBody
        .split(/\r?\n/)
        .filter((line) => line.startsWith('+') && !line.startsWith('+++'))
        .map((line) => line.slice(1))
        .join('\n');

      if (!addedLines) continue;
      const res = scanText(addedLines, { source: `git:${commitHash}` });
      matches.push(...res.matches);
      findings.push(...res.findings);
    }

    return { commitsScanned, matches, findings };
  } catch {
    return { commitsScanned: 0, matches: [], findings: [] };
  }
}

/**
 * Scans currently staged Git changes (`git diff --cached`) for secret leaks (used by pre-commit hook).
 * @param {string} [repoDir='.']
 */
export async function scanStagedDiff(repoDir = '.') {
  const resolvedRoot = path.resolve(repoDir);
  const { stdout } = await execFileAsync(
    'git',
    ['-C', resolvedRoot, 'diff', '--cached', '--unified=0', '--no-color'],
    { maxBuffer: 10 * 1024 * 1024 },
  );

  if (!stdout || !stdout.trim()) {
    return {
      rootDir: resolvedRoot,
      filesScanned: 0,
      skippedFiles: 0,
      commitsScanned: 0,
      matches: [],
      findings: [],
    };
  }

  let currentFile = 'staged-diff';
  const stagedFiles = new Set();
  const matches = [];
  const findings = [];
  let lineBuffer = [];

  const flushFile = () => {
    if (lineBuffer.length === 0) return;
    const res = scanText(lineBuffer.join('\n'), { source: `staged:${currentFile}` });
    matches.push(...res.matches);
    findings.push(...res.findings);
    lineBuffer = [];
  };

  for (const line of stdout.split(/\r?\n/)) {
    if (line.startsWith('+++ b/')) {
      flushFile();
      currentFile = line.slice(6);
      stagedFiles.add(currentFile);
      continue;
    }
    if (line.startsWith('+') && !line.startsWith('+++')) {
      lineBuffer.push(line.slice(1));
    }
  }
  flushFile();

  return {
    rootDir: resolvedRoot,
    filesScanned: stagedFiles.size,
    skippedFiles: 0,
    commitsScanned: 0,
    matches,
    findings,
  };
}
