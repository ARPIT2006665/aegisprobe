import fs from 'node:fs/promises';
import path from 'node:path';
import { createFinding } from '../core/scoring.js';
import { auditIacContent } from './iacAuditor.js';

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

const JS_EXTENSIONS = new Set(['.js', '.mjs', '.cjs', '.ts', '.jsx', '.tsx']);
const PY_EXTENSIONS = new Set(['.py']);
const GO_EXTENSIONS = new Set(['.go']);
const JAVA_EXTENSIONS = new Set(['.java']);
const PHP_EXTENSIONS = new Set(['.php', '.phtml']);
const TEMPLATE_EXTENSIONS = new Set(['.html', '.j2', '.jinja', '.jinja2']);

const JS_SINKS = [
  {
    id: 'SAST-JS-CODE-EXEC',
    title: 'Dynamic JavaScript Code Execution Sink',
    severity: 'HIGH',
    cwe: 'CWE-94',
    pattern: /\b(?:eval|new\s+Function)\s*\(|vm\.runIn(?:New|This)?Context\s*\(/,
    remediation: 'Eliminate eval()/new Function()/vm.runInContext(); use safe JSON parsing or declarative logic.',
  },
  {
    id: 'SAST-JS-CMD-INJECTION',
    title: 'Potential OS Command Injection (child_process / shell)',
    severity: 'CRITICAL',
    cwe: 'CWE-78',
    requiresImport: /(?:['"](?:node:)?child_process['"])/,
    pattern: /(?:(?<![.\w$])(?:exec|execSync)|\b(?:child_process|cp)\.(?:exec|execSync))\s*\(|\bspawn(?:Sync)?\s*\([^)]*(?:['"](?:sh|bash|cmd(?:\.exe)?|powershell)['"]|shell\s*:\s*true)/,
    remediation: 'Use execFile/spawn with shell: false and pass arguments as a fixed array without shell interpolation.',
  },
  {
    id: 'SAST-JS-SQLI',
    title: 'Unsanitized SQL Query Construction',
    severity: 'CRITICAL',
    cwe: 'CWE-89',
    pattern: /\.(?:query|execute|raw|\$queryRawUnsafe|\$executeRawUnsafe)\s*\(\s*(?:`[^`]*\$\{[^}]+\}|['"][^'"]*\b(?:SELECT|INSERT|UPDATE|DELETE|DROP)\b[^'"]*['"]\s*\+)/i,
    remediation: 'Use parameterized queries / prepared statements instead of string concatenation or template interpolation.',
  },
  {
    id: 'SAST-JS-NOSQL-WHERE',
    title: 'MongoDB / NoSQL $where or Raw Request Query Object',
    severity: 'HIGH',
    cwe: 'CWE-943',
    pattern: /\$where\s*:|\.find(?:One)?\s*\(\s*req\.(?:body|query)\s*\)/,
    remediation: 'Avoid $where JavaScript evaluation and explicitly extract/validate scalar fields from req.body/req.query.',
  },
  {
    id: 'SAST-JS-DESERIALIZE',
    title: 'Unsafe Deserialization Sink (node-serialize / yaml.load)',
    severity: 'CRITICAL',
    cwe: 'CWE-502',
    pattern: /\bserialize\.unserialize\s*\(|\byaml\.load\s*\(/,
    remediation: 'Use JSON.parse() or js-yaml v4+ safe loading instead of unserialize()/unsafe yaml.load().',
  },
  {
    id: 'SAST-JS-PROTOTYPE-POLLUTION',
    title: 'Prototype Pollution Risk via Unvalidated Merge/Assign',
    severity: 'HIGH',
    cwe: 'CWE-1321',
    pattern: /\b(?:Object\.assign|_\.merge|_\.defaultsDeep|_\.set)\s*\([^)]*(?:req\.(?:body|query|params)|JSON\.parse\s*\()/,
    remediation: 'Validate input schemas, strip __proto__/constructor/prototype keys, or use Object.create(null).',
  },
  {
    id: 'SAST-JS-PATH-TRAVERSAL',
    title: 'Filesystem Access Using Express Request Input',
    severity: 'HIGH',
    cwe: 'CWE-22',
    pattern: /\b(?:fs\.(?:readFile|writeFile|createReadStream|unlink|rm)(?:Sync)?|res\.sendFile)\s*\([^)]*\breq\.(?:params|query|body)\b/,
    remediation: 'Resolve paths against an allowlisted root directory and enforce path.resolve(base, user).startsWith(base + path.sep).',
  },
  {
    id: 'SAST-JS-SSRF',
    title: 'Potential SSRF via Unvalidated Request URL',
    severity: 'HIGH',
    cwe: 'CWE-918',
    pattern: /\b(?:axios(?:\.\w+)?|fetch|got|https?\.get)\s*\(\s*(?:req\.(?:body|query|params)|`[^`]*\$\{req\.)/,
    remediation: 'Validate URL hostnames against an allowlist and block loopback/private/link-local IP ranges.',
  },
  {
    id: 'SAST-JS-OPEN-REDIRECT',
    title: 'Express Open Redirect With Request Input',
    severity: 'MEDIUM',
    cwe: 'CWE-601',
    pattern: /\bres\.redirect\s*\(\s*(?:req\.(?:query|body|params)|`[^`]*\$\{req\.)/,
    remediation: 'Permit only relative paths or strictly allowlisted hostnames before redirecting.',
  },
  {
    id: 'SAST-JS-CORS-WILDCARD-CREDS',
    title: 'Unsafe Express CORS Origin With Credentials',
    severity: 'HIGH',
    cwe: 'CWE-942',
    pattern: /\bcors\s*\(\s*\{[^}]*(?:origin\s*:\s*(?:['"]\*['"]|true)[^}]*credentials\s*:\s*true|credentials\s*:\s*true[^}]*origin\s*:\s*(?:['"]\*['"]|true))/,
    remediation: 'Specify an explicit array/function allowlist for CORS origin when credentials: true.',
  },
  {
    id: 'SAST-JS-DOM-XSS',
    title: 'Potential DOM XSS Sink Assignment',
    severity: 'HIGH',
    cwe: 'CWE-79',
    pattern: /\.(?:innerHTML|outerHTML)\s*\+?=\s*(?!['"`][^'"`]*['"`]\s*;?$)|\.insertAdjacentHTML\s*\([^,]+,\s*(?!['"][^'"]*['"]\s*\))|\bdocument\.(?:write|writeln)\s*\(/,
    remediation: 'Prefer textContent/createElement or sanitize HTML fragments with DOMPurify before DOM insertion.',
  },
];

const PY_SINKS = [
  {
    id: 'SAST-PY-CODE-EXEC',
    title: 'Dangerous Python Dynamic Execution Sink',
    severity: 'CRITICAL',
    cwe: 'CWE-94',
    pattern: /(?<!\.)\b(?:eval|exec|compile|__import__)\s*\(/,
    remediation: 'Avoid eval/exec/compile on untrusted input; use ast.literal_eval() or explicit dispatch tables.',
  },
  {
    id: 'SAST-PY-CMD-INJECTION',
    title: 'Python OS Command Injection / shell=True Sink',
    severity: 'CRITICAL',
    cwe: 'CWE-78',
    pattern: /\bos\.(?:system|popen)\s*\(|\bsubprocess\.(?:Popen|call|run|check_output|check_call)\s*\([^)]*shell\s*=\s*True/,
    remediation: 'Use subprocess.run([...], shell=False) with an argument list instead of shell=True or os.system().',
  },
  {
    id: 'SAST-PY-DESERIALIZE',
    title: 'Unsafe Python Deserialization (pickle / marshal / yaml.load)',
    severity: 'CRITICAL',
    cwe: 'CWE-502',
    pattern: /\b(?:c?[Pp]ickle|_pickle|marshal)\.loads?\s*\(|\byaml\.unsafe_load\s*\(|\byaml\.load\s*\((?![^)]*Loader\s*=\s*(?:yaml\.)?(?:SafeLoader|CSafeLoader))/,
    remediation: 'Replace pickle/marshal with json and pass Loader=yaml.SafeLoader (or yaml.safe_load).',
  },
  {
    id: 'SAST-PY-SSTI',
    title: 'Server-Side Template Injection Risk (render_template_string)',
    severity: 'CRITICAL',
    cwe: 'CWE-1336',
    pattern: /\brender_template_string\s*\(/,
    remediation: 'Render static template files via render_template() and pass variables as template context.',
  },
  {
    id: 'SAST-PY-SQLI',
    title: 'Python Unsanitized SQL Query Formatting',
    severity: 'CRITICAL',
    cwe: 'CWE-89',
    pattern: /\.(?:objects\.raw|execute)\s*\(\s*(?:f['"]|['"][^'"]*(?:%s|\{[^}]*\})[^'"]*['"]\s*(?:%|\.format\s*\()|['"][^'"]*['"]\s*\+)|\.extra\s*\(\s*(?:where|select)\s*=/,
    remediation: 'Pass bind parameters as a tuple/list argument to cursor.execute(sql, params).',
  },
  {
    id: 'SAST-PY-XSS',
    title: 'Python Unsafe HTML Bypass (mark_safe / Markup)',
    severity: 'HIGH',
    cwe: 'CWE-79',
    pattern: /\b(?:mark_safe|Markup)\s*\(/,
    remediation: 'Escape untrusted values with markupsafe.escape() / bleach before marking HTML safe.',
  },
  {
    id: 'SAST-PY-DJANGO-CSRF',
    title: 'Django CSRF Protection Disabled (@csrf_exempt)',
    severity: 'MEDIUM',
    cwe: 'CWE-352',
    pattern: /^\s*@csrf_exempt\b/,
    remediation: 'Remove @csrf_exempt on browser-reachable state-changing endpoints or require bearer token auth.',
  },
];

const GO_SINKS = [
  {
    id: 'SAST-GO-CMD-INJECTION',
    title: 'Go OS Command Injection via Shell or Dynamic Exec',
    severity: 'CRITICAL',
    cwe: 'CWE-78',
    pattern: /\bexec\.Command\s*\(\s*(?:["'](?:sh|bash|cmd(?:\.exe)?)["']|[a-zA-Z_]\w*\s*,)/,
    remediation: 'Invoke fixed binaries via exec.Command("binary", arg1, arg2) without passing a shell or user-controlled executable path.',
  },
  {
    id: 'SAST-GO-SQLI',
    title: 'Go Unsanitized SQL Query String Formatting',
    severity: 'CRITICAL',
    cwe: 'CWE-89',
    pattern: /\.(?:Query|QueryRow|Exec)\s*\(\s*(?:fmt\.Sprintf\s*\(|["'][^"']*\b(?:SELECT|INSERT|UPDATE|DELETE)\b[^"']*["']\s*\+)/i,
    remediation: 'Use parameterized SQL queries with placeholders ($1 or ?) instead of fmt.Sprintf or concatenation.',
  },
  {
    id: 'SAST-GO-TEMPLATE-XSS',
    title: 'Go html/template Unescaped template.HTML Cast',
    severity: 'HIGH',
    cwe: 'CWE-79',
    pattern: /\btemplate\.HTML\s*\(/,
    remediation: 'Avoid casting untrusted strings to template.HTML; let html/template apply contextual escaping.',
  },
];

const JAVA_SINKS = [
  {
    id: 'SAST-JAVA-CMD-INJECTION',
    title: 'Java OS Command Execution (Runtime.exec / ProcessBuilder)',
    severity: 'CRITICAL',
    cwe: 'CWE-78',
    pattern: /Runtime\.getRuntime\(\)\.exec\s*\(/,
    remediation: 'Use ProcessBuilder with a fixed argument array and validate inputs strictly.',
  },
  {
    id: 'SAST-JAVA-DESERIALIZE',
    title: 'Unsafe Java Deserialization (ObjectInputStream.readObject)',
    severity: 'CRITICAL',
    cwe: 'CWE-502',
    pattern: /\bObjectInputStream\b|\.readObject\s*\(/,
    remediation: 'Replace Java native serialization with JSON or use ObjectInputFilter allowlists.',
  },
  {
    id: 'SAST-JAVA-SQLI',
    title: 'Java JDBC Unparameterized Statement Query',
    severity: 'CRITICAL',
    cwe: 'CWE-89',
    pattern: /\.(?:executeQuery|executeUpdate|execute)\s*\(\s*["'][^"']*\b(?:SELECT|INSERT|UPDATE|DELETE)\b[^"']*["']\s*\+/i,
    remediation: 'Use PreparedStatement with bound ? parameters instead of concatenated Statement strings.',
  },
];

const PHP_SINKS = [
  {
    id: 'SAST-PHP-CMD-INJECTION',
    title: 'PHP OS Command Execution Sink (exec/system/shell_exec/passthru)',
    severity: 'CRITICAL',
    cwe: 'CWE-78',
    pattern: /\b(?:shell_exec|system|passthru|proc_open|popen)\s*\(|\bexec\s*\(\s*\$/,
    remediation: 'Eliminate shell calls on user input; use safe built-in PHP APIs or escapeshellarg().',
  },
  {
    id: 'SAST-PHP-DESERIALIZE',
    title: 'Unsafe PHP Object Deserialization (unserialize)',
    severity: 'CRITICAL',
    cwe: 'CWE-502',
    pattern: /\bunserialize\s*\(/,
    remediation: 'Use json_decode() instead of unserialize(), or pass ["allowed_classes" => false].',
  },
  {
    id: 'SAST-PHP-SQLI',
    title: 'PHP Superglobal Interpolated Into SQL Query',
    severity: 'CRITICAL',
    cwe: 'CWE-89',
    pattern: /\b(?:mysqli_query|mysql_query|pg_query)\s*\([^;]*\$_(?:GET|POST|REQUEST|COOKIE)\b/i,
    remediation: 'Use PDO or mysqli prepared statements with parameter binding.',
  },
];

function isCommentLine(line, ext) {
  const t = line.trim();
  if (!t) return true;
  if (t.includes('aegis-ignore')) return true;
  if (PY_EXTENSIONS.has(ext) || ext === '.yml' || ext === '.yaml') {
    return t.startsWith('#');
  }
  if (PHP_EXTENSIONS.has(ext) && t.startsWith('#')) return true;
  return t.startsWith('//') || t.startsWith('/*') || t.startsWith('*');
}

function looksLikeRegexOrRuleSpec(line) {
  const t = line.trim();
  return /^(?:pattern|remediation|title|description)\s*:/.test(t) || /new\s+RegExp\s*\(/.test(t);
}

/**
 * Audits a GitHub Actions workflow YAML file using indentation-aware line analysis (zero YAML dependency).
 * @param {string} content
 * @param {string} sourcePath
 */
export function scanGitHubWorkflow(content, sourcePath) {
  const findings = [];
  const lines = String(content || '').split(/\r?\n/);

  const hasPrTarget = /\bpull_request_target\b/.test(content);
  const hasPrTrigger = /\bpull_request(?:_target)?\b/.test(content);

  // 1. Pwn-request: pull_request_target + checkout of PR head
  if (
    hasPrTarget &&
    /\bref\s*:\s*['"]?\$\{\{\s*(?:github\.event\.pull_request\.head\.(?:sha|ref)|github\.head_ref)\s*\}\}/.test(content)
  ) {
    findings.push(
      createFinding({
        id: 'CICD-GHA-PWN-REQUEST',
        category: 'CI/CD Security',
        title: 'GitHub Actions pull_request_target Checks Out Untrusted PR Head',
        severity: 'CRITICAL',
        description: `Workflow "${sourcePath}" triggers on pull_request_target and checks out untrusted PR head code, exposing repository secrets and write GITHUB_TOKEN to forked PRs.`,
        evidence: `${sourcePath}: pull_request_target + actions/checkout PR head ref`,
        remediation: 'Use pull_request (unprivileged) or avoid checking out untrusted PR head code inside pull_request_target workflows.',
        cwe: 'CWE-829',
        owasp: 'A08:2021 Software and Data Integrity Failures',
        location: sourcePath,
      }),
    );
  }

  // 2. Permissive write-all token
  if (/^\s*permissions\s*:\s*write-all\b/m.test(content)) {
    findings.push(
      createFinding({
        id: 'CICD-GHA-PERMISSIVE-TOKEN',
        category: 'CI/CD Security',
        title: 'Overly Permissive GITHUB_TOKEN (permissions: write-all)',
        severity: 'HIGH',
        description: `Workflow "${sourcePath}" grants write-all permissions to GITHUB_TOKEN.`,
        evidence: `${sourcePath}: permissions: write-all`,
        remediation: 'Enforce least-privilege permissions (e.g., permissions: { contents: read }).',
        cwe: 'CWE-269',
        owasp: 'A01:2021 Broken Access Control',
        location: sourcePath,
      }),
    );
  }

  // 3. Self-hosted runner on PR triggers
  if (hasPrTrigger && /^\s*runs-on\s*:.*self-hosted/m.test(content)) {
    findings.push(
      createFinding({
        id: 'CICD-GHA-SELF-HOSTED-PR',
        category: 'CI/CD Security',
        title: 'Self-Hosted Runner Exposed to Pull Request Triggers',
        severity: 'HIGH',
        description: `Workflow "${sourcePath}" runs pull request jobs on a self-hosted runner, risking persistent runner compromise.`,
        evidence: `${sourcePath}: runs-on self-hosted with pull_request trigger`,
        remediation: 'Use GitHub-hosted ephemeral runners for public/fork pull request workflows.',
        cwe: 'CWE-284',
        location: sourcePath,
      }),
    );
  }

  // 4. Line-level checks inside uses: and run: blocks
  let inRunBlock = false;
  let runIndent = 0;

  for (let i = 0; i < lines.length; i++) {
    const line = lines[i];
    const lineNum = i + 1;
    const trimmed = line.trim();
    if (!trimmed || trimmed.startsWith('#') || trimmed.includes('aegis-ignore')) continue;

    const indent = line.search(/\S/);
    if (inRunBlock && indent <= runIndent && !/^-?\s*run\s*:/.test(trimmed)) {
      inRunBlock = false;
    }

    // Unpinned third-party uses: owner/repo@ref
    const usesMatch = line.match(/^\s*-?\s*uses\s*:\s*['"]?([A-Za-z0-9_.-]+\/[A-Za-z0-9_./-]+)@([^\s#'"]+)/);
    if (usesMatch) {
      const action = usesMatch[1];
      const ref = usesMatch[2];
      if (!/^[0-9a-f]{40}$/i.test(ref)) {
        const isBranch = /^(?:main|master|dev|develop|HEAD)$/i.test(ref);
        const isOfficial = action.startsWith('actions/') || action.startsWith('github/');
        if (isBranch || !isOfficial) {
          findings.push(
            createFinding({
              id: 'CICD-GHA-UNPINNED-ACTION',
              category: 'CI/CD Security',
              title: `Unpinned GitHub Action Reference (${action}@${ref})`,
              severity: isBranch ? 'HIGH' : 'MEDIUM',
              description: `Action "${action}@${ref}" uses a mutable branch/tag instead of an immutable 40-char commit SHA.`,
              evidence: `${sourcePath}:${lineNum} | uses: ${action}@${ref}`,
              remediation: `Pin "${action}" to a full 40-character commit SHA (e.g. ${action}@<commit-sha> # ${ref}).`,
              cwe: 'CWE-829',
              owasp: 'A08:2021 Software and Data Integrity Failures',
              location: `${sourcePath}:${lineNum}`,
            }),
          );
        }
      }
    }

    const runInline = line.match(/^\s*-?\s*run\s*:\s*(.*)$/);
    if (runInline) {
      const rest = runInline[1].trim();
      if (rest === '|' || rest === '>' || rest === '|-' || rest === '>-') {
        inRunBlock = true;
        runIndent = indent;
        continue;
      }
      checkRunLine(rest, lineNum, sourcePath, findings);
      continue;
    }

    if (inRunBlock) {
      checkRunLine(trimmed, lineNum, sourcePath, findings);
    }
  }

  return findings;
}

function checkRunLine(text, lineNum, sourcePath, findings) {
  if (
    /\$\{\{\s*(?:github\.event\.(?:issue|pull_request|comment|review|review_comment|discussion|commits|head_commit|workflow_run|pages)[^}]*|github\.head_ref)\s*\}\}/.test(
      text,
    )
  ) {
    findings.push(
      createFinding({
        id: 'CICD-GHA-SCRIPT-INJECTION',
        category: 'CI/CD Security',
        title: 'GitHub Actions Script Injection via Untrusted Event Expression',
        severity: 'HIGH',
        description: 'Untrusted ${{ github.event.* }} or ${{ github.head_ref }} expression interpolated directly inside a shell run: step.',
        evidence: `${sourcePath}:${lineNum} | ${text.slice(0, 140)}`,
        remediation: 'Bind untrusted event expressions to an intermediate env: variable and quote "$ENV_VAR" in shell.',
        cwe: 'CWE-78',
        owasp: 'A03:2021 Injection',
        location: `${sourcePath}:${lineNum}`,
      }),
    );
  }

  if (/::(?:set-output|set-env|add-path)\b/.test(text)) {
    findings.push(
      createFinding({
        id: 'CICD-GHA-WORKFLOW-CMD-INJECTION',
        category: 'CI/CD Security',
        title: 'Deprecated / Unsafe Workflow Command (::set-env / ::set-output)',
        severity: 'HIGH',
        description: 'Legacy workflow commands (::set-env, ::set-output, ::add-path) are vulnerable to stdout log injection.',
        evidence: `${sourcePath}:${lineNum} | ${text.slice(0, 140)}`,
        remediation: 'Write sanitized outputs to "$GITHUB_OUTPUT" or "$GITHUB_ENV" using heredoc delimiters.',
        cwe: 'CWE-78',
        location: `${sourcePath}:${lineNum}`,
      }),
    );
  }

  if (/(?:echo|printf|printenv|\benv\b)[^\n]*\$\{\{\s*secrets\.[A-Z0-9_]+/i.test(text)) {
    findings.push(
      createFinding({
        id: 'CICD-GHA-SECRET-EXFIL',
        category: 'CI/CD Security',
        title: 'Potential Secret Exposure in Workflow Shell Command',
        severity: 'HIGH',
        description: 'Workflow step prints or echoes a GitHub Actions secret expression.',
        evidence: `${sourcePath}:${lineNum} | ${text.slice(0, 120)}`,
        remediation: 'Never echo or print ${{ secrets.* }} values in workflow steps.',
        cwe: 'CWE-200',
        location: `${sourcePath}:${lineNum}`,
      }),
    );
  }
}

/**
 * Scans a single source file (JS/TS, Python, Jinja/HTML template, or GitHub Actions workflow) for static flaws.
 * @param {string} content
 * @param {string} sourcePath
 */
export function scanSourceCode(content, sourcePath) {
  const normalized = String(sourcePath || '').replace(/\\/g, '/');
  const ext = path.extname(normalized).toLowerCase();

  if (normalized.includes('.github/workflows/') && (ext === '.yml' || ext === '.yaml')) {
    return scanGitHubWorkflow(content, normalized);
  }

  const baseLower = path.basename(normalized).toLowerCase();
  if (
    baseLower === 'dockerfile' ||
    baseLower.startsWith('dockerfile.') ||
    baseLower.endsWith('.dockerfile') ||
    ext === '.tf' ||
    ext === '.tfvars' ||
    ext === '.yml' ||
    ext === '.yaml'
  ) {
    return auditIacContent(content, normalized);
  }

  const lines = String(content || '').split(/\r?\n/);
  const findings = [];

  if (TEMPLATE_EXTENSIONS.has(ext)) {
    for (let i = 0; i < lines.length; i++) {
      const line = lines[i];
      if (line.includes('aegis-ignore')) continue;
      if (/\{\{[^}]*\|\s*safe\s*\}\}|\{%\s*autoescape\s+off\s*%\}/.test(line)) {
        findings.push(
          createFinding({
            id: 'SAST-PY-TEMPLATE-UNSAFE',
            category: 'SAST Code Security',
            title: 'Template Auto-Escaping Disabled (|safe / autoescape off)',
            severity: 'HIGH',
            description: 'Disabling template HTML escaping exposes rendered output to Cross-Site Scripting (XSS).',
            evidence: `${normalized}:${i + 1} | ${line.trim().slice(0, 140)}`,
            remediation: 'Remove |safe / autoescape off and sanitize HTML explicitly if markup rendering is required.',
            cwe: 'CWE-79',
            owasp: 'A03:2021 Injection',
            location: `${normalized}:${i + 1}`,
          }),
        );
      }
    }
    return findings;
  }

  const rules = JS_EXTENSIONS.has(ext)
    ? JS_SINKS
    : PY_EXTENSIONS.has(ext)
      ? PY_SINKS
      : GO_EXTENSIONS.has(ext)
        ? GO_SINKS
        : JAVA_EXTENSIONS.has(ext)
          ? JAVA_SINKS
          : PHP_EXTENSIONS.has(ext)
            ? PHP_SINKS
            : [];
  if (rules.length === 0) return findings;

  for (const rule of rules) {
    if (rule.requiresImport && !rule.requiresImport.test(content)) {
      continue;
    }

    for (let i = 0; i < lines.length; i++) {
      const line = lines[i];
      if (isCommentLine(line, ext) || looksLikeRegexOrRuleSpec(line)) continue;

      if (rule.pattern.test(line)) {
        findings.push(
          createFinding({
            id: rule.id,
            category: 'SAST Code Security',
            title: rule.title,
            severity: rule.severity,
            description: `${rule.title} detected in ${normalized} at line ${i + 1}.`,
            evidence: `${normalized}:${i + 1} | ${line.trim().slice(0, 140)}`,
            remediation: rule.remediation,
            cwe: rule.cwe,
            owasp: 'A03:2021 Injection',
            location: `${normalized}:${i + 1}`,
          }),
        );
      }
    }
  }

  return findings;
}

/**
 * Recursively scans a codebase directory for SAST code vulnerabilities and CI/CD workflow issues.
 * @param {string} rootDir
 * @param {{ includeTests?: boolean, maxFileSizeBytes?: number }} [options]
 */
export async function scanSastDirectory(rootDir, options = {}) {
  const resolvedRoot = path.resolve(rootDir || '.');
  const includeTests = Boolean(options.includeTests);
  const maxFileSizeBytes = options.maxFileSizeBytes || 512 * 1024;

  const stat = await fs.stat(resolvedRoot).catch(() => null);
  if (!stat || !stat.isDirectory()) {
    throw new Error(`Directory not found: "${resolvedRoot}"`);
  }

  let filesScanned = 0;
  const findings = [];

  async function walk(currentDir) {
    const entries = await fs.readdir(currentDir, { withFileTypes: true });
    for (const entry of entries) {
      if (entry.isSymbolicLink()) continue;
      const fullPath = path.join(currentDir, entry.name);

      if (entry.isDirectory()) {
        if (entry.name === '.github') {
          await walk(fullPath);
          continue;
        }
        if (IGNORED_DIRS.has(entry.name) || entry.name.startsWith('.')) continue;
        if (!includeTests && (entry.name === 'test' || entry.name === 'tests' || entry.name === '__tests__')) continue;
        await walk(fullPath);
        continue;
      }

      if (!entry.isFile()) continue;
      const relPath = path.relative(resolvedRoot, fullPath).replace(/\\/g, '/');
      if (relPath.endsWith('.min.js')) continue;
      if (!includeTests && /\.(?:test|spec)\.[jt]sx?$/i.test(entry.name)) continue;

      const ext = path.extname(entry.name).toLowerCase();
      const baseLower = entry.name.toLowerCase();
      const isWorkflow = relPath.includes('.github/workflows/') && (ext === '.yml' || ext === '.yaml');
      const isIac =
        baseLower === 'dockerfile' ||
        baseLower.startsWith('dockerfile.') ||
        baseLower.endsWith('.dockerfile') ||
        ext === '.tf' ||
        ext === '.tfvars' ||
        ext === '.yml' ||
        ext === '.yaml';
      if (
        !isWorkflow &&
        !isIac &&
        !JS_EXTENSIONS.has(ext) &&
        !PY_EXTENSIONS.has(ext) &&
        !GO_EXTENSIONS.has(ext) &&
        !JAVA_EXTENSIONS.has(ext) &&
        !PHP_EXTENSIONS.has(ext) &&
        !TEMPLATE_EXTENSIONS.has(ext)
      ) {
        continue;
      }

      const fileStat = await fs.stat(fullPath).catch(() => null);
      if (!fileStat || fileStat.size === 0 || fileStat.size > maxFileSizeBytes) continue;

      const content = await fs.readFile(fullPath, 'utf8').catch(() => null);
      if (!content) continue;

      filesScanned += 1;
      findings.push(...scanSourceCode(content, relPath));
    }
  }

  await walk(resolvedRoot);

  return {
    rootDir: resolvedRoot,
    filesScanned,
    findings,
  };
}
