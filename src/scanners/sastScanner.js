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
const SOLIDITY_EXTENSIONS = new Set(['.sol']);
const CSHARP_EXTENSIONS = new Set(['.cs']);
const RUBY_EXTENSIONS = new Set(['.rb']);
const TEMPLATE_EXTENSIONS = new Set(['.html', '.j2', '.jinja', '.jinja2']);

const JS_SINKS = [
  {
    id: 'SAST-JS-CODE-EXEC',
    title: 'Dynamic JavaScript Code Execution Sink',
    severity: 'HIGH',
    cwe: 'CWE-94',
    ignoreStringLiterals: true,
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
    ignoreStringLiterals: true,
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
  {
    id: 'SAST-JS-TLS-BYPASS',
    title: 'TLS Certificate Verification Disabled (rejectUnauthorized / NODE_TLS)',
    severity: 'HIGH',
    cwe: 'CWE-295',
    pattern: /NODE_TLS_REJECT_UNAUTHORIZED\s*=\s*['"]0['"]|\brejectUnauthorized\s*:\s*false\b/,
    remediation: 'Keep TLS certificate verification enabled in production; configure custom CA trust stores instead.',
  },
  {
    id: 'SAST-JS-XXE',
    title: 'XML External Entity (XXE) Processing Enabled (noent: true)',
    severity: 'HIGH',
    cwe: 'CWE-611',
    pattern: /\blibxmljs\.parseXml(?:String)?\s*\([^)]*noent\s*:\s*true/,
    remediation: 'Disable external entity expansion (noent: false) when parsing untrusted XML.',
  },
  {
    id: 'SAST-JS-JWT-NO-VERIFY',
    title: 'Unverified JWT Decode or Algorithm "none" Allowed',
    severity: 'HIGH',
    cwe: 'CWE-347',
    pattern: /\bjwt\.decode\s*\(|\bjwt\.verify\s*\([^)]*algorithms\s*:\s*\[[^\]]*['"]none['"]/i,
    remediation: 'Always use jwt.verify() with an explicit asymmetric/strong HMAC algorithms allowlist (never "none").',
  },
  {
    id: 'SAST-JS-WEAK-CRYPTO',
    title: 'Weak or Deprecated Cryptographic Primitive (createCipher / MD5 / SHA1)',
    severity: 'MEDIUM',
    cwe: 'CWE-327',
    pattern: /\bcrypto\.createCipher\s*\(|\bcrypto\.createHash\s*\(\s*['"](?:md5|sha1)['"]\s*\)/,
    remediation: 'Use createCipheriv with AES-256-GCM and SHA-256/SHA-512 (or Argon2/scrypt/bcrypt for passwords).',
  },
  {
    id: 'SAST-JS-SSTI',
    title: 'Server-Side Template Injection Risk With Request Input',
    severity: 'CRITICAL',
    cwe: 'CWE-1336',
    pattern: /\b(?:ejs|pug|jade|nunjucks|handlebars|mustache)\.(?:render|renderString|compile)\s*\([^)]*(?:req\.(?:body|query|params)|`[^`]*\$\{req\.)/,
    remediation: 'Compile static template files and pass untrusted data strictly as template context variables.',
  },
  {
    id: 'SAST-JS-REDOS',
    title: 'Dynamic RegExp Constructed From Request Input (ReDoS Risk)',
    severity: 'MEDIUM',
    cwe: 'CWE-1333',
    pattern: /\bnew\s+RegExp\s*\(\s*(?:req\.(?:query|body|params)|`[^`]*\$\{req\.)/,
    remediation: 'Escape regex metacharacters or avoid constructing RegExp patterns from untrusted input.',
  },
];

const PY_SINKS = [
  {
    id: 'SAST-PY-CODE-EXEC',
    title: 'Dangerous Python Dynamic Execution Sink',
    severity: 'CRITICAL',
    cwe: 'CWE-94',
    ignoreStringLiterals: true,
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
    ignoreStringLiterals: true,
    pattern: /\b(?:c?[Pp]ickle|_pickle|marshal)\.loads?\s*\(|\byaml\.unsafe_load\s*\(|\byaml\.load\s*\((?![^)]*Loader\s*=\s*(?:yaml\.)?(?:SafeLoader|CSafeLoader))/,
    remediation: 'Replace pickle/marshal with json and pass Loader=yaml.SafeLoader (or yaml.safe_load).',
  },
  {
    id: 'SAST-PY-SSTI',
    title: 'Server-Side Template Injection Risk (render_template_string)',
    severity: 'CRITICAL',
    cwe: 'CWE-1336',
    ignoreStringLiterals: true,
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
  {
    id: 'SAST-PY-SSRF',
    title: 'Python Potential SSRF Using Flask/Django Request Input',
    severity: 'HIGH',
    cwe: 'CWE-918',
    pattern: /\brequests\.(?:get|post|put|delete|head|request)\s*\([^)]*request\.(?:args|form|json|values)/,
    remediation: 'Validate target URLs against an explicit host allowlist and block loopback/private IP ranges.',
  },
  {
    id: 'SAST-PY-PATH-TRAVERSAL',
    title: 'Python File Access Using Untrusted Request Parameter',
    severity: 'HIGH',
    cwe: 'CWE-22',
    pattern: /\b(?:open|send_file|send_from_directory)\s*\([^)]*request\.(?:args|form|json|values)/,
    remediation: 'Use werkzeug.utils.secure_filename() and verify resolved paths stay inside an allowed root directory.',
  },
  {
    id: 'SAST-PY-XXE',
    title: 'Python Unsafe XML Parser Vulnerable to XXE / Billion Laughs',
    severity: 'HIGH',
    cwe: 'CWE-611',
    pattern: /\b(?:xml\.etree\.ElementTree|ET|lxml\.etree|minidom|pulldom)\.(?:parse|fromstring)\s*\(/,
    remediation: 'Use defusedxml instead of standard-library xml.etree/minidom/lxml defaults for untrusted XML.',
  },
  {
    id: 'SAST-PY-TLS-BYPASS',
    title: 'Python TLS Certificate Verification Disabled (verify=False)',
    severity: 'HIGH',
    cwe: 'CWE-295',
    pattern: /\brequests\.\w+\s*\([^\n]*\bverify\s*=\s*False\b|\bssl\._create_unverified_context\b/,
    remediation: 'Enable TLS certificate validation (verify=True) and pass a trusted CA bundle when needed.',
  },
  {
    id: 'SAST-PY-WEAK-HASH',
    title: 'Weak Cryptographic Hash Function (MD5 / SHA1)',
    severity: 'MEDIUM',
    cwe: 'CWE-327',
    pattern: /\bhashlib\.(?:md5|sha1)\s*\(/,
    remediation: 'Use SHA-256/SHA-512 for integrity checks and Argon2/bcrypt/scrypt for password hashing.',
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
  {
    id: 'SAST-GO-TLS-BYPASS',
    title: 'Go TLS Certificate Verification Disabled (InsecureSkipVerify: true)',
    severity: 'HIGH',
    cwe: 'CWE-295',
    pattern: /\bInsecureSkipVerify\s*:\s*true\b/,
    remediation: 'Remove InsecureSkipVerify: true and configure tls.Config.RootCAs with trusted certificates.',
  },
  {
    id: 'SAST-GO-SSRF',
    title: 'Go Potential SSRF via Unvalidated HTTP Request Target',
    severity: 'HIGH',
    cwe: 'CWE-918',
    pattern: /\bhttp\.(?:Get|Post|NewRequest)\s*\([^)]*(?:r\.URL\.Query|r\.FormValue|fmt\.Sprintf)/,
    remediation: 'Validate target URL schemes and hostnames against an allowlist and block private/metadata IPs.',
  },
  {
    id: 'SAST-GO-PATH-TRAVERSAL',
    title: 'Go Filesystem Read Using Untrusted Request Input',
    severity: 'HIGH',
    cwe: 'CWE-22',
    pattern: /\b(?:os\.Open|os\.ReadFile|ioutil\.ReadFile)\s*\([^)]*(?:r\.URL\.Query|r\.FormValue)/,
    remediation: 'Clean paths with filepath.Base() and verify filepath.Clean stays within an expected root directory.',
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
  {
    id: 'SAST-JAVA-XXE',
    title: 'Java XML Parser Potential XXE Risk (DocumentBuilderFactory / SAXParserFactory)',
    severity: 'HIGH',
    cwe: 'CWE-611',
    pattern: /\b(?:DocumentBuilderFactory|SAXParserFactory)\.newInstance\s*\(/,
    remediation: 'Enable http://apache.org/xml/features/disallow-doctype-decl on XML factories before parsing.',
  },
  {
    id: 'SAST-JAVA-TLS-BYPASS',
    title: 'Java Hostname / Certificate Verification Bypass',
    severity: 'HIGH',
    cwe: 'CWE-295',
    pattern: /\b(?:ALLOW_ALL_HOSTNAME_VERIFIER|NoopHostnameVerifier)\b/,
    remediation: 'Use standard TLS hostname and certificate validation instead of NoopHostnameVerifier.',
  },
  {
    id: 'SAST-JAVA-SSRF',
    title: 'Java Potential SSRF via Request-Controlled URL',
    severity: 'HIGH',
    cwe: 'CWE-918',
    pattern: /\bnew\s+URL\s*\([^)]*request\.getParameter\s*\(/,
    remediation: 'Validate URL hostnames and resolved IPs against an explicit allowlist prior to opening connections.',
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
  {
    id: 'SAST-PHP-LFI',
    title: 'PHP Local/Remote File Inclusion Using Superglobal',
    severity: 'CRITICAL',
    cwe: 'CWE-98',
    pattern: /\b(?:include|include_once|require|require_once)\s*\(?\s*\$_(?:GET|POST|REQUEST|COOKIE)\b/,
    remediation: 'Never include user-controlled paths; map page identifiers through a strict static allowlist.',
  },
  {
    id: 'SAST-PHP-XSS',
    title: 'PHP Unescaped Superglobal Output (XSS)',
    severity: 'HIGH',
    cwe: 'CWE-79',
    pattern: /\b(?:echo|print)\s+[^;]*\$_(?:GET|POST|REQUEST|COOKIE)\b/,
    remediation: 'Wrap output in htmlspecialchars($val, ENT_QUOTES, "UTF-8").',
  },
  {
    id: 'SAST-PHP-SSRF',
    title: 'PHP Potential SSRF via Superglobal URL Fetch',
    severity: 'HIGH',
    cwe: 'CWE-918',
    pattern: /\b(?:file_get_contents|curl_init)\s*\(\s*\$_(?:GET|POST|REQUEST)\b/,
    remediation: 'Validate URL scheme/host against an allowlist and block internal/private IP addresses.',
  },
];

const SOLIDITY_SINKS = [
  {
    id: 'SAST-SOL-TX-ORIGIN',
    title: 'Solidity Authorization Using Phishable tx.origin',
    severity: 'HIGH',
    cwe: 'CWE-287',
    pattern: /\brequire\s*\(\s*tx\.origin\b|tx\.origin\s*==/i,
    remediation: 'Use `msg.sender` instead of `tx.origin` for contract authorization checks.',
  },
  {
    id: 'SAST-SOL-UNCHECKED-DELEGATECALL',
    title: 'Solidity Dangerous delegatecall / selfdestruct Usage',
    severity: 'CRITICAL',
    cwe: 'CWE-829',
    pattern: /\.delegatecall\s*\(|\bselfdestruct\s*\(/,
    remediation: 'Restrict delegatecall target addresses to immutable trusted implementations and avoid selfdestruct.',
  },
  {
    id: 'SAST-SOL-WEAK-RANDOMNESS',
    title: 'Solidity Predictable On-Chain Randomness (block.timestamp / blockhash)',
    severity: 'MEDIUM',
    cwe: 'CWE-330',
    pattern: /\bkeccak256\s*\([^;]*(?:block\.timestamp|block\.difficulty|block\.prevrandao|blockhash)/,
    remediation: 'Use a verifiable randomness oracle (e.g., Chainlink VRF) instead of block variables.',
  },
  {
    id: 'SAST-SOL-LOW-LEVEL-CALL',
    title: 'Solidity Low-Level .call{value:} Ether Transfer (Review Reentrancy)',
    severity: 'HIGH',
    cwe: 'CWE-841',
    pattern: /\.call\s*\{\s*value\s*:/,
    remediation: 'Follow Checks-Effects-Interactions (update balances before external call) and apply ReentrancyGuard.',
  },
];

const CSHARP_SINKS = [
  {
    id: 'SAST-CS-DESERIALIZE',
    title: 'Unsafe .NET BinaryFormatter / NetDataContractSerializer',
    severity: 'CRITICAL',
    cwe: 'CWE-502',
    pattern: /\b(?:BinaryFormatter|NetDataContractSerializer|SoapFormatter)\b[\s\S]*\.Deserialize\s*\(|\bnew\s+(?:BinaryFormatter|NetDataContractSerializer)\s*\(/,
    remediation: 'Migrate away from BinaryFormatter to System.Text.Json with strict DTO schemas.',
  },
  {
    id: 'SAST-CS-CMD-INJECTION',
    title: 'C# OS Command Execution (Process.Start)',
    severity: 'HIGH',
    cwe: 'CWE-78',
    pattern: /\bProcess\.Start\s*\(/,
    remediation: 'Use ProcessStartInfo with UseShellExecute = false and ArgumentList collection.',
  },
  {
    id: 'SAST-CS-SQLI',
    title: 'C# Unparameterized SqlCommand Query Concatenation',
    severity: 'CRITICAL',
    cwe: 'CWE-89',
    pattern: /\bnew\s+SqlCommand\s*\(\s*(?:\$"|["'][^"']*\b(?:SELECT|INSERT|UPDATE|DELETE)\b[^"']*["']\s*\+)/i,
    remediation: 'Use SqlCommand with SqlParameter (@param) bindings.',
  },
  {
    id: 'SAST-CS-XXE',
    title: 'C# Unsafe XML DTD Processing / XmlTextReader XXE Risk',
    severity: 'HIGH',
    cwe: 'CWE-611',
    pattern: /\b(?:XmlTextReader|DtdProcessing\.Parse)\b/,
    remediation: 'Use XmlReader with XmlReaderSettings { DtdProcessing = DtdProcessing.Prohibit }.',
  },
  {
    id: 'SAST-CS-TLS-BYPASS',
    title: 'C# TLS Certificate Validation Bypass Callback',
    severity: 'HIGH',
    cwe: 'CWE-295',
    pattern: /ServerCertificateValidationCallback\s*\+?=.*=>\s*true\b/,
    remediation: 'Never unconditionally return true from ServerCertificateValidationCallback.',
  },
];

const RUBY_SINKS = [
  {
    id: 'SAST-RB-DESERIALIZE',
    title: 'Unsafe Ruby Deserialization (Marshal.load / YAML.load)',
    severity: 'CRITICAL',
    cwe: 'CWE-502',
    pattern: /\b(?:Marshal\.load|YAML\.load)\s*\(/,
    remediation: 'Use JSON.parse or YAML.safe_load instead of Marshal.load / unsafe YAML.load.',
  },
  {
    id: 'SAST-RB-XSS',
    title: 'Rails Unsafe HTML Rendering (.html_safe / raw)',
    severity: 'HIGH',
    cwe: 'CWE-79',
    pattern: /\.html_safe\b|\brender\s+inline\s*:/,
    remediation: 'Remove .html_safe / render inline: on untrusted data and rely on ERB auto-escaping.',
  },
  {
    id: 'SAST-RB-CMD-INJECTION',
    title: 'Ruby OS Command Injection With User/Interpolated Input',
    severity: 'CRITICAL',
    cwe: 'CWE-78',
    pattern: /\b(?:system|exec)\s*\([^)]*(?:params\[|#\{)/,
    remediation: 'Pass executable and arguments separately: system("cmd", arg1, arg2).',
  },
  {
    id: 'SAST-RB-MASS-ASSIGNMENT',
    title: 'Rails Unrestricted Mass Assignment (.permit!)',
    severity: 'HIGH',
    cwe: 'CWE-915',
    pattern: /\.permit!/,
    remediation: 'Explicitly allowlist permitted parameter attributes using params.require(...).permit(:field1, :field2).',
  },
];

function buildNonCommentLineMask(lines, ext) {
  const isPy = PY_EXTENSIONS.has(ext);
  let inBlockComment = false;
  let pyDocDelim = null;
  return lines.map((rawLine) => {
    const t = rawLine.trim();
    if (!t || t.includes('aegis-ignore')) return false;

    if (isPy) {
      if (t.startsWith('#')) return false;
      const tripleMatches = t.match(/"""|'''/g) || [];
      if (pyDocDelim) {
        if (t.includes(pyDocDelim)) pyDocDelim = null;
        return false;
      }
      if (tripleMatches.length === 1) {
        pyDocDelim = tripleMatches[0];
        return false;
      }
      if (tripleMatches.length >= 2 && (t.startsWith('"""') || t.startsWith("'''"))) {
        return false;
      }
      return true;
    }

    if (inBlockComment) {
      const endIdx = rawLine.indexOf('*/');
      if (endIdx !== -1) inBlockComment = false;
      return false;
    }
    if (t.startsWith('/*')) {
      if (!t.includes('*/', 2)) inBlockComment = true;
      return false;
    }
    if (t.startsWith('//') || t.startsWith('*')) return false;
    return true;
  });
}

function stripQuotedStrings(line) {
  return String(line || '')
    .replace(/(["'`])(?:\\.|(?!\1).)*\1/g, '""');
}

function scanTaintFlows(lines, codeMask, ext, normalized, content) {
  const findings = [];
  const isJs = JS_EXTENSIONS.has(ext);
  const isPy = PY_EXTENSIONS.has(ext);
  if (!isJs && !isPy) return findings;

  const hasChildProcImport = isJs ? /(?:['"](?:node:)?child_process['"])/.test(content) : false;
  const tainted = new Map();
  const sanitizerRe = /\b(?:parseInt|Number|Boolean|encodeURIComponent|escapeHtml|sanitize|basename|int|float|shlex\.quote|markupsafe\.escape)\s*\(/;

  for (let i = 0; i < lines.length; i++) {
    if (!codeMask[i]) continue;
    const line = lines[i];
    const lineNum = i + 1;
    if (looksLikeRegexOrRuleSpec(line)) continue;

    // Reset function-local taint on new top-level function boundary
    if (/^\s*(?:export\s+)?(?:async\s+)?function\s+\w+|^\s*def\s+\w+/.test(line)) {
      tainted.clear();
    }

    // Detect taint sources + 1-hop taint propagation (e.g., const q = `SELECT ... ${taintedId}`)
    let assignedVarThisLine = null;
    if (isJs) {
      const assign = line.match(/^\s*(?:const|let|var)\s+([A-Za-z_$][\w$]*)\s*=\s*([^;]+)/);
      if (assign) {
        const [, varName, rhs] = assign;
        if (/\breq\.(?:query|body|params|headers)\b/.test(rhs) && !sanitizerRe.test(rhs)) {
          tainted.set(varName, { line: lineNum, expr: rhs.trim().slice(0, 60) });
          continue;
        }
        if (sanitizerRe.test(rhs)) {
          tainted.delete(varName);
        } else {
          const propagatedFrom = Array.from(tainted.entries()).find(([tv]) => new RegExp(`\\b${tv.replace(/\$/g, '\\$')}\\b`).test(rhs));
          if (propagatedFrom) {
            tainted.set(varName, { line: propagatedFrom[1].line, expr: `${propagatedFrom[0]} -> ${varName}` });
            assignedVarThisLine = varName;
          }
        }
      }
      const destruct = line.match(/^\s*(?:const|let|var)\s+\{([^}]+)\}\s*=\s*req\.(?:query|body|params)\b/);
      if (destruct) {
        for (const rawField of destruct[1].split(',')) {
          const cleanVar = rawField.split(':')[0].split('=')[0].trim();
          if (/^[A-Za-z_$][\w$]*$/.test(cleanVar)) {
            tainted.set(cleanVar, { line: lineNum, expr: 'req.query/body/params' });
          }
        }
        continue;
      }
    } else if (isPy) {
      const pyAssign = line.match(/^\s*([A-Za-z_]\w*)\s*=\s*(.+)$/);
      if (pyAssign) {
        const [, varName, rhs] = pyAssign;
        if (/\brequest\.(?:args|form|json|values|headers)\b/.test(rhs) && !sanitizerRe.test(rhs)) {
          tainted.set(varName, { line: lineNum, expr: rhs.trim().slice(0, 60) });
          continue;
        }
        if (sanitizerRe.test(rhs)) {
          tainted.delete(varName);
        } else {
          const propagatedFrom = Array.from(tainted.entries()).find(([tv]) => new RegExp(`\\b${tv}\\b`).test(rhs));
          if (propagatedFrom) {
            tainted.set(varName, { line: propagatedFrom[1].line, expr: `${propagatedFrom[0]} -> ${varName}` });
            assignedVarThisLine = varName;
          }
        }
      }
    }

    if (tainted.size === 0) continue;

    for (const [varName, src] of tainted.entries()) {
      if (varName === assignedVarThisLine) continue;
      const varUse = new RegExp(`\\b${varName.replace(/\$/g, '\\$')}\\b`);
      if (!varUse.test(line)) continue;

      let sinkMatch = null;
      if (isJs) {
        // Avoid duplicating single-line direct req.* findings
        if (/\breq\.(?:query|body|params)\b/.test(line)) continue;
        if (new RegExp(`\\.(?:query|execute|raw|\\$queryRawUnsafe|\\$executeRawUnsafe)\\s*\\([^)]*\\b${varName}\\b`).test(line)) {
          sinkMatch = { sink: 'SQL query sink', id: 'SAST-TAINT-JS-SQLI', cwe: 'CWE-89', sev: 'CRITICAL' };
        } else if (hasChildProcImport && new RegExp(`\\bexec(?:Sync)?\\s*\\([^)]*\\b${varName}\\b`).test(line)) {
          sinkMatch = { sink: 'OS command exec sink', id: 'SAST-TAINT-JS-CMD', cwe: 'CWE-78', sev: 'CRITICAL' };
        } else if (new RegExp(`\\b(?:eval|new\\s+Function)\\s*\\([^)]*\\b${varName}\\b`).test(line)) {
          sinkMatch = { sink: 'Dynamic eval sink', id: 'SAST-TAINT-JS-EXEC', cwe: 'CWE-94', sev: 'HIGH' };
        } else if (new RegExp(`\\bres\\.redirect\\s*\\(\\s*${varName}\\b`).test(line)) {
          sinkMatch = { sink: 'Express redirect sink', id: 'SAST-TAINT-JS-REDIRECT', cwe: 'CWE-601', sev: 'MEDIUM' };
        } else if (new RegExp(`\\b(?:fs\\.readFile(?:Sync)?|res\\.sendFile)\\s*\\([^)]*\\b${varName}\\b`).test(line)) {
          sinkMatch = { sink: 'Filesystem read sink', id: 'SAST-TAINT-JS-PATH', cwe: 'CWE-22', sev: 'HIGH' };
        } else if (new RegExp(`\\b(?:fetch|axios(?:\\.\\w+)?|got|https?\\.get)\\s*\\(\\s*${varName}\\b`).test(line)) {
          sinkMatch = { sink: 'Outbound HTTP request (SSRF) sink', id: 'SAST-TAINT-JS-SSRF', cwe: 'CWE-918', sev: 'HIGH' };
        } else if (new RegExp(`\\b(?:Object\\.assign|_\\.merge|_\\.defaultsDeep)\\s*\\([^)]*\\b${varName}\\b`).test(line)) {
          sinkMatch = { sink: 'Object merge (Prototype Pollution) sink', id: 'SAST-TAINT-JS-PROTO', cwe: 'CWE-1321', sev: 'HIGH' };
        }
      } else if (isPy) {
        if (/\brequest\.(?:args|form|json|values)\b/.test(line)) continue;
        if (new RegExp(`\\.(?:execute|raw)\\s*\\([^)]*\\b${varName}\\b`).test(line)) {
          sinkMatch = { sink: 'Python SQL execute sink', id: 'SAST-TAINT-PY-SQLI', cwe: 'CWE-89', sev: 'CRITICAL' };
        } else if (new RegExp(`\\bos\\.system\\s*\\([^)]*\\b${varName}\\b|\\bsubprocess\\.\\w+\\([^)]*\\b${varName}\\b[^)]*shell\\s*=\\s*True`).test(line)) {
          sinkMatch = { sink: 'Python shell command sink', id: 'SAST-TAINT-PY-CMD', cwe: 'CWE-78', sev: 'CRITICAL' };
        } else if (new RegExp(`\\brender_template_string\\s*\\(\\s*${varName}\\b`).test(line)) {
          sinkMatch = { sink: 'Jinja SSTI sink', id: 'SAST-TAINT-PY-SSTI', cwe: 'CWE-1336', sev: 'CRITICAL' };
        } else if (new RegExp(`\\brequests\\.(?:get|post|put|delete)\\s*\\(\\s*${varName}\\b`).test(line)) {
          sinkMatch = { sink: 'Python outbound HTTP (SSRF) sink', id: 'SAST-TAINT-PY-SSRF', cwe: 'CWE-918', sev: 'HIGH' };
        } else if (new RegExp(`\\b(?:open|send_file)\\s*\\(\\s*${varName}\\b`).test(line)) {
          sinkMatch = { sink: 'Python file access sink', id: 'SAST-TAINT-PY-PATH', cwe: 'CWE-22', sev: 'HIGH' };
        } else if (new RegExp(`\\bpickle\\.loads?\\s*\\(\\s*${varName}\\b`).test(line)) {
          sinkMatch = { sink: 'Python pickle deserialization sink', id: 'SAST-TAINT-PY-DESERIALIZE', cwe: 'CWE-502', sev: 'CRITICAL' };
        }
      }

      if (sinkMatch) {
        findings.push(
          createFinding({
            id: sinkMatch.id,
            category: 'SAST Code Security',
            title: `Tainted Request Variable "${varName}" Flows Into ${sinkMatch.sink}`,
            severity: sinkMatch.sev,
            confidence: 'CONFIRMED',
            verified: true,
            description: `User-controlled input assigned to "${varName}" at line ${src.line} reaches ${sinkMatch.sink} at line ${lineNum} without sanitization.`,
            evidence: `${normalized}:${src.line}->${lineNum} | ${line.trim().slice(0, 120)}`,
            remediation: `Validate or sanitize "${varName}" before passing it to ${sinkMatch.sink}.`,
            cwe: sinkMatch.cwe,
            owasp: 'A03:2021 Injection',
            location: `${normalized}:${lineNum}`,
          }),
        );
      }
    }
  }
  return findings;
}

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
  if (/^(?:pattern|remediation|title|description)\s*:/.test(t)) return true;
  // Ignore scanner/rule definitions using new RegExp(...), unless untrusted request input flows into it (ReDoS).
  return /new\s+RegExp\s*\(/.test(t) && !/\breq\.(?:query|body|params)\b/.test(t);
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
            : SOLIDITY_EXTENSIONS.has(ext)
              ? SOLIDITY_SINKS
              : CSHARP_EXTENSIONS.has(ext)
                ? CSHARP_SINKS
                : RUBY_EXTENSIONS.has(ext)
                  ? RUBY_SINKS
                  : [];
  if (rules.length === 0) return findings;

  const codeMask = buildNonCommentLineMask(lines, ext);
  findings.push(...scanTaintFlows(lines, codeMask, ext, normalized, content));

  for (const rule of rules) {
    if (rule.requiresImport && !rule.requiresImport.test(content)) {
      continue;
    }

    for (let i = 0; i < lines.length; i++) {
      if (!codeMask[i]) continue;
      const line = lines[i];
      if (looksLikeRegexOrRuleSpec(line)) continue;
      const matchLine = rule.ignoreStringLiterals ? stripQuotedStrings(line) : line;

      if (rule.pattern.test(matchLine)) {
        const hasUntrustedSourceHint = /\b(?:req\.(?:query|body|params|headers)|request\.(?:args|form|json|values)|\$_(?:GET|POST|REQUEST|COOKIE))\b/.test(
          line,
        );
        findings.push(
          createFinding({
            id: rule.id,
            category: 'SAST Code Security',
            title: rule.title,
            severity: rule.severity,
            confidence: hasUntrustedSourceHint ? 'CONFIRMED' : 'HIGH',
            verified: true,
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
        !SOLIDITY_EXTENSIONS.has(ext) &&
        !CSHARP_EXTENSIONS.has(ext) &&
        !RUBY_EXTENSIONS.has(ext) &&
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
