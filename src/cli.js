import fs from 'node:fs/promises';
import { existsSync, statSync } from 'node:fs';
import path from 'node:path';
import { runTargetScan } from './core/orchestrator.js';
import { compareScanReports, SEVERITY_ORDER } from './core/scoring.js';
import { buildReport, filterReport } from './core/reportBuilder.js';
import { ScanStorage } from './core/storage.js';
import { getPreCommitHookStatus, installPreCommitHook, uninstallPreCommitHook } from './core/gitHook.js';
import { sendWebhookAlert } from './core/webhookNotifier.js';
import { scanDirectory, scanStagedDiff } from './scanners/secretScanner.js';
import { auditDependencies } from './scanners/depAuditor.js';
import { analyzeLogFile, analyzeLogText, SAMPLE_ATTACK_LOG } from './scanners/logAnalyzer.js';
import { scanSastDirectory } from './scanners/sastScanner.js';
import { formatJsonReport } from './reporters/jsonReporter.js';
import { formatSarifReport } from './reporters/sarifReporter.js';
import { formatHtmlReport } from './reporters/htmlReporter.js';
import { formatMarkdownReport } from './reporters/markdownReporter.js';
import { formatSbomReport } from './reporters/sbomReporter.js';
import { formatTerminalReport } from './reporters/terminalReporter.js';
import { startVulnerableTarget } from './demo/vulnerableTarget.js';
import { createDashboardServer } from './server/app.js';
import { VERSION } from './version.js';

/** Exit codes: 0 ok, 1 error, 2 --fail-on threshold reached, 3 scan inconclusive (target unreachable). */
export const EXIT_CODES = { OK: 0, ERROR: 1, FAIL_ON: 2, INCONCLUSIVE: 3 };

const COMMANDS = new Set(['scan', 'bounty', 'monitor', 'audit', 'secrets', 'sast', 'deps', 'sbom', 'logs', 'hook', 'dashboard', 'demo', 'help', 'version']);
const VALID_FORMATS = new Set(['table', 'json', 'sarif', 'html', 'md', 'markdown', 'h1', 'hackerone', 'bugcrowd', 'intigriti', 'sbom']);
const LOG_EXTENSIONS = new Set(['.log', '.txt', '.jsonl', '.ndjson', '.out']);

function printHelp() {
  console.log(`
AegisProbe v${VERSION} — Security Posture Scanner with Breach Path Engine

Quick start (AegisProbe figures out what to run):
  aegis <url-or-host>                       Full web/network scan          e.g. aegis https://example.com
  aegis <folder>                            Full code audit (secrets+SAST+IaC+deps)   e.g. aegis .
  aegis <file.log>                          Log threat analysis            e.g. aegis access.log
  aegis demo --self-test                    See everything working against a built-in safe lab

Commands:
  aegis scan <url-or-host> [options]        Port, DNS, TLS, HTTP, Path, AppSec, Crawl, Rules & version intel
  aegis audit [dir] [options]               One-shot repository audit: secrets + SAST/IaC/CI + dependencies
  aegis bounty <url-or-host> [options]      Scope-enforced scan filtering OOS noise for H1/Bugcrowd
  aegis monitor <url-or-host> [options]     Scheduled scans with baseline diff alerts
  aegis secrets [dir] [options]             Scan local repo, staged diff, or git history for leaks
  aegis sast [dir] [options]                Taint-flow code (JS/Py/Go/Java/PHP/Sol/C#/Rb), IaC & CI audit
  aegis deps [dir] [options]                Dependencies, confusion, KEV/EPSS CVEs
  aegis sbom [dir] [options]                Generate CycloneDX v1.5 JSON SBOM
  aegis logs [file] [options]               Analyze web/SSH/JSON logs for attack signatures
  aegis hook <install|uninstall|status>     Manage Git pre-commit secret guard hook
  aegis dashboard [options]                 Launch interactive SOC Web Dashboard
  aegis demo [options]                      Start safe local vulnerable lab target

Every report includes:
  * Breach Paths   - findings correlated into multi-step attack chains (MITRE ATT&CK mapped)
  * Fix-First Plan - the fixes that break the most attack paths and raise the score the most

Scan Options:
  --ports <spec>       Port list/range (e.g. "top", "80,443,8000-8010")
  --no-ports | --no-dns | --no-tls | --no-http | --no-paths | --no-appsec | --no-crawl | --no-rules
                       Skip the named module
  --ct                 Query crt.sh Certificate Transparency logs for passive subdomains
  --scope <spec>       Authorized bug bounty scope (e.g. "*.example.com,!oob.example.com")
  --bounty-only        Hide low-value Informational/OOS noise
  --verified-only      Show only confirmed / high-confidence findings
  --race               Run safe concurrent race-condition probe on coupon/redeem endpoints
  --auth-header <h>    Primary auth header (e.g. "Authorization: Bearer ...")
  --alt-auth-header <h> Secondary auth header for differential BOLA checks
  --rules <dir>        Directory containing custom JSON/YAML detection templates
  --webhook <url>      Send alert payload to Discord/Slack/JSON webhook on findings

Output Options (all commands):
  -f, --format <fmt>   table | json | sarif | html | md | h1 | bugcrowd | sbom (default: table)
  -o, --output <file>  Write report to file (format inferred from .json/.sarif/.html/.md if --format omitted)
  --fail-on <sev>      Exit code 2 if findings >= severity (critical|high|medium|low)
  --no-save            Do not persist scan in .aegisprobe/scans/
  --no-color           Disable ANSI colors (NO_COLOR env var also respected)

Secrets:  --staged | --git-history | --max-commits <n> (default 20)
Deps:     --online   Query OSV.dev for known CVEs (also enriches with CISA KEV & EPSS)
Logs:     --demo     Analyze the built-in sample attack log
SAST:     --include-tests
Hook:     --force    Overwrite an existing non-AegisProbe pre-commit hook
Dashboard / Demo:  --port <n> | --host <addr> | --self-test (demo only)

Exit codes: 0 ok · 1 error · 2 --fail-on threshold reached · 3 scan inconclusive (target unreachable)

Ethical Notice: Scan only systems and repositories you own or have explicit permission to test.
`);
}

const SHORT_FLAGS = { h: 'help', v: 'version', f: 'format', o: 'output', p: 'port' };
const BOOLEAN_FLAGS = new Set(['help', 'version', 'save', 'staged', 'git-history', 'online', 'demo', 'include-tests', 'force', 'self-test', 'ct', 'race', 'bounty-only', 'verified-only']);

export function parseArgs(argv) {
  const positional = [];
  const flags = {};

  for (let i = 0; i < argv.length; i++) {
    let arg = argv[i];
    if (/^-[a-zA-Z]$/.test(arg)) {
      arg = `--${SHORT_FLAGS[arg.slice(1)] || arg.slice(1)}`;
    }
    if (!arg.startsWith('--') || arg === '--') {
      if (arg !== '--') positional.push(arg);
      continue;
    }

    if (arg.startsWith('--no-')) {
      flags[arg.slice(5)] = false;
      continue;
    }

    const eqIdx = arg.indexOf('=');
    if (eqIdx !== -1) {
      flags[arg.slice(2, eqIdx)] = arg.slice(eqIdx + 1);
      continue;
    }

    const key = arg.slice(2);
    const next = argv[i + 1];
    if (!BOOLEAN_FLAGS.has(key) && next !== undefined && !next.startsWith('-')) {
      flags[key] = next;
      i += 1;
    } else {
      flags[key] = true;
    }
  }

  return { positional, flags };
}

function resolveFormat(flags) {
  if (typeof flags.format === 'string') {
    const fmt = flags.format.toLowerCase();
    if (!VALID_FORMATS.has(fmt)) {
      throw new Error(`Unknown --format "${flags.format}". Use one of: ${[...VALID_FORMATS].join(', ')}.`);
    }
    return fmt;
  }
  if (typeof flags.output === 'string') {
    const ext = path.extname(flags.output).toLowerCase();
    const byExt = { '.json': 'json', '.sarif': 'sarif', '.html': 'html', '.htm': 'html', '.md': 'md' };
    if (byExt[ext]) return byExt[ext];
  }
  return 'table';
}

function validateFailOn(threshold) {
  if (threshold === undefined || threshold === false) return null;
  const key = String(threshold).toUpperCase();
  if (!SEVERITY_ORDER[key] || key === 'INFO') {
    throw new Error(`Invalid --fail-on severity "${threshold}". Use critical, high, medium, or low.`);
  }
  return key;
}

function formatByKind(report, format, options = {}) {
  switch (format) {
    case 'json':
      return formatJsonReport(report);
    case 'sarif':
      return formatSarifReport(report);
    case 'html':
      return formatHtmlReport(report);
    case 'h1':
    case 'hackerone':
      return formatMarkdownReport(report, { platform: 'h1', bountyOnly: true, verifiedOnly: Boolean(options.verifiedOnly) });
    case 'bugcrowd':
      return formatMarkdownReport(report, { platform: 'bugcrowd', bountyOnly: true, verifiedOnly: Boolean(options.verifiedOnly) });
    case 'intigriti':
      return formatMarkdownReport(report, { platform: 'intigriti', bountyOnly: true, verifiedOnly: Boolean(options.verifiedOnly) });
    case 'md':
    case 'markdown':
      return formatMarkdownReport(report, { bountyOnly: Boolean(options.bountyOnly), verifiedOnly: Boolean(options.verifiedOnly) });
    case 'sbom':
      return formatSbomReport(report);
    case 'table':
    default:
      return formatTerminalReport(report, { noColor: Boolean(options.noColor) });
  }
}

async function emitAndFinalizeReport(report, flags) {
  const format = resolveFormat(flags);
  const failOn = validateFailOn(flags['fail-on']);

  if (flags.save !== false) {
    const storage = new ScanStorage();
    await storage.save(report);
  }

  const isBountyPlatform = ['h1', 'hackerone', 'bugcrowd', 'intigriti', 'md', 'markdown'].includes(format);
  const bountyOnly = Boolean(flags['bounty-only']);
  const verifiedOnly = Boolean(flags['verified-only']);
  const renderReport =
    (bountyOnly || verifiedOnly) && !isBountyPlatform
      ? filterReport(report, (f) => {
          if (bountyOnly && f.bounty?.signal === 'NOISE_OOS') return false;
          if (verifiedOnly && f.confidence !== 'CONFIRMED' && f.confidence !== 'HIGH' && !f.verified) return false;
          return true;
        })
      : report;

  const writingFile = typeof flags.output === 'string' && flags.output;
  const rendered = formatByKind(renderReport, format, {
    // Never write ANSI escape codes into files or pipes.
    noColor: flags.color === false || Boolean(writingFile) || Boolean(process.env.NO_COLOR),
    bountyOnly,
    verifiedOnly,
  });

  if (writingFile) {
    const outPath = path.resolve(String(flags.output));
    await fs.mkdir(path.dirname(outPath), { recursive: true });
    await fs.writeFile(outPath, rendered, 'utf8');
    console.error(`Report saved to ${outPath}`);
  } else {
    console.log(rendered);
  }

  if (report.summary?.inconclusive) {
    console.error(`[AegisProbe] Scan inconclusive: ${report.summary.inconclusiveReason}`);
    return EXIT_CODES.INCONCLUSIVE;
  }
  if (failOn && (report.findings || []).some((f) => (SEVERITY_ORDER[f.severity] || 0) >= SEVERITY_ORDER[failOn])) {
    return EXIT_CODES.FAIL_ON;
  }
  return EXIT_CODES.OK;
}

function buildScanOptions(flags, onProgress) {
  return {
    ports: flags.ports === false ? false : flags.ports,
    scope: typeof flags.scope === 'string' ? flags.scope : undefined,
    enablePorts: flags.ports !== false,
    enableDns: flags.dns !== false,
    enableTls: flags.tls !== false ? undefined : false,
    enableHttp: flags.http !== false,
    enablePaths: flags.paths !== false,
    enableAppSec: flags.appsec !== false,
    enableRules: flags.rules !== false,
    enableCrawl: flags.crawl !== false,
    enableCt: Boolean(flags.ct),
    enableRace: Boolean(flags.race),
    rulesDir: typeof flags.rules === 'string' ? flags.rules : undefined,
    authHeader: typeof flags['auth-header'] === 'string' ? flags['auth-header'] : undefined,
    altAuthHeader: typeof flags['alt-auth-header'] === 'string' ? flags['alt-auth-header'] : undefined,
    onProgress,
  };
}

function progressPrinter(flags) {
  const format = resolveFormat(flags);
  if (format !== 'table' || flags.output || !process.stderr.isTTY) return undefined;
  return (evt) => {
    if (evt.phase !== 'done') process.stderr.write(`[${String(evt.percent).padStart(3)}%] ${evt.message}\n`);
  };
}

async function handleScan(positional, flags) {
  const target = positional[0];
  if (!target) {
    throw new Error('Missing target. Example: aegis scan https://example.com  (or try: aegis demo --self-test)');
  }
  resolveFormat(flags);
  validateFailOn(flags['fail-on']);

  const report = await runTargetScan(target, buildScanOptions(flags, progressPrinter(flags)));

  if (typeof flags.webhook === 'string' && flags.webhook) {
    await sendWebhookAlert(flags.webhook, report).catch((err) => {
      console.error(`[AegisProbe] Webhook delivery failed: ${err.message}`);
    });
  }

  return emitAndFinalizeReport(report, flags);
}

async function handleBounty(positional, flags) {
  if (!positional[0]) {
    throw new Error('Missing target. Example: aegis bounty https://app.example.com --scope "*.example.com"');
  }
  return handleScan(positional, {
    ...flags,
    'bounty-only': flags['bounty-only'] !== false,
    format: flags.format || 'h1',
  });
}

async function assertDirectory(dir) {
  const resolved = path.resolve(dir);
  const stat = await fs.stat(resolved).catch(() => null);
  if (!stat) throw new Error(`Folder not found: "${resolved}". Check the path and try again.`);
  if (!stat.isDirectory()) throw new Error(`"${resolved}" is a file, not a folder. Pass the project folder instead.`);
  return resolved;
}

function parseMaxCommits(value) {
  if (value === undefined) return 20;
  const n = Number(value);
  if (!Number.isInteger(n) || n < 1 || n > 10000) {
    throw new Error(`Invalid --max-commits "${value}". Use a whole number between 1 and 10000.`);
  }
  return n;
}

async function handleSecrets(positional, flags) {
  const dir = await assertDirectory(positional[0] || '.');
  const startMs = Date.now();
  const startedAt = new Date().toISOString();
  const maxCommits = parseMaxCommits(flags['max-commits']);

  const res = flags.staged
    ? await scanStagedDiff(dir)
    : await scanDirectory(dir, { includeGitHistory: Boolean(flags['git-history']), maxCommits });

  const report = buildReport({
    type: 'secret-scan',
    startMs,
    startedAt,
    findings: res.findings,
    fields: {
      rootDir: res.rootDir,
      filesScanned: res.filesScanned,
      skippedFiles: res.skippedFiles,
      commitsScanned: res.commitsScanned,
    },
  });
  return emitAndFinalizeReport(report, flags);
}

async function handleDeps(positional, flags) {
  const dir = await assertDirectory(positional[0] || '.');
  const startMs = Date.now();
  const startedAt = new Date().toISOString();

  const res = await auditDependencies(dir, { online: Boolean(flags.online) });
  const report = buildReport({
    type: 'dep-scan',
    startMs,
    startedAt,
    findings: res.findings,
    fields: {
      rootDir: res.rootDir,
      projectName: res.projectName,
      inspectedFiles: res.inspectedFiles,
      npmDependenciesCount: res.npmDependenciesCount,
      lockPackagesCount: res.lockPackagesCount,
      pythonDependenciesCount: res.pythonDependenciesCount,
      osvStatus: res.osvStatus,
      cveMatches: res.cveMatches,
      sbomComponents: res.sbomComponents,
    },
  });
  return emitAndFinalizeReport(report, flags);
}

async function handleLogs(positional, flags) {
  const startMs = Date.now();
  const startedAt = new Date().toISOString();
  let res;

  if (flags.demo) {
    res = analyzeLogText(SAMPLE_ATTACK_LOG, { source: 'sample-attack.log' });
  } else {
    const logFile = positional[0];
    if (!logFile) {
      throw new Error('Missing log file path. Example: aegis logs access.log  (or: aegis logs --demo)');
    }
    const resolved = path.resolve(logFile);
    const stat = await fs.stat(resolved).catch(() => null);
    if (!stat || !stat.isFile()) throw new Error(`Log file not found: "${resolved}".`);
    res = await analyzeLogFile(resolved);
  }

  const report = buildReport({
    type: 'log-scan',
    startMs,
    startedAt,
    findings: res.findings,
    fields: {
      rootDir: res.source,
      linesAnalyzed: res.linesAnalyzed,
      uniqueIps: res.uniqueIps,
      topIps: res.topIps,
    },
  });
  return emitAndFinalizeReport(report, flags);
}

async function handleSast(positional, flags) {
  const dir = await assertDirectory(positional[0] || '.');
  const startMs = Date.now();
  const startedAt = new Date().toISOString();

  const res = await scanSastDirectory(dir, { includeTests: Boolean(flags['include-tests']) });
  const report = buildReport({
    type: 'sast-scan',
    startMs,
    startedAt,
    findings: res.findings,
    fields: { rootDir: res.rootDir, filesScanned: res.filesScanned },
  });
  return emitAndFinalizeReport(report, flags);
}

/**
 * One-shot repository audit: secrets + SAST/IaC/CI + dependency supply chain, merged into a single
 * report so the Breach Path Engine can correlate across them (e.g. RCE sink + privileged pod).
 */
async function handleAudit(positional, flags) {
  const dir = await assertDirectory(positional[0] || '.');
  const startMs = Date.now();
  const startedAt = new Date().toISOString();
  const say = progressPrinter(flags) || (() => {});

  say({ phase: 'secrets', percent: 10, message: `Scanning ${dir} for leaked secrets...` });
  const secrets = await scanDirectory(dir, {
    includeGitHistory: Boolean(flags['git-history']),
    maxCommits: parseMaxCommits(flags['max-commits']),
  });
  say({ phase: 'sast', percent: 45, message: 'Running taint-flow SAST, IaC and CI/CD checks...' });
  const sast = await scanSastDirectory(dir, { includeTests: Boolean(flags['include-tests']) });
  say({ phase: 'deps', percent: 80, message: `Auditing dependency supply chain${flags.online ? ' (OSV.dev online)' : ''}...` });
  const deps = await auditDependencies(dir, { online: Boolean(flags.online) });

  const report = buildReport({
    type: 'code-audit',
    startMs,
    startedAt,
    findings: [...secrets.findings, ...sast.findings, ...deps.findings],
    fields: {
      rootDir: dir,
      filesScanned: Math.max(secrets.filesScanned || 0, sast.filesScanned || 0),
      commitsScanned: secrets.commitsScanned || 0,
      inspectedFiles: deps.inspectedFiles,
      npmDependenciesCount: deps.npmDependenciesCount,
      lockPackagesCount: deps.lockPackagesCount,
      osvStatus: deps.osvStatus,
      sbomComponents: deps.sbomComponents,
      projectName: deps.projectName,
    },
  });
  return emitAndFinalizeReport(report, flags);
}

async function handleMonitor(positional, flags) {
  const target = positional[0];
  if (!target) {
    throw new Error('Missing target. Example: aegis monitor https://example.com --interval 300 --max-runs 12');
  }
  const intervalSec = Number(flags.interval ?? 60);
  const maxRuns = Number(flags['max-runs'] ?? 1);
  if (!Number.isFinite(intervalSec) || intervalSec < 1) throw new Error(`Invalid --interval "${flags.interval}". Use seconds >= 1.`);
  if (!Number.isInteger(maxRuns) || maxRuns < 1) throw new Error(`Invalid --max-runs "${flags['max-runs']}". Use a whole number >= 1.`);

  const storage = new ScanStorage();
  let previousReport = null;

  for (let run = 1; run <= maxRuns; run++) {
    const report = await runTargetScan(target, buildScanOptions(flags));
    if (flags.save !== false) await storage.save(report);
    const diff = previousReport ? compareScanReports(report, previousReport) : null;
    const scoreText = report.summary.inconclusive ? 'INCONCLUSIVE (unreachable)' : `Score ${report.summary.score}/100 (${report.summary.grade})`;
    console.log(
      `[Monitor ${run}/${maxRuns}] ${report.target.baseUrl} -> ${scoreText}, Findings: ${report.findings.length}, Breach Paths: ${report.attackPaths.length}${diff ? `, New: ${diff.newCount}, Fixed: ${diff.fixedCount}` : ''}`,
    );
    if (typeof flags.webhook === 'string' && flags.webhook && (!diff || diff.newCount > 0)) {
      await sendWebhookAlert(flags.webhook, report, diff).catch((err) => {
        console.error(`[AegisProbe] Webhook delivery failed: ${err.message}`);
      });
    }
    previousReport = report;
    if (run < maxRuns) {
      await new Promise((r) => setTimeout(r, intervalSec * 1000));
    }
  }
  return EXIT_CODES.OK;
}

async function handleHook(positional, flags) {
  const action = positional[0] || 'status';
  const dir = positional[1] || '.';

  if (action === 'install') {
    const res = await installPreCommitHook(dir, { force: Boolean(flags.force) });
    console.log(`Pre-commit hook installed at ${res.hookPath}`);
    return EXIT_CODES.OK;
  }
  if (action === 'uninstall') {
    const res = await uninstallPreCommitHook(dir);
    console.log(res.removed ? `Removed hook at ${res.hookPath}` : res.reason);
    return EXIT_CODES.OK;
  }
  if (action === 'status') {
    const status = await getPreCommitHookStatus(dir);
    console.log(
      status.installed
        ? `AegisProbe pre-commit hook is ACTIVE at ${status.hookPath}`
        : status.customHookPresent
          ? `Custom non-AegisProbe hook exists at ${status.hookPath}`
          : `No pre-commit hook installed in ${status.repoDir}`,
    );
    return EXIT_CODES.OK;
  }
  throw new Error(`Unknown hook action "${action}". Use install, uninstall, or status.`);
}

function parsePort(value, fallback) {
  if (value === undefined) return fallback;
  const n = Number(value);
  if (!Number.isInteger(n) || n < 0 || n > 65535) throw new Error(`Invalid --port "${value}". Use 0-65535.`);
  return n;
}

async function waitForShutdown(closeFn) {
  await new Promise((resolve) => {
    const shutdown = async () => {
      await closeFn();
      resolve();
    };
    process.once('SIGINT', shutdown);
    process.once('SIGTERM', shutdown);
  });
}

async function handleDashboard(flags) {
  const port = parsePort(flags.port, 4040);
  const host = String(flags.host || '127.0.0.1');
  const dashboard = await createDashboardServer({ port, host });
  console.log(`AegisProbe SOC Dashboard listening at ${dashboard.url}`);
  console.log('Press Ctrl+C to stop.');
  await waitForShutdown(() => dashboard.close());
  return EXIT_CODES.OK;
}

async function handleDemo(flags) {
  const port = flags['self-test'] ? 0 : parsePort(flags.port, 4100);
  const demo = await startVulnerableTarget({ port, host: '127.0.0.1' });

  if (flags['self-test']) {
    try {
      const report = await runTargetScan(demo.url, { ports: String(demo.port) });
      // Lab results are not persisted unless explicitly requested with --save.
      return await emitAndFinalizeReport(report, { ...flags, save: flags.save === true });
    } finally {
      await demo.close();
    }
  }

  console.log(`AegisProbe Vulnerable Practice Target running at ${demo.url}`);
  console.log(`Try scanning it in another terminal: aegis scan ${demo.url}`);
  console.log('Press Ctrl+C to stop.');
  await waitForShutdown(() => demo.close());
  return EXIT_CODES.OK;
}

/**
 * Decides what a bare argument means so users can simply run `aegis <thing>`.
 * @param {string} arg
 * @returns {'audit' | 'logs' | 'scan' | null}
 */
export function detectIntent(arg) {
  if (!arg) return null;
  if (/^https?:\/\//i.test(arg)) return 'scan';
  if (existsSync(arg)) {
    const stat = statSync(arg);
    if (stat.isDirectory()) return 'audit';
    if (stat.isFile() && LOG_EXTENSIONS.has(path.extname(arg).toLowerCase())) return 'logs';
    return null;
  }
  // host, host:port, or IP
  if (/^[a-z0-9_.-]+(?::\d{1,5})?(?:\/.*)?$/i.test(arg) && (arg.includes('.') || /^localhost(?::|$)/i.test(arg))) return 'scan';
  return null;
}

export async function runCli(argv = process.argv.slice(2)) {
  const { positional, flags } = parseArgs(argv);
  let command = positional[0];

  if (flags.version || command === 'version') {
    console.log(`AegisProbe v${VERSION}`);
    return EXIT_CODES.OK;
  }
  if (!command || command === 'help' || flags.help) {
    printHelp();
    return EXIT_CODES.OK;
  }

  let rest = positional.slice(1);
  if (!COMMANDS.has(command)) {
    const intent = detectIntent(command);
    if (!intent) {
      throw new Error(
        `Unknown command or target "${command}". Try: aegis https://example.com | aegis . | aegis access.log | aegis help`,
      );
    }
    rest = positional;
    command = intent;
  }

  switch (command) {
    case 'scan':
      return handleScan(rest, flags);
    case 'bounty':
      return handleBounty(rest, flags);
    case 'monitor':
      return handleMonitor(rest, flags);
    case 'audit':
      return handleAudit(rest, flags);
    case 'secrets':
      return handleSecrets(rest, flags);
    case 'sast':
      return handleSast(rest, flags);
    case 'deps':
      return handleDeps(rest, flags);
    case 'sbom':
      return handleDeps(rest, { ...flags, format: 'sbom', save: flags.save === true });
    case 'logs':
      return handleLogs(rest, flags);
    case 'hook':
      return handleHook(rest, flags);
    case 'dashboard':
      return handleDashboard(flags);
    case 'demo':
      return handleDemo(flags);
    default:
      printHelp();
      return EXIT_CODES.OK;
  }
}
