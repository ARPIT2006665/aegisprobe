import crypto from 'node:crypto';
import fs from 'node:fs/promises';
import path from 'node:path';
import { runTargetScan } from './core/orchestrator.js';
import { calculateSecurityScore, compareScanReports, SEVERITY_ORDER, sortFindings } from './core/scoring.js';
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

function printHelp() {
  console.log(`
AegisProbe v3.1.0 — Bug Bounty Triage, Scope Guard, Taint SAST, Threat Intel & SOC Dashboard

Usage:
  aegis scan <url-or-host> [options]        Run Port, DNS, TLS, HTTP, Path, AppSec, Crawl & Rules
  aegis bounty <url-or-host> [options]      Scope-enforced scan filtering OOS noise for H1/Bugcrowd
  aegis monitor <url-or-host> [options]     Run scheduled continuous scans with baseline diff alerts
  aegis secrets [dir] [options]             Scan local repo, staged diff, or git history for leaks
  aegis sast [dir] [options]                Audit Taint-Flow Code (JS/Py/Go/Java/PHP/Sol/CS/Rb), IaC & CI
  aegis deps [dir] [options]                Audit dependencies, confusion, KEV/EPSS CVEs & SBOM
  aegis sbom [dir] [options]                Generate CycloneDX v1.5 JSON SBOM for repository
  aegis logs [file] [options]               Analyze web/SSH/JSON logs for attack signatures
  aegis hook <install|uninstall|status>     Manage Git pre-commit secret guard hook
  aegis dashboard [options]                 Launch interactive SOC Web Dashboard
  aegis demo [options]                      Start safe local vulnerable lab target

Scan Options:
  --ports <spec>       Port list/range (e.g. "top", "80,443,8000-8010")
  --no-ports           Skip TCP port scanning
  --no-dns             Skip DNS SPF/DMARC/CAA/CNAME checks
  --no-tls             Skip TLS/SSL certificate inspection
  --no-http            Skip HTTP headers/CORS/cookie inspection
  --no-paths           Skip sensitive endpoint probing
  --no-appsec          Skip Open Redirect, GraphQL, JWT & CSRF probes
  --no-crawl           Skip auto web crawling & OpenAPI endpoint discovery
  --no-rules           Skip declarative custom rules & ACL override probes
  --ct                 Query crt.sh Certificate Transparency logs for passive subdomains
  --scope <spec>       Authorized bug bounty scope (e.g. "*.example.com,!oob.example.com")
  --bounty-only        Filter out low-value Informational/OOS noise in triage output
  --verified-only      Show only confirmed / high-confidence findings (hide unverified heuristics)
  --race               Run safe concurrent race-condition probe on coupon/redeem endpoints
  --auth-header <h>    Optional primary auth header (e.g. "Authorization: Bearer ...")
  --alt-auth-header    Optional secondary auth header for differential BOLA checks
  --rules <dir>        Directory containing custom JSON/YAML detection templates
  --webhook <url>      Send alert payload to Discord/Slack/JSON webhook on findings
  --format <fmt>       Output format: table | json | sarif | html | md | h1 | bugcrowd | sbom (default: table)
  --output <file>      Write report to file path
  --fail-on <sev>      Exit code 2 if findings >= severity (critical|high|medium|low)
  --no-save            Do not persist scan in .aegisprobe/scans/
  --no-color           Disable ANSI colors in terminal output

Secrets Options:
  --staged             Scan only staged git changes (git diff --cached)
  --git-history        Also scan recent git commit diffs
  --max-commits <n>    Number of commits to scan when --git-history is set (default: 20)

Deps Options:
  --online             Query OSV.dev public API for known CVEs

Logs Options:
  --demo               Run Mini-SIEM analysis against built-in sample attack log

SAST Options:
  --include-tests      Include test directories and *.test.* / *.spec.* files

Hook Options:
  --force              Overwrite existing non-AegisProbe pre-commit hook

Dashboard / Demo Options:
  --port <n>           Listening port (dashboard default: 4040, demo default: 4100)
  --host <addr>        Bind host (default: 127.0.0.1)
  --self-test          (demo only) Run full scan against temporary demo target and exit

Ethical Notice: Scan only systems and repositories you own or have explicit permission to test.
`);
}

function parseArgs(argv) {
  const positional = [];
  const flags = {};

  for (let i = 0; i < argv.length; i++) {
    const arg = argv[i];
    if (!arg.startsWith('--')) {
      positional.push(arg);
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
    if (next && !next.startsWith('--')) {
      flags[key] = next;
      i += 1;
    } else {
      flags[key] = true;
    }
  }

  return { positional, flags };
}

function formatByKind(report, format, options = {}) {
  switch (String(format || 'table').toLowerCase()) {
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

function shouldFail(findings, threshold) {
  if (!threshold) return false;
  const minWeight = SEVERITY_ORDER[String(threshold).toUpperCase()];
  if (!minWeight) {
    throw new Error(`Invalid --fail-on severity "${threshold}". Use critical, high, medium, or low.`);
  }
  return findings.some((f) => (SEVERITY_ORDER[f.severity] || 0) >= minWeight);
}

async function emitAndFinalizeReport(report, flags) {
  if (flags.save !== false) {
    const storage = new ScanStorage();
    await storage.save(report);
  }

  const format = String(flags.format || 'table').toLowerCase();
  const isBountyPlatform = ['h1', 'hackerone', 'bugcrowd', 'intigriti', 'md', 'markdown'].includes(format);
  const bountyOnly = Boolean(flags['bounty-only']);
  const verifiedOnly = Boolean(flags['verified-only']);
  const renderReport =
    (bountyOnly || verifiedOnly) && !isBountyPlatform
      ? {
          ...report,
          findings: (report.findings || []).filter((f) => {
            if (bountyOnly && f.bounty?.signal === 'NOISE_OOS') return false;
            if (verifiedOnly && f.confidence !== 'CONFIRMED' && f.confidence !== 'HIGH' && !f.verified) return false;
            return true;
          }),
        }
      : report;
  const rendered = formatByKind(renderReport, format, {
    noColor: flags.color === false,
    bountyOnly,
    verifiedOnly,
  });
  if (flags.output) {
    const outPath = path.resolve(String(flags.output));
    await fs.mkdir(path.dirname(outPath), { recursive: true });
    await fs.writeFile(outPath, rendered, 'utf8');
    console.log(`Report saved to ${outPath}`);
  } else {
    console.log(rendered);
  }

  if (shouldFail(report.findings, flags['fail-on'])) {
    return 2;
  }
  return 0;
}

async function handleScan(positional, flags) {
  const target = positional[0];
  if (!target) {
    throw new Error('Missing target. Example: aegis scan http://127.0.0.1:4100');
  }

  const format = String(flags.format || 'table').toLowerCase();
  const isPrettyCli = format === 'table' && !flags.output;

  const report = await runTargetScan(target, {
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
    onProgress: isPrettyCli
      ? (evt) => {
          if (evt.phase !== 'done') {
            process.stderr.write(`[${String(evt.percent).padStart(3)}%] ${evt.message}\n`);
          }
        }
      : undefined,
  });

  if (typeof flags.webhook === 'string' && flags.webhook) {
    await sendWebhookAlert(flags.webhook, report).catch(() => {});
  }

  return emitAndFinalizeReport(report, flags);
}

async function handleBounty(positional, flags) {
  const target = positional[0];
  if (!target) {
    throw new Error('Missing target. Example: aegis bounty http://127.0.0.1:4100 --scope 127.0.0.1');
  }
  return handleScan(positional, {
    ...flags,
    'bounty-only': flags['bounty-only'] !== false,
    format: flags.format || 'h1',
  });
}

async function handleSecrets(positional, flags) {
  const dir = positional[0] || '.';
  const startMs = Date.now();
  const startedAt = new Date().toISOString();
  const maxCommits = flags['max-commits'] ? Number(flags['max-commits']) : 20;

  const res = flags.staged
    ? await scanStagedDiff(dir)
    : await scanDirectory(dir, {
        includeGitHistory: Boolean(flags['git-history']),
        maxCommits,
      });

  const findings = sortFindings(res.findings);
  const summary = calculateSecurityScore(findings);
  const report = {
    id: crypto.randomUUID(),
    type: 'secret-scan',
    tool: 'AegisProbe',
    version: '3.1.0',
    startedAt,
    completedAt: new Date().toISOString(),
    durationMs: Date.now() - startMs,
    rootDir: res.rootDir,
    filesScanned: res.filesScanned,
    skippedFiles: res.skippedFiles,
    commitsScanned: res.commitsScanned,
    summary,
    findings,
  };

  return emitAndFinalizeReport(report, flags);
}

async function handleDeps(positional, flags) {
  const dir = positional[0] || '.';
  const startMs = Date.now();
  const startedAt = new Date().toISOString();

  const res = await auditDependencies(dir, {
    online: Boolean(flags.online),
  });
  const findings = sortFindings(res.findings);
  const summary = calculateSecurityScore(findings);

  const report = {
    id: crypto.randomUUID(),
    type: 'dep-scan',
    tool: 'AegisProbe',
    version: '3.1.0',
    startedAt,
    completedAt: new Date().toISOString(),
    durationMs: Date.now() - startMs,
    rootDir: res.rootDir,
    projectName: res.projectName,
    inspectedFiles: res.inspectedFiles,
    npmDependenciesCount: res.npmDependenciesCount,
    lockPackagesCount: res.lockPackagesCount,
    pythonDependenciesCount: res.pythonDependenciesCount,
    osvStatus: res.osvStatus,
    cveMatches: res.cveMatches,
    sbomComponents: res.sbomComponents,
    summary,
    findings,
  };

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
      throw new Error('Missing log file path. Example: aegis logs access.log (or use --demo)');
    }
    res = await analyzeLogFile(logFile);
  }

  const findings = sortFindings(res.findings);
  const summary = calculateSecurityScore(findings);
  const report = {
    id: crypto.randomUUID(),
    type: 'log-scan',
    tool: 'AegisProbe',
    version: '3.1.0',
    startedAt,
    completedAt: new Date().toISOString(),
    durationMs: Date.now() - startMs,
    rootDir: res.source,
    linesAnalyzed: res.linesAnalyzed,
    uniqueIps: res.uniqueIps,
    topIps: res.topIps,
    summary,
    findings,
  };

  return emitAndFinalizeReport(report, flags);
}

async function handleSast(positional, flags) {
  const dir = positional[0] || '.';
  const startMs = Date.now();
  const startedAt = new Date().toISOString();

  const res = await scanSastDirectory(dir, {
    includeTests: Boolean(flags['include-tests']),
  });

  const findings = sortFindings(res.findings);
  const summary = calculateSecurityScore(findings);
  const report = {
    id: crypto.randomUUID(),
    type: 'sast-scan',
    tool: 'AegisProbe',
    version: '3.1.0',
    startedAt,
    completedAt: new Date().toISOString(),
    durationMs: Date.now() - startMs,
    rootDir: res.rootDir,
    filesScanned: res.filesScanned,
    summary,
    findings,
  };

  return emitAndFinalizeReport(report, flags);
}

async function handleMonitor(positional, flags) {
  const target = positional[0];
  if (!target) {
    throw new Error('Missing target. Example: aegis monitor http://127.0.0.1:4100 --interval 30 --max-runs 3');
  }
  const intervalSec = Math.max(1, Number(flags.interval || 60));
  const maxRuns = Math.max(1, Number(flags['max-runs'] || 1));
  const storage = new ScanStorage();
  let previousReport = null;

  for (let run = 1; run <= maxRuns; run++) {
    const report = await runTargetScan(target, {
      ports: flags.ports === false ? false : flags.ports,
      scope: typeof flags.scope === 'string' ? flags.scope : undefined,
      enableCt: Boolean(flags.ct),
      enableRace: Boolean(flags.race),
    });
    if (flags.save !== false) await storage.save(report);
    const diff = previousReport ? compareScanReports(report, previousReport) : null;
    console.log(
      `[Monitor ${run}/${maxRuns}] ${report.target.baseUrl} -> Score ${report.summary.score}/100 (${report.summary.grade}), Findings: ${report.findings.length}${diff ? `, New: ${diff.newCount}, Fixed: ${diff.fixedCount}` : ''}`,
    );
    if (typeof flags.webhook === 'string' && flags.webhook && (!diff || diff.newCount > 0)) {
      await sendWebhookAlert(flags.webhook, report, diff).catch(() => {});
    }
    previousReport = report;
    if (run < maxRuns) {
      await new Promise((r) => setTimeout(r, intervalSec * 1000));
    }
  }
  return 0;
}

async function handleHook(positional, flags) {
  const action = positional[0] || 'status';
  const dir = positional[1] || '.';

  if (action === 'install') {
    const res = await installPreCommitHook(dir, { force: Boolean(flags.force) });
    console.log(`Pre-commit hook installed at ${res.hookPath}`);
    return 0;
  }
  if (action === 'uninstall') {
    const res = await uninstallPreCommitHook(dir);
    console.log(res.removed ? `Removed hook at ${res.hookPath}` : res.reason);
    return 0;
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
    return 0;
  }
  throw new Error(`Unknown hook action "${action}". Use install, uninstall, or status.`);
}

async function handleDashboard(flags) {
  const port = flags.port ? Number(flags.port) : 4040;
  const host = String(flags.host || '127.0.0.1');
  const dashboard = await createDashboardServer({ port, host });
  console.log(`AegisProbe SOC Dashboard listening at ${dashboard.url}`);
  console.log('Press Ctrl+C to stop.');

  await new Promise((resolve) => {
    const shutdown = async () => {
      await dashboard.close();
      resolve();
    };
    process.once('SIGINT', shutdown);
    process.once('SIGTERM', shutdown);
  });
  return 0;
}

async function handleDemo(flags) {
  const port = flags['self-test'] ? 0 : flags.port ? Number(flags.port) : 4100;
  const demo = await startVulnerableTarget({ port, host: '127.0.0.1' });

  if (flags['self-test']) {
    try {
      const report = await runTargetScan(demo.url, { ports: String(demo.port) });
      console.log(formatTerminalReport(report, { noColor: flags.color === false }));
      return 0;
    } finally {
      await demo.close();
    }
  }

  console.log(`AegisProbe Vulnerable Practice Target running at ${demo.url}`);
  console.log(`Try scanning it in another terminal: node bin/aegis.js scan ${demo.url}`);
  console.log('Press Ctrl+C to stop.');

  await new Promise((resolve) => {
    const shutdown = async () => {
      await demo.close();
      resolve();
    };
    process.once('SIGINT', shutdown);
    process.once('SIGTERM', shutdown);
  });
  return 0;
}

export async function runCli(argv = process.argv.slice(2)) {
  const { positional, flags } = parseArgs(argv);
  const command = positional[0];

  if (!command || command === 'help' || flags.help || flags.h) {
    printHelp();
    return 0;
  }

  const rest = positional.slice(1);
  if (command === 'scan') return handleScan(rest, flags);
  if (command === 'bounty') return handleBounty(rest, flags);
  if (command === 'monitor') return handleMonitor(rest, flags);
  if (command === 'secrets') return handleSecrets(rest, flags);
  if (command === 'sast') return handleSast(rest, flags);
  if (command === 'deps') return handleDeps(rest, flags);
  if (command === 'sbom') return handleDeps(rest, { ...flags, format: 'sbom' });
  if (command === 'logs') return handleLogs(rest, flags);
  if (command === 'hook') return handleHook(rest, flags);
  if (command === 'dashboard') return handleDashboard(flags);
  if (command === 'demo') return handleDemo(flags);

  throw new Error(`Unknown command "${command}". Run "aegis help" to see available commands.`);
}
