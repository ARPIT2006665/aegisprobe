import crypto from 'node:crypto';
import fs from 'node:fs/promises';
import path from 'node:path';
import { runTargetScan } from './core/orchestrator.js';
import { calculateSecurityScore, SEVERITY_ORDER, sortFindings } from './core/scoring.js';
import { ScanStorage } from './core/storage.js';
import { scanDirectory } from './scanners/secretScanner.js';
import { formatJsonReport } from './reporters/jsonReporter.js';
import { formatSarifReport } from './reporters/sarifReporter.js';
import { formatHtmlReport } from './reporters/htmlReporter.js';
import { formatTerminalReport } from './reporters/terminalReporter.js';
import { startVulnerableTarget } from './demo/vulnerableTarget.js';
import { createDashboardServer } from './server/app.js';

function printHelp() {
  console.log(`
AegisProbe v1.0.0 — Security Posture Scanner, Secret Auditor & SOC Dashboard

Usage:
  aegis scan <url-or-host> [options]     Run full port, TLS, HTTP, header & path audit
  aegis secrets [dir] [options]          Scan local repository & git history for leaked secrets
  aegis dashboard [options]              Launch interactive SOC Web Dashboard
  aegis demo [options]                   Start safe local vulnerable lab target

Scan Options:
  --ports <spec>       Port list/range (e.g. "top", "80,443,8000-8010")
  --no-ports           Skip TCP port scanning
  --no-tls             Skip TLS/SSL certificate inspection
  --no-http            Skip HTTP headers/CORS/cookie inspection
  --no-paths           Skip sensitive endpoint probing
  --format <fmt>       Output format: table | json | sarif | html (default: table)
  --output <file>      Write report to file path
  --fail-on <sev>      Exit code 2 if findings >= severity (critical|high|medium|low)
  --no-save            Do not persist scan in .aegisprobe/scans/
  --no-color           Disable ANSI colors in terminal output

Secrets Options:
  --git-history        Also scan recent git commit diffs
  --max-commits <n>    Number of commits to scan when --git-history is set (default: 20)
  --format <fmt>       Output format: table | json | sarif | html (default: table)
  --output <file>      Write report to file path
  --fail-on <sev>      Exit code 2 if findings >= severity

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

function formatByKind(report, format, noColor) {
  switch (String(format || 'table').toLowerCase()) {
    case 'json':
      return formatJsonReport(report);
    case 'sarif':
      return formatSarifReport(report);
    case 'html':
      return formatHtmlReport(report);
    case 'table':
    default:
      return formatTerminalReport(report, { noColor });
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

async function handleScan(positional, flags) {
  const target = positional[0];
  if (!target) {
    throw new Error('Missing target. Example: aegis scan http://127.0.0.1:4100');
  }

  const format = String(flags.format || 'table').toLowerCase();
  const isPrettyCli = format === 'table' && !flags.output;

  const report = await runTargetScan(target, {
    ports: flags.ports === false ? false : flags.ports,
    enablePorts: flags.ports !== false,
    enableTls: flags.tls !== false ? undefined : false,
    enableHttp: flags.http !== false,
    enablePaths: flags.paths !== false,
    onProgress: isPrettyCli
      ? (evt) => {
          if (evt.phase !== 'done') {
            process.stderr.write(`[${String(evt.percent).padStart(3)}%] ${evt.message}\n`);
          }
        }
      : undefined,
  });

  if (flags.save !== false) {
    const storage = new ScanStorage();
    await storage.save(report);
  }

  const rendered = formatByKind(report, format, flags.color === false);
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

async function handleSecrets(positional, flags) {
  const dir = positional[0] || '.';
  const startMs = Date.now();
  const startedAt = new Date().toISOString();
  const maxCommits = flags['max-commits'] ? Number(flags['max-commits']) : 20;

  const res = await scanDirectory(dir, {
    includeGitHistory: Boolean(flags['git-history']),
    maxCommits,
  });

  const findings = sortFindings(res.findings);
  const summary = calculateSecurityScore(findings);
  const report = {
    id: crypto.randomUUID(),
    type: 'secret-scan',
    tool: 'AegisProbe',
    version: '1.0.0',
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

  if (flags.save !== false) {
    const storage = new ScanStorage();
    await storage.save(report);
  }

  const format = String(flags.format || 'table').toLowerCase();
  const rendered = formatByKind(report, format, flags.color === false);
  if (flags.output) {
    const outPath = path.resolve(String(flags.output));
    await fs.mkdir(path.dirname(outPath), { recursive: true });
    await fs.writeFile(outPath, rendered, 'utf8');
    console.log(`Secret audit report saved to ${outPath}`);
  } else {
    console.log(rendered);
  }

  if (shouldFail(report.findings, flags['fail-on'])) {
    return 2;
  }
  return 0;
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
  if (command === 'secrets') return handleSecrets(rest, flags);
  if (command === 'dashboard') return handleDashboard(flags);
  if (command === 'demo') return handleDemo(flags);

  throw new Error(`Unknown command "${command}". Run "aegis help" to see available commands.`);
}
