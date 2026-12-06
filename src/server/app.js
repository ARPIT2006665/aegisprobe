import crypto from 'node:crypto';
import fs from 'node:fs/promises';
import http from 'node:http';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { runTargetScan } from '../core/orchestrator.js';
import { calculateSecurityScore, compareScanReports, sortFindings } from '../core/scoring.js';
import { ScanStorage } from '../core/storage.js';
import { scanDirectory } from '../scanners/secretScanner.js';
import { auditDependencies } from '../scanners/depAuditor.js';
import { analyzeLogFile, analyzeLogText, SAMPLE_ATTACK_LOG } from '../scanners/logAnalyzer.js';
import { scanSastDirectory } from '../scanners/sastScanner.js';
import { formatJsonReport } from '../reporters/jsonReporter.js';
import { formatSarifReport } from '../reporters/sarifReporter.js';
import { formatHtmlReport } from '../reporters/htmlReporter.js';
import { formatMarkdownReport } from '../reporters/markdownReporter.js';
import { formatSbomReport } from '../reporters/sbomReporter.js';
import { startVulnerableTarget } from '../demo/vulnerableTarget.js';

const __filename = fileURLToPath(import.meta.url);
const __dirname = path.dirname(__filename);
const PUBLIC_DIR = path.join(__dirname, 'public');

const MIME_TYPES = {
  '.html': 'text/html; charset=utf-8',
  '.css': 'text/css; charset=utf-8',
  '.js': 'application/javascript; charset=utf-8',
  '.json': 'application/json; charset=utf-8',
  '.svg': 'image/svg+xml',
};

function sendJson(res, statusCode, payload) {
  const body = JSON.stringify(payload);
  res.writeHead(statusCode, {
    'Content-Type': 'application/json; charset=utf-8',
    'Cache-Control': 'no-store',
  });
  res.end(body);
}

async function readJsonBody(req, maxBytes = 512 * 1024) {
  const chunks = [];
  let total = 0;
  for await (const chunk of req) {
    total += chunk.length;
    if (total > maxBytes) {
      throw new Error('Request payload too large.');
    }
    chunks.push(chunk);
  }
  const raw = Buffer.concat(chunks).toString('utf8').trim();
  if (!raw) return {};
  try {
    return JSON.parse(raw);
  } catch {
    throw new Error('Invalid JSON request body.');
  }
}

function setSecurityHeaders(res) {
  res.setHeader('X-Content-Type-Options', 'nosniff');
  res.setHeader('X-Frame-Options', 'DENY');
  res.setHeader('Referrer-Policy', 'no-referrer');
  res.setHeader(
    'Content-Security-Policy',
    "default-src 'self'; style-src 'self' 'unsafe-inline'; script-src 'self'; img-src 'self' data:",
  );
}

/**
 * Creates and starts the local AegisProbe SOC Web Dashboard server.
 * @param {{ port?: number, host?: string, dataDir?: string }} [options]
 */
export function createDashboardServer(options = {}) {
  const port = options.port ?? 4040;
  const host = options.host || '127.0.0.1';
  const storage = new ScanStorage(options.dataDir);
  const jobs = new Map();
  let demoHandle = null;

  const server = http.createServer(async (req, res) => {
    setSecurityHeaders(res);

    try {
      const reqUrl = new URL(req.url || '/', `http://${host}`);
      const pathname = reqUrl.pathname;
      const method = req.method || 'GET';

      // Health check
      if (method === 'GET' && pathname === '/api/health') {
        sendJson(res, 200, {
          ok: true,
          tool: 'AegisProbe',
          version: '3.1.0',
          demoTarget: demoHandle
            ? { running: true, url: demoHandle.url, port: demoHandle.port }
            : { running: false, url: null, port: null },
        });
        return;
      }

      // Sample attack log endpoint for Mini-SIEM UI
      if (method === 'GET' && pathname === '/api/log-sample') {
        sendJson(res, 200, { sampleLog: SAMPLE_ATTACK_LOG });
        return;
      }

      // Demo target controls
      if (method === 'GET' && pathname === '/api/demo-target/status') {
        sendJson(
          res,
          200,
          demoHandle
            ? { running: true, url: demoHandle.url, port: demoHandle.port }
            : { running: false, url: null, port: null },
        );
        return;
      }

      if (method === 'POST' && pathname === '/api/demo-target/start') {
        if (!demoHandle) {
          const body = await readJsonBody(req).catch(() => ({}));
          const requestedPort = Number.isInteger(body.port) ? body.port : 0;
          demoHandle = await startVulnerableTarget({ host: '127.0.0.1', port: requestedPort });
        }
        sendJson(res, 200, { running: true, url: demoHandle.url, port: demoHandle.port });
        return;
      }

      if (method === 'POST' && pathname === '/api/demo-target/stop') {
        if (demoHandle) {
          await demoHandle.close();
          demoHandle = null;
        }
        sendJson(res, 200, { running: false, url: null, port: null });
        return;
      }

      // Scan history list
      if (method === 'GET' && pathname === '/api/scans') {
        const list = await storage.list(50);
        sendJson(res, 200, { scans: list });
        return;
      }

      // Diff two scans
      const diffMatch = pathname.match(/^\/api\/scans\/([a-zA-Z0-9_-]+)\/diff$/);
      if (method === 'GET' && diffMatch) {
        const baselineId = reqUrl.searchParams.get('baseline');
        if (!baselineId) {
          sendJson(res, 400, { error: 'Missing "baseline" query parameter.' });
          return;
        }
        const [currentReport, baselineReport] = await Promise.all([
          storage.getById(diffMatch[1]),
          storage.getById(baselineId),
        ]);
        if (!currentReport || !baselineReport) {
          sendJson(res, 404, { error: 'One or both scan reports were not found.' });
          return;
        }
        sendJson(res, 200, compareScanReports(currentReport, baselineReport));
        return;
      }

      // Export report
      const exportMatch = pathname.match(/^\/api\/scans\/([a-zA-Z0-9_-]+)\/export$/);
      if (method === 'GET' && exportMatch) {
        const report = await storage.getById(exportMatch[1]);
        if (!report) {
          sendJson(res, 404, { error: 'Scan report not found.' });
          return;
        }
        const fmt = String(reqUrl.searchParams.get('format') || 'json').toLowerCase();
        if (fmt === 'sarif') {
          res.writeHead(200, {
            'Content-Type': 'application/sarif+json; charset=utf-8',
            'Content-Disposition': `attachment; filename="aegisprobe-${report.id.slice(0, 8)}.sarif.json"`,
          });
          res.end(formatSarifReport(report));
          return;
        }
        if (fmt === 'html') {
          res.writeHead(200, {
            'Content-Type': 'text/html; charset=utf-8',
            'Content-Disposition': `attachment; filename="aegisprobe-${report.id.slice(0, 8)}.html"`,
          });
          res.end(formatHtmlReport(report));
          return;
        }
        const verifiedOnly = reqUrl.searchParams.get('verifiedOnly') === 'true';
        if (fmt === 'h1' || fmt === 'hackerone' || fmt === 'bugcrowd' || fmt === 'intigriti') {
          const platform = fmt === 'hackerone' ? 'h1' : fmt;
          res.writeHead(200, {
            'Content-Type': 'text/markdown; charset=utf-8',
            'Content-Disposition': `attachment; filename="aegisprobe-${platform}-${report.id.slice(0, 8)}.md"`,
          });
          res.end(formatMarkdownReport(report, { platform, bountyOnly: true, verifiedOnly }));
          return;
        }
        if (fmt === 'md' || fmt === 'markdown') {
          const bountyOnly = reqUrl.searchParams.get('bountyOnly') === 'true';
          res.writeHead(200, {
            'Content-Type': 'text/markdown; charset=utf-8',
            'Content-Disposition': `attachment; filename="aegisprobe-${report.id.slice(0, 8)}.md"`,
          });
          res.end(formatMarkdownReport(report, { bountyOnly, verifiedOnly }));
          return;
        }
        if (fmt === 'sbom' || fmt === 'cyclonedx') {
          res.writeHead(200, {
            'Content-Type': 'application/vnd.cyclonedx+json; charset=utf-8',
            'Content-Disposition': `attachment; filename="aegisprobe-${report.id.slice(0, 8)}.sbom.json"`,
          });
          res.end(formatSbomReport(report));
          return;
        }
        res.writeHead(200, {
          'Content-Type': 'application/json; charset=utf-8',
          'Content-Disposition': `attachment; filename="aegisprobe-${report.id.slice(0, 8)}.json"`,
        });
        res.end(formatJsonReport(report));
        return;
      }

      // Get or delete single scan
      const scanMatch = pathname.match(/^\/api\/scans\/([a-zA-Z0-9_-]+)$/);
      if (scanMatch) {
        if (method === 'GET') {
          const report = await storage.getById(scanMatch[1]);
          if (!report) {
            sendJson(res, 404, { error: 'Scan report not found.' });
            return;
          }
          sendJson(res, 200, report);
          return;
        }
        if (method === 'DELETE') {
          const deleted = await storage.remove(scanMatch[1]);
          if (!deleted) {
            sendJson(res, 404, { error: 'Scan report not found.' });
            return;
          }
          sendJson(res, 200, { deleted: true });
          return;
        }
      }

      // Synchronous target scan
      if (method === 'POST' && pathname === '/api/scan') {
        const body = await readJsonBody(req);
        if (!body.target) {
          sendJson(res, 400, { error: 'Missing "target" in request body.' });
          return;
        }
        const report = await runTargetScan(body.target, {
          ports: body.ports,
          scope: body.scope,
          enablePorts: body.enablePorts !== false,
          enableDns: body.enableDns !== false,
          enableTls: body.enableTls,
          enableHttp: body.enableHttp !== false,
          enablePaths: body.enablePaths !== false,
          enableAppSec: body.enableAppSec !== false,
          enableRules: body.enableRules !== false,
          enableCrawl: body.enableCrawl !== false,
          enableCt: Boolean(body.enableCt),
          enableRace: Boolean(body.enableRace),
          authHeader: body.authHeader,
          altAuthHeader: body.altAuthHeader,
        });
        await storage.save(report);
        sendJson(res, 201, report);
        return;
      }

      // Asynchronous scan job with progress polling
      if (method === 'POST' && pathname === '/api/jobs/scan') {
        const body = await readJsonBody(req);
        if (!body.target) {
          sendJson(res, 400, { error: 'Missing "target" in request body.' });
          return;
        }
        const jobId = crypto.randomUUID();
        const jobState = {
          jobId,
          status: 'running',
          phase: 'init',
          percent: 5,
          message: `Initializing scan for ${body.target}...`,
          reportId: null,
          error: null,
          createdAt: Date.now(),
        };
        jobs.set(jobId, jobState);

        if (jobs.size > 40) {
          const oldestKey = jobs.keys().next().value;
          if (oldestKey) jobs.delete(oldestKey);
        }

        runTargetScan(body.target, {
          ports: body.ports,
          scope: body.scope,
          enablePorts: body.enablePorts !== false,
          enableDns: body.enableDns !== false,
          enableTls: body.enableTls,
          enableHttp: body.enableHttp !== false,
          enablePaths: body.enablePaths !== false,
          enableAppSec: body.enableAppSec !== false,
          enableRules: body.enableRules !== false,
          enableCrawl: body.enableCrawl !== false,
          enableCt: Boolean(body.enableCt),
          enableRace: Boolean(body.enableRace),
          authHeader: body.authHeader,
          altAuthHeader: body.altAuthHeader,
          onProgress: (evt) => {
            jobState.phase = evt.phase;
            jobState.percent = evt.percent;
            jobState.message = evt.message;
          },
        })
          .then(async (report) => {
            await storage.save(report);
            jobState.status = 'completed';
            jobState.percent = 100;
            jobState.reportId = report.id;
          })
          .catch((err) => {
            jobState.status = 'failed';
            jobState.error = err.message;
          });

        sendJson(res, 202, jobState);
        return;
      }

      const jobMatch = pathname.match(/^\/api\/jobs\/([a-zA-Z0-9_-]+)$/);
      if (method === 'GET' && jobMatch) {
        const job = jobs.get(jobMatch[1]);
        if (!job) {
          sendJson(res, 404, { error: 'Job not found.' });
          return;
        }
        sendJson(res, 200, job);
        return;
      }

      // Secret repository scan
      if (method === 'POST' && pathname === '/api/secret-scan') {
        const body = await readJsonBody(req);
        const dirPath = body.directory || '.';
        const startMs = Date.now();
        const startedAt = new Date().toISOString();

        const resScan = await scanDirectory(dirPath, {
          includeGitHistory: Boolean(body.includeGitHistory),
          maxCommits: Number.isInteger(body.maxCommits) ? body.maxCommits : 20,
        });

        const findings = sortFindings(resScan.findings);
        const summary = calculateSecurityScore(findings);
        const report = {
          id: crypto.randomUUID(),
          type: 'secret-scan',
          tool: 'AegisProbe',
          version: '3.1.0',
          startedAt,
          completedAt: new Date().toISOString(),
          durationMs: Date.now() - startMs,
          rootDir: resScan.rootDir,
          filesScanned: resScan.filesScanned,
          skippedFiles: resScan.skippedFiles,
          commitsScanned: resScan.commitsScanned,
          summary,
          findings,
        };
        await storage.save(report);
        sendJson(res, 201, report);
        return;
      }

      // Dependency & Supply-Chain audit
      if (method === 'POST' && pathname === '/api/dep-scan') {
        const body = await readJsonBody(req);
        const dirPath = body.directory || '.';
        const startMs = Date.now();
        const startedAt = new Date().toISOString();

        const resDeps = await auditDependencies(dirPath, {
          online: Boolean(body.online),
        });
        const findings = sortFindings(resDeps.findings);
        const summary = calculateSecurityScore(findings);
        const report = {
          id: crypto.randomUUID(),
          type: 'dep-scan',
          tool: 'AegisProbe',
          version: '3.1.0',
          startedAt,
          completedAt: new Date().toISOString(),
          durationMs: Date.now() - startMs,
          rootDir: resDeps.rootDir,
          projectName: resDeps.projectName,
          inspectedFiles: resDeps.inspectedFiles,
          npmDependenciesCount: resDeps.npmDependenciesCount,
          lockPackagesCount: resDeps.lockPackagesCount,
          pythonDependenciesCount: resDeps.pythonDependenciesCount,
          osvStatus: resDeps.osvStatus,
          cveMatches: resDeps.cveMatches,
          sbomComponents: resDeps.sbomComponents,
          summary,
          findings,
        };
        await storage.save(report);
        sendJson(res, 201, report);
        return;
      }

      // Mini-SIEM Log Threat Analyzer
      if (method === 'POST' && pathname === '/api/log-scan') {
        const body = await readJsonBody(req);
        const startMs = Date.now();
        const startedAt = new Date().toISOString();

        let resLogs;
        if (body.useSample) {
          resLogs = analyzeLogText(SAMPLE_ATTACK_LOG, { source: 'sample-attack.log' });
        } else if (typeof body.logText === 'string' && body.logText.trim()) {
          resLogs = analyzeLogText(body.logText, { source: body.source || 'pasted-logs' });
        } else if (body.filePath) {
          resLogs = await analyzeLogFile(body.filePath);
        } else {
          sendJson(res, 400, { error: 'Provide logText, filePath, or useSample: true.' });
          return;
        }

        const findings = sortFindings(resLogs.findings);
        const summary = calculateSecurityScore(findings);
        const report = {
          id: crypto.randomUUID(),
          type: 'log-scan',
          tool: 'AegisProbe',
          version: '3.1.0',
          startedAt,
          completedAt: new Date().toISOString(),
          durationMs: Date.now() - startMs,
          rootDir: resLogs.source,
          linesAnalyzed: resLogs.linesAnalyzed,
          uniqueIps: resLogs.uniqueIps,
          topIps: resLogs.topIps,
          summary,
          findings,
        };
        await storage.save(report);
        sendJson(res, 201, report);
        return;
      }

      // Code & CI/CD SAST audit
      if (method === 'POST' && pathname === '/api/sast-scan') {
        const body = await readJsonBody(req);
        const dirPath = body.directory || '.';
        const startMs = Date.now();
        const startedAt = new Date().toISOString();

        const resSast = await scanSastDirectory(dirPath, {
          includeTests: Boolean(body.includeTests),
        });
        const findings = sortFindings(resSast.findings);
        const summary = calculateSecurityScore(findings);
        const report = {
          id: crypto.randomUUID(),
          type: 'sast-scan',
          tool: 'AegisProbe',
          version: '3.1.0',
          startedAt,
          completedAt: new Date().toISOString(),
          durationMs: Date.now() - startMs,
          rootDir: resSast.rootDir,
          filesScanned: resSast.filesScanned,
          summary,
          findings,
        };
        await storage.save(report);
        sendJson(res, 201, report);
        return;
      }

      // Static dashboard assets
      if (method === 'GET') {
        const relPath = pathname === '/' ? 'index.html' : pathname.replace(/^\/+/, '');
        const resolved = path.resolve(PUBLIC_DIR, relPath);
        if (!resolved.startsWith(PUBLIC_DIR + path.sep) && resolved !== path.join(PUBLIC_DIR, 'index.html')) {
          sendJson(res, 403, { error: 'Forbidden' });
          return;
        }

        const content = await fs.readFile(resolved).catch(() => null);
        if (!content) {
          sendJson(res, 404, { error: 'Not Found' });
          return;
        }
        const ext = path.extname(resolved).toLowerCase();
        res.writeHead(200, { 'Content-Type': MIME_TYPES[ext] || 'application/octet-stream' });
        res.end(content);
        return;
      }

      sendJson(res, 405, { error: 'Method Not Allowed' });
    } catch (err) {
      sendJson(res, 400, { error: err.message || 'Bad Request' });
    }
  });

  return new Promise((resolve, reject) => {
    server.once('error', reject);
    server.listen(port, host, () => {
      const addr = server.address();
      const actualPort = typeof addr === 'object' && addr ? addr.port : port;
      resolve({
        server,
        host,
        port: actualPort,
        url: `http://${host}:${actualPort}`,
        storage,
        close: async () => {
          if (demoHandle) {
            await demoHandle.close();
            demoHandle = null;
          }
          await new Promise((resClose) => server.close(() => resClose()));
        },
      });
    });
  });
}
