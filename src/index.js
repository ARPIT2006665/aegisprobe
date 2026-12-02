export { parseTarget, parsePortSpec, TOP_SECURITY_PORTS } from './core/targetParser.js';
export { SEVERITIES, SEVERITY_ORDER, createFinding, sortFindings, calculateSecurityScore } from './core/scoring.js';
export { runTargetScan } from './core/orchestrator.js';
export { ScanStorage } from './core/storage.js';

export { scanPorts } from './scanners/portScanner.js';
export { auditTls } from './scanners/tlsAuditor.js';
export { auditHttp, sendHttpRequest } from './scanners/httpAuditor.js';
export { probeSensitivePaths } from './scanners/pathProber.js';
export { scanText, scanDirectory, redactSecret, calculateShannonEntropy } from './scanners/secretScanner.js';

export { formatJsonReport } from './reporters/jsonReporter.js';
export { formatSarifReport } from './reporters/sarifReporter.js';
export { formatHtmlReport } from './reporters/htmlReporter.js';
export { formatTerminalReport } from './reporters/terminalReporter.js';

export { startVulnerableTarget } from './demo/vulnerableTarget.js';
export { createDashboardServer } from './server/app.js';
