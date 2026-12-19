export { parseTarget, parsePortSpec, TOP_SECURITY_PORTS } from './core/targetParser.js';
export {
  SEVERITIES,
  SEVERITY_ORDER,
  createFinding,
  sortFindings,
  calculateSecurityScore,
  compareScanReports,
} from './core/scoring.js';
export {
  parseCvss31Vector,
  scoreToSeverity,
  calculateCvss31Score,
  resolveFindingCvss,
  calibrateVectorToSeverity,
} from './core/cvss.js';
export { ATTACK_PATH_RULES, buildAttackPaths, buildFixPlan } from './core/attackPaths.js';
export { KNOWN_EXPLOITED_VERSIONS, matchKnownExploitedVersions } from './core/versionIntel.js';
export { analyzeFindings, buildReport, filterReport } from './core/reportBuilder.js';
export { VERSION } from './version.js';
export { enrichFindingReportFields, shellQuote } from './core/pocBuilder.js';
export { fetchCisaKevCatalog, fetchEpssScores, fetchCtSubdomains } from './core/threatIntel.js';
export { buildWebhookPayload, sendWebhookAlert } from './core/webhookNotifier.js';
export { parseScopeSpec, evaluateTargetScope } from './core/scopeManager.js';
export { classifyFindingBounty, summarizeBountyPotential } from './core/bountyClassifier.js';
export { runTargetScan } from './core/orchestrator.js';
export { ScanStorage } from './core/storage.js';
export { installPreCommitHook, uninstallPreCommitHook, getPreCommitHookStatus } from './core/gitHook.js';

export { scanPorts } from './scanners/portScanner.js';
export { auditTls } from './scanners/tlsAuditor.js';
export { auditHttp, sendHttpRequest } from './scanners/httpAuditor.js';
export { probeSensitivePaths } from './scanners/pathProber.js';
export { auditDns } from './scanners/dnsAuditor.js';
export { probeAppSec, inspectJwtToken, auditJwksDocument } from './scanners/appSecProber.js';
export { crawlSite, extractHtmlDiscoveryLinks, extractJsApiRoutes, extractOpenApiPaths } from './scanners/webCrawler.js';
export { auditDependencies } from './scanners/depAuditor.js';
export { analyzeLogText, analyzeLogFile, SAMPLE_ATTACK_LOG } from './scanners/logAnalyzer.js';
export { scanText, scanDirectory, scanStagedDiff, redactSecret, calculateShannonEntropy } from './scanners/secretScanner.js';
export { scanSourceCode, scanGitHubWorkflow, scanSastDirectory } from './scanners/sastScanner.js';
export { auditIacContent, auditIacDirectory } from './scanners/iacAuditor.js';
export {
  BUILTIN_CUSTOM_TEMPLATES,
  parseRuleTemplate,
  loadCustomRuleTemplates,
  runDifferentialAccessProbes,
  runCustomRuleScan,
} from './scanners/customRuleEngine.js';

export { formatJsonReport } from './reporters/jsonReporter.js';
export { formatSarifReport } from './reporters/sarifReporter.js';
export { formatHtmlReport } from './reporters/htmlReporter.js';
export { formatMarkdownReport } from './reporters/markdownReporter.js';
export { buildCycloneDxSbom, formatSbomReport } from './reporters/sbomReporter.js';
export { formatTerminalReport } from './reporters/terminalReporter.js';

export { startVulnerableTarget } from './demo/vulnerableTarget.js';
export { createDashboardServer } from './server/app.js';
