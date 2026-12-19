const state = {
  activeReport: null,
  history: [],
  activeTab: 'findings',
  labStatus: { running: false, url: null },
};

const els = {
  labStatusBadge: document.getElementById('labStatusBadge'),
  toggleLabBtn: document.getElementById('toggleLabBtn'),
  scanLabBtn: document.getElementById('scanLabBtn'),
  historyList: document.getElementById('historyList'),
  refreshHistoryBtn: document.getElementById('refreshHistoryBtn'),
  tabTargetBtn: document.getElementById('tabTargetBtn'),
  tabSecretBtn: document.getElementById('tabSecretBtn'),
  tabDepsBtn: document.getElementById('tabDepsBtn'),
  tabSastBtn: document.getElementById('tabSastBtn'),
  tabLogsBtn: document.getElementById('tabLogsBtn'),
  targetScanForm: document.getElementById('targetScanForm'),
  secretScanForm: document.getElementById('secretScanForm'),
  depScanForm: document.getElementById('depScanForm'),
  sastScanForm: document.getElementById('sastScanForm'),
  logScanForm: document.getElementById('logScanForm'),
  targetInput: document.getElementById('targetInput'),
  portsInput: document.getElementById('portsInput'),
  optPorts: document.getElementById('optPorts'),
  optDns: document.getElementById('optDns'),
  optTls: document.getElementById('optTls'),
  optHttp: document.getElementById('optHttp'),
  optPaths: document.getElementById('optPaths'),
  optAppSec: document.getElementById('optAppSec'),
  optCrawl: document.getElementById('optCrawl'),
  optRules: document.getElementById('optRules'),
  optCt: document.getElementById('optCt'),
  optRace: document.getElementById('optRace'),
  authHeaderInput: document.getElementById('authHeaderInput'),
  altAuthHeaderInput: document.getElementById('altAuthHeaderInput'),
  scopeInput: document.getElementById('scopeInput'),
  secretDirInput: document.getElementById('secretDirInput'),
  maxCommitsInput: document.getElementById('maxCommitsInput'),
  optGitHistory: document.getElementById('optGitHistory'),
  depDirInput: document.getElementById('depDirInput'),
  optDepOnline: document.getElementById('optDepOnline'),
  sastDirInput: document.getElementById('sastDirInput'),
  optSastIncludeTests: document.getElementById('optSastIncludeTests'),
  logTextInput: document.getElementById('logTextInput'),
  logFileInput: document.getElementById('logFileInput'),
  loadSampleLogBtn: document.getElementById('loadSampleLogBtn'),
  runTargetScanBtn: document.getElementById('runTargetScanBtn'),
  runSecretScanBtn: document.getElementById('runSecretScanBtn'),
  runDepScanBtn: document.getElementById('runDepScanBtn'),
  runSastScanBtn: document.getElementById('runSastScanBtn'),
  runLogScanBtn: document.getElementById('runLogScanBtn'),
  progressBarWrap: document.getElementById('progressBarWrap'),
  progressMessage: document.getElementById('progressMessage'),
  progressPercent: document.getElementById('progressPercent'),
  progressFill: document.getElementById('progressFill'),
  errorBanner: document.getElementById('errorBanner'),
  emptyStatePanel: document.getElementById('emptyStatePanel'),
  reportContainer: document.getElementById('reportContainer'),
  gaugeArc: document.getElementById('gaugeArc'),
  scoreValue: document.getElementById('scoreValue'),
  gradeBadge: document.getElementById('gradeBadge'),
  reportTargetTitle: document.getElementById('reportTargetTitle'),
  riskLevelPill: document.getElementById('riskLevelPill'),
  reportMetaLine: document.getElementById('reportMetaLine'),
  compareSelect: document.getElementById('compareSelect'),
  diffBanner: document.getElementById('diffBanner'),
  kpiCritical: document.getElementById('kpiCritical'),
  kpiHigh: document.getElementById('kpiHigh'),
  kpiMedium: document.getElementById('kpiMedium'),
  kpiLow: document.getElementById('kpiLow'),
  kpiInfo: document.getElementById('kpiInfo'),
  exportJsonBtn: document.getElementById('exportJsonBtn'),
  exportSarifBtn: document.getElementById('exportSarifBtn'),
  exportHtmlBtn: document.getElementById('exportHtmlBtn'),
  exportMdBtn: document.getElementById('exportMdBtn'),
  exportBountyBtn: document.getElementById('exportBountyBtn'),
  exportSbomBtn: document.getElementById('exportSbomBtn'),
  verifiedOnlyCheck: document.getElementById('verifiedOnlyCheck'),
  bountyOnlyCheck: document.getElementById('bountyOnlyCheck'),
  viewFindingsBtn: document.getElementById('viewFindingsBtn'),
  viewPortsBtn: document.getElementById('viewPortsBtn'),
  viewTelemetryBtn: document.getElementById('viewTelemetryBtn'),
  viewBreachBtn: document.getElementById('viewBreachBtn'),
  breachView: document.getElementById('breachView'),
  breachCount: document.getElementById('breachCount'),
  findingSearchInput: document.getElementById('findingSearchInput'),
  severityFilter: document.getElementById('severityFilter'),
  findingsView: document.getElementById('findingsView'),
  portsView: document.getElementById('portsView'),
  telemetryView: document.getElementById('telemetryView'),
};

function clearNode(node) {
  while (node.firstChild) {
    node.removeChild(node.firstChild);
  }
}

function el(tag, className, text) {
  const node = document.createElement(tag);
  if (className) node.className = className;
  if (text !== undefined && text !== null) node.textContent = String(text);
  return node;
}

function showError(msg) {
  if (!msg) {
    els.errorBanner.classList.add('hidden');
    els.errorBanner.textContent = '';
    return;
  }
  els.errorBanner.textContent = msg;
  els.errorBanner.classList.remove('hidden');
}

function setProgress(visible, percent = 0, message = '') {
  if (!visible) {
    els.progressBarWrap.classList.add('hidden');
    return;
  }
  els.progressBarWrap.classList.remove('hidden');
  els.progressPercent.textContent = `${percent}%`;
  els.progressMessage.textContent = message;
  els.progressFill.style.width = `${percent}%`;
}

async function apiFetch(url, options = {}) {
  const res = await fetch(url, options);
  const data = await res.json().catch(() => ({}));
  if (!res.ok) {
    throw new Error(data.error || `Request failed (${res.status})`);
  }
  return data;
}

function renderLabStatus(status) {
  state.labStatus = status;
  if (status.running && status.url) {
    els.labStatusBadge.textContent = `Practice Lab: ${status.url}`;
    els.labStatusBadge.className = 'pill pill-ok';
    els.toggleLabBtn.textContent = 'Stop Practice Lab';
    els.scanLabBtn.classList.remove('hidden');
  } else {
    els.labStatusBadge.textContent = 'Practice Lab: Offline';
    els.labStatusBadge.className = 'pill pill-muted';
    els.toggleLabBtn.textContent = 'Start Practice Lab';
    els.scanLabBtn.classList.add('hidden');
  }
}

async function refreshLabStatus() {
  const status = await apiFetch('/api/demo-target/status');
  renderLabStatus(status);
}

function getKindLabel(type) {
  if (type === 'secret-scan') return 'Secrets';
  if (type === 'dep-scan') return 'Deps';
  if (type === 'sast-scan') return 'SAST / CI';
  if (type === 'log-scan') return 'SIEM Logs';
  return 'Target';
}

async function refreshHistory() {
  const data = await apiFetch('/api/scans');
  state.history = data.scans || [];
  clearNode(els.historyList);

  if (state.history.length === 0) {
    els.historyList.appendChild(el('div', 'empty-note', 'No scans recorded yet.'));
  } else {
    for (const item of state.history) {
      const row = el('div', `history-item${state.activeReport?.id === item.id ? ' active' : ''}`);
      const main = el('div', 'history-main');
      main.appendChild(el('div', 'history-target', item.target));
      const grade = item.summary?.grade || '-';
      const score = item.summary?.score ?? '--';
      main.appendChild(
        el(
          'div',
          'history-sub',
          `${getKindLabel(item.type)} • Score ${score}/100 (${grade}) • ${item.summary?.totalFindings || 0} findings`,
        ),
      );

      const delBtn = el('button', 'btn-icon', '✕');
      delBtn.type = 'button';
      delBtn.title = 'Delete scan';
      delBtn.addEventListener('click', async (evt) => {
        evt.stopPropagation();
        await apiFetch(`/api/scans/${item.id}`, { method: 'DELETE' });
        if (state.activeReport?.id === item.id) {
          state.activeReport = null;
          els.reportContainer.classList.add('hidden');
          els.emptyStatePanel.classList.remove('hidden');
        }
        await refreshHistory();
      });

      row.appendChild(main);
      row.appendChild(delBtn);
      row.addEventListener('click', () => loadReportById(item.id));
      els.historyList.appendChild(row);
    }
  }

  refreshCompareOptions();
}

function refreshCompareOptions() {
  clearNode(els.compareSelect);
  const placeholder = el('option', '', 'Compare with baseline...');
  placeholder.value = '';
  els.compareSelect.appendChild(placeholder);

  if (!state.activeReport) return;
  for (const item of state.history) {
    if (item.id === state.activeReport.id) continue;
    const opt = el(
      'option',
      '',
      `${getKindLabel(item.type)}: ${item.target} (${item.summary?.score ?? '--'}/100)`,
    );
    opt.value = item.id;
    els.compareSelect.appendChild(opt);
  }
}

async function loadReportById(id) {
  showError('');
  const report = await apiFetch(`/api/scans/${id}`);
  renderReport(report);
  await refreshHistory();
}

function renderReport(report) {
  state.activeReport = report;
  els.emptyStatePanel.classList.add('hidden');
  els.reportContainer.classList.remove('hidden');
  els.diffBanner.classList.add('hidden');
  clearNode(els.diffBanner);

  const summary = report.summary || { score: 0, grade: '-', riskLevel: 'UNKNOWN', counts: {} };
  const targetLabel = report.target?.baseUrl || report.rootDir || 'Target';

  els.reportTargetTitle.textContent = targetLabel;
  const inconclusive = Boolean(summary.inconclusive) || typeof summary.score !== 'number';
  els.scoreValue.textContent = inconclusive ? 'N/A' : String(summary.score);
  els.gradeBadge.textContent = inconclusive ? 'Inconclusive' : `Grade ${summary.grade}`;

  const circumference = 314;
  const gaugeScore = inconclusive ? 0 : Math.max(0, Math.min(100, summary.score));
  els.gaugeArc.style.strokeDashoffset = String(circumference - (circumference * gaugeScore) / 100);
  els.gaugeArc.style.stroke = inconclusive
    ? '#64748b'
    : summary.score >= 85 ? '#10b981' : summary.score >= 60 ? '#eab308' : '#ff3b5c';

  els.riskLevelPill.textContent = inconclusive ? 'UNREACHABLE' : `${summary.riskLevel} RISK`;
  els.riskLevelPill.className = `pill sev-bg-${inconclusive ? 'INFO' : summary.riskLevel === 'MINIMAL' ? 'LOW' : summary.riskLevel}`;
  if (inconclusive) showError(`Scan inconclusive: ${summary.inconclusiveReason || 'target unreachable'}`);

  let modeStr = `Target Posture Scan • ${report.durationMs || 0}ms`;
  if (report.type === 'secret-scan') {
    modeStr = `Secret Audit • ${report.filesScanned || 0} files • ${report.commitsScanned || 0} commits`;
  } else if (report.type === 'dep-scan') {
    modeStr = `Supply-Chain Audit • ${(report.inspectedFiles || []).join(', ') || '0 files'} • OSV ${report.osvStatus || 'offline'}`;
  } else if (report.type === 'sast-scan') {
    modeStr = `Code, IaC & CI SAST • ${report.filesScanned || 0} files scanned`;
  } else if (report.type === 'code-audit') {
    modeStr = `Full Code Audit • ${report.filesScanned || 0} files • ${(report.inspectedFiles || []).join(', ') || 'no manifests'}`;
  } else if (report.type === 'log-scan') {
    modeStr = `Mini-SIEM Log Analysis • ${report.linesAnalyzed || 0} lines • ${report.uniqueIps || 0} unique IPs`;
  }
  const bs = summary.bountySummary;
  const acc = summary.accuracySummary;
  const accInfo = acc ? ` • Verified: ${(acc.CONFIRMED || 0) + (acc.HIGH || 0)}` : '';
  const bountyInfo = bs ? ` • Bounty Leads: ${bs.payoutLeads} (${bs.chainable} chainable)` : '';
  els.reportMetaLine.textContent = `${modeStr}${accInfo}${bountyInfo} • Completed ${new Date(report.completedAt || report.startedAt).toLocaleString()}`;
  if (els.exportSbomBtn) {
    els.exportSbomBtn.classList.toggle('hidden', report.type !== 'dep-scan');
  }

  els.kpiCritical.textContent = String(summary.counts?.CRITICAL || 0);
  els.kpiHigh.textContent = String(summary.counts?.HIGH || 0);
  els.kpiMedium.textContent = String(summary.counts?.MEDIUM || 0);
  els.kpiLow.textContent = String(summary.counts?.LOW || 0);
  els.kpiInfo.textContent = String(summary.counts?.INFO || 0);

  refreshCompareOptions();
  renderFindings();
  renderBreachPaths();
  renderPorts();
  renderTelemetry();
}

function renderBreachPaths() {
  const report = state.activeReport;
  if (!report || !els.breachView) return;
  clearNode(els.breachView);
  const paths = report.attackPaths || [];
  const plan = report.fixPlan || [];
  els.breachCount.textContent = String(paths.length);

  const pathsHead = el('h3', 'section-title', `Breach Paths (${paths.length})`);
  els.breachView.appendChild(pathsHead);
  els.breachView.appendChild(
    el('p', 'muted', 'Findings correlated into end-to-end attack chains. Each step is mapped to MITRE ATT&CK; removing any one step breaks the chain.'),
  );
  if (paths.length === 0) {
    els.breachView.appendChild(el('div', 'empty-note', 'No multi-step attack chains were formed by the current findings.'));
  }
  for (const ap of paths) {
    const card = el('div', `finding-card breach-card sev-${ap.severity}`);
    const head = el('div', 'finding-head');
    head.appendChild(el('span', `pill sev-bg-${ap.severity}`, ap.severity));
    head.appendChild(el('strong', 'finding-title', ap.title));
    card.appendChild(head);
    const list = el('ol', 'breach-steps');
    for (const step of ap.steps) {
      const li = el('li');
      li.appendChild(el('strong', null, step.label));
      li.appendChild(el('span', 'tag-chip', step.technique));
      li.appendChild(el('div', 'muted', `via ${step.findings.map((f) => f.title).join('; ')}`));
      list.appendChild(li);
    }
    card.appendChild(list);
    card.appendChild(el('div', 'muted', `Impact: ${ap.impact}`));
    card.appendChild(el('div', 'breach-fix', `Break the chain: ${ap.breakPoint?.advice || ap.breakPoint?.step || ''}`));
    els.breachView.appendChild(card);
  }

  els.breachView.appendChild(el('h3', 'section-title', 'Fix-First Plan'));
  if (plan.length === 0) {
    els.breachView.appendChild(el('div', 'empty-note', 'Nothing to fix. No actionable findings.'));
    return;
  }
  const ol = el('ol', 'fix-plan');
  for (const item of plan) {
    const li = el('li');
    li.appendChild(el('span', `pill sev-bg-${item.worstSeverity}`, item.worstSeverity));
    li.appendChild(el('span', 'fix-action', ` ${item.action}`));
    const gains = [];
    if (item.breaksAttackPaths.length) gains.push(`breaks ${item.breaksAttackPaths.length} breach path(s)`);
    if (item.scoreGain > 0) gains.push(`+${item.scoreGain} score`);
    gains.push(`resolves ${item.resolves.length} finding(s)`);
    li.appendChild(el('div', 'muted', gains.join(' • ')));
    ol.appendChild(li);
  }
  els.breachView.appendChild(ol);
}

function renderFindings() {
  const report = state.activeReport;
  if (!report) return;
  clearNode(els.findingsView);

  const sevFilter = els.severityFilter.value;
  const verifiedOnly = Boolean(els.verifiedOnlyCheck?.checked);
  const bountyOnly = Boolean(els.bountyOnlyCheck?.checked);
  const query = els.findingSearchInput.value.trim().toLowerCase();

  const filtered = (report.findings || []).filter((f) => {
    if (verifiedOnly && f.confidence !== 'CONFIRMED' && f.confidence !== 'HIGH' && !f.verified) return false;
    if (bountyOnly && f.bounty?.signal === 'NOISE_OOS') return false;
    if (sevFilter !== 'ALL' && f.severity !== sevFilter) return false;
    if (query) {
      const hay = `${f.title} ${f.category} ${f.description} ${f.evidence} ${f.location}`.toLowerCase();
      if (!hay.includes(query)) return false;
    }
    return true;
  });

  if (filtered.length === 0) {
    els.findingsView.appendChild(el('div', 'empty-note', 'No findings match the current filter.'));
    return;
  }

  for (const f of filtered) {
    const card = el('div', `finding-card sev-${f.severity}`);
    const top = el('div', 'finding-top');
    top.appendChild(el('div', 'finding-title', f.title));

    const tags = el('div', 'finding-tags');
    tags.appendChild(el('span', `sev-badge sev-bg-${f.severity}`, f.severity));
    if (f.cvss && typeof f.cvss.score === 'number') {
      tags.appendChild(el('span', 'tag-chip', `CVSS ${f.cvss.score.toFixed(1)}`));
    }
    if (f.confidence) {
      const confText =
        f.confidence === 'CONFIRMED' ? 'CONFIRMED' : f.confidence === 'HIGH' ? 'HIGH CONF' : 'VERIFY';
      const confCls =
        f.confidence === 'CONFIRMED'
          ? 'tag-chip chip-confirmed'
          : f.confidence === 'HIGH'
            ? 'tag-chip'
            : 'tag-chip chip-verify';
      tags.appendChild(el('span', confCls, confText));
    }
    if (f.bounty?.signal) {
      const bLabel =
        f.bounty.signal === 'PAYOUT_CANDIDATE'
          ? 'BOUNTY LEAD'
          : f.bounty.signal === 'CHAIN_FOR_IMPACT'
            ? 'CHAINABLE'
            : 'OOS NOISE';
      const bCls = f.bounty.signal === 'PAYOUT_CANDIDATE' ? 'sev-badge sev-bg-HIGH' : 'tag-chip';
      tags.appendChild(el('span', bCls, bLabel));
    }
    tags.appendChild(el('span', 'tag-chip', f.category));
    if (f.cwe) tags.appendChild(el('span', 'tag-chip', f.cwe));
    top.appendChild(tags);
    card.appendChild(top);

    card.appendChild(el('div', 'finding-desc', f.description));

    if (f.location) {
      const locLine = el('div', 'finding-detail');
      locLine.appendChild(el('strong', '', 'Location: '));
      locLine.appendChild(el('code', '', f.location));
      card.appendChild(locLine);
    }

    if (f.evidence) {
      const evLine = el('div', 'finding-detail');
      evLine.appendChild(el('strong', '', 'Evidence: '));
      evLine.appendChild(el('code', '', f.evidence));
      card.appendChild(evLine);
    }

    if (f.impact) {
      const impLine = el('div', 'finding-detail');
      impLine.appendChild(el('strong', '', 'Impact: '));
      impLine.appendChild(document.createTextNode(f.impact));
      card.appendChild(impLine);
    }

    if (f.poc?.curl) {
      const pocLine = el('div', 'finding-detail');
      pocLine.appendChild(el('strong', '', 'Verify PoC: '));
      pocLine.appendChild(el('code', '', f.poc.curl));
      card.appendChild(pocLine);
    }

    if (f.remediation) {
      const remLine = el('div', 'finding-detail');
      remLine.appendChild(el('strong', '', 'Remediation: '));
      remLine.appendChild(document.createTextNode(f.remediation));
      card.appendChild(remLine);
    }

    if (f.fixSnippet) {
      const patchLine = el('div', 'finding-detail');
      patchLine.appendChild(el('strong', '', 'Suggested Patch: '));
      patchLine.appendChild(el('code', '', f.fixSnippet));
      card.appendChild(patchLine);
    }

    if (f.bounty && f.bounty.signal !== 'NOISE_OOS') {
      const vrtLine = el('div', 'finding-detail');
      vrtLine.appendChild(el('strong', '', `Bugcrowd VRT (${f.bounty.dupeRisk} Dupe Risk): `));
      vrtLine.appendChild(document.createTextNode(`${f.bounty.vrt} — Tip: ${f.bounty.hint}`));
      card.appendChild(vrtLine);
    }

    els.findingsView.appendChild(card);
  }
}

function renderPorts() {
  const report = state.activeReport;
  clearNode(els.portsView);
  const portsMod = report?.modules?.ports;

  if (!portsMod) {
    els.portsView.appendChild(el('div', 'empty-note', 'Port scanning data is not included in this report.'));
    return;
  }

  els.portsView.appendChild(
    el(
      'div',
      'empty-note',
      `Scanned ${portsMod.scannedCount} ports in ${portsMod.durationMs}ms • Open: ${portsMod.openPorts.length} • Closed: ${portsMod.closedCount} • Filtered: ${portsMod.filteredCount}`,
    ),
  );

  if (portsMod.openPorts.length === 0) {
    els.portsView.appendChild(el('div', 'empty-note', 'No open TCP ports discovered.'));
    return;
  }

  const table = el('table', 'data-table');
  const thead = el('thead');
  const headRow = el('tr');
  for (const h of ['Port', 'Service', 'Risk', 'Banner']) headRow.appendChild(el('th', '', h));
  thead.appendChild(headRow);
  table.appendChild(thead);

  const tbody = el('tbody');
  for (const p of portsMod.openPorts) {
    const tr = el('tr');
    tr.appendChild(el('td', '', `${p.port}/tcp`));
    tr.appendChild(el('td', '', p.service));
    tr.appendChild(el('td', '', p.risk));
    tr.appendChild(el('td', '', p.banner || '-'));
    tbody.appendChild(tr);
  }
  table.appendChild(tbody);
  els.portsView.appendChild(table);
}

function addTelemetryRow(card, key, val) {
  const row = el('div', 'tele-row');
  row.appendChild(el('span', 'tele-key', key));
  row.appendChild(el('span', 'tele-val', val ?? '-'));
  card.appendChild(row);
}

function renderTelemetry() {
  const report = state.activeReport;
  clearNode(els.telemetryView);
  if (!report) return;

  const grid = el('div', 'telemetry-grid');

  if (report.type === 'dep-scan') {
    const card = el('div', 'tele-card');
    card.appendChild(el('h4', '', 'Supply-Chain Telemetry'));
    addTelemetryRow(card, 'Manifests', (report.inspectedFiles || []).join(', ') || 'None');
    addTelemetryRow(card, 'npm Direct Deps', report.npmDependenciesCount || 0);
    addTelemetryRow(card, 'Lockfile Entries', report.lockPackagesCount || 0);
    addTelemetryRow(card, 'Python Reqs', report.pythonDependenciesCount || 0);
    addTelemetryRow(card, 'OSV.dev Lookup', report.osvStatus || 'offline');
    addTelemetryRow(card, 'CVE Matches', (report.cveMatches || []).length);
    grid.appendChild(card);
    els.telemetryView.appendChild(grid);
    return;
  }

  if (report.type === 'sast-scan') {
    const card = el('div', 'tele-card');
    card.appendChild(el('h4', '', 'Code, IaC & CI/CD Audit Telemetry'));
    addTelemetryRow(card, 'Root Directory', report.rootDir || '-');
    addTelemetryRow(card, 'Files Scanned (Code/IaC/CI)', report.filesScanned || 0);
    grid.appendChild(card);
    els.telemetryView.appendChild(grid);
    return;
  }

  if (report.type === 'log-scan') {
    const card = el('div', 'tele-card');
    card.appendChild(el('h4', '', 'Log Source & IP Telemetry'));
    addTelemetryRow(card, 'Source', report.rootDir);
    addTelemetryRow(card, 'Lines Analyzed', report.linesAnalyzed || 0);
    addTelemetryRow(card, 'Unique IPs', report.uniqueIps || 0);
    for (const item of report.topIps || []) {
      addTelemetryRow(card, `IP ${item.ip}`, `${item.count} event(s)`);
    }
    grid.appendChild(card);
    els.telemetryView.appendChild(grid);
    return;
  }

  if (!report.modules) {
    els.telemetryView.appendChild(el('div', 'empty-note', 'Extended telemetry is shown for target, dependency, and SIEM scans.'));
    return;
  }

  if (report.modules.http) {
    const httpMod = report.modules.http;
    const card = el('div', 'tele-card');
    card.appendChild(el('h4', '', 'HTTP Security Posture'));
    addTelemetryRow(card, 'Reachable', httpMod.reachable ? 'Yes' : 'No');
    addTelemetryRow(card, 'Final URL', httpMod.finalUrl);
    addTelemetryRow(card, 'Status Code', httpMod.statusCode);
    addTelemetryRow(card, 'Server Header', httpMod.headers?.server || 'Hidden');
    addTelemetryRow(card, 'HSTS', httpMod.headers?.strictTransportSecurity ? 'Present' : 'Missing');
    addTelemetryRow(card, 'CSP', httpMod.headers?.contentSecurityPolicy ? 'Present' : 'Missing');
    addTelemetryRow(card, 'X-Frame-Options', httpMod.headers?.xFrameOptions || 'Missing');
    addTelemetryRow(card, 'CORS ACAO', httpMod.cors?.acao || 'None');
    addTelemetryRow(card, 'Allowed Methods', (httpMod.allowedMethods || []).join(', ') || '-');
    addTelemetryRow(card, 'Source Maps Exposed', httpMod.sourceMapsExposed ?? 0);
    grid.appendChild(card);
  }

  if (report.modules.tls) {
    const tlsMod = report.modules.tls;
    const card = el('div', 'tele-card');
    card.appendChild(el('h4', '', 'TLS / X.509 Certificate'));
    addTelemetryRow(card, 'TLS Available', tlsMod.available ? 'Yes' : 'No');
    addTelemetryRow(card, 'Protocol', tlsMod.protocol);
    addTelemetryRow(card, 'Cipher', tlsMod.cipher);
    addTelemetryRow(card, 'CA Trusted', tlsMod.authorized ? 'Yes' : `No (${tlsMod.authorizationError || 'Unverified'})`);
    addTelemetryRow(card, 'Subject CN', tlsMod.certificate?.subject);
    addTelemetryRow(card, 'Issuer CN', tlsMod.certificate?.issuer);
    addTelemetryRow(card, 'Days Remaining', tlsMod.certificate?.daysRemaining);
    addTelemetryRow(card, 'Key Size (bits)', tlsMod.certificate?.bits);
    grid.appendChild(card);
  }

  if (report.modules.dns) {
    const dnsMod = report.modules.dns;
    const card = el('div', 'tele-card');
    card.appendChild(el('h4', '', 'DNS & Email Security'));
    addTelemetryRow(card, 'Status', dnsMod.skipped ? 'Skipped (IP/Localhost)' : 'Audited');
    addTelemetryRow(card, 'Domain', dnsMod.domain || '-');
    addTelemetryRow(card, 'SPF', dnsMod.spf || (dnsMod.skipped ? '-' : 'Missing'));
    addTelemetryRow(card, 'DMARC', dnsMod.dmarc || (dnsMod.skipped ? '-' : 'Missing'));
    addTelemetryRow(card, 'CAA Records', dnsMod.caaCount ?? 0);
    addTelemetryRow(card, 'MX Records', dnsMod.mxCount ?? 0);
    if (Array.isArray(dnsMod.ctSubdomains) && dnsMod.ctSubdomains.length > 0) {
      addTelemetryRow(card, 'CT Subdomains (crt.sh)', dnsMod.ctSubdomains.length);
    }
    grid.appendChild(card);
  }

  if (report.modules.appsec || report.modules.paths) {
    const card = el('div', 'tele-card');
    card.appendChild(el('h4', '', 'Endpoint & AppSec Probes'));
    if (report.modules.paths) {
      addTelemetryRow(card, 'Paths Probed', report.modules.paths.probedCount);
      addTelemetryRow(card, 'Exposed Paths Found', report.modules.paths.exposedPaths?.length || 0);
      addTelemetryRow(card, 'security.txt', report.modules.paths.securityTxtPresent ? 'Present' : 'Missing');
    }
    if (report.modules.appsec) {
      addTelemetryRow(card, 'Open Redirect', report.modules.appsec.openRedirectFound ? 'Vulnerable' : 'None detected');
      addTelemetryRow(card, 'GraphQL Introspection', report.modules.appsec.graphqlIntrospection ? 'Exposed' : 'Not exposed');
      addTelemetryRow(card, 'JWTs Inspected', report.modules.appsec.jwtInspectedCount ?? 0);
    }
    if (report.modules.rules) {
      addTelemetryRow(card, 'Custom Rule Probes', report.modules.rules.templatesExecuted ?? 0);
      addTelemetryRow(card, 'Differential ACL Checks', report.modules.rules.differentialChecks ?? 0);
    }
    grid.appendChild(card);
  }

  if (report.modules.crawler) {
    const cr = report.modules.crawler;
    const card = el('div', 'tele-card');
    card.appendChild(el('h4', '', 'Auto Web Crawler & OpenAPI'));
    addTelemetryRow(card, 'Pages Crawled', cr.pagesCrawled ?? 0);
    addTelemetryRow(card, 'Discovered Routes', (cr.discoveredRoutes || []).length);
    addTelemetryRow(card, 'API Endpoints', (cr.apiEndpoints || []).length);
    addTelemetryRow(card, 'OpenAPI Specs', (cr.openApiSpecs || []).join(', ') || 'None');
    grid.appendChild(card);
  }

  els.telemetryView.appendChild(grid);
}

function switchSubtab(tab) {
  state.activeTab = tab;
  els.viewFindingsBtn.classList.toggle('active', tab === 'findings');
  els.viewPortsBtn.classList.toggle('active', tab === 'ports');
  els.viewTelemetryBtn.classList.toggle('active', tab === 'telemetry');
  els.viewBreachBtn.classList.toggle('active', tab === 'breach');
  els.breachView.classList.toggle('hidden', tab !== 'breach');
  els.findingsView.classList.toggle('hidden', tab !== 'findings');
  els.portsView.classList.toggle('hidden', tab !== 'ports');
  els.telemetryView.classList.toggle('hidden', tab !== 'telemetry');
}

function switchLauncherTab(mode) {
  els.tabTargetBtn.classList.toggle('active', mode === 'target');
  els.tabSecretBtn.classList.toggle('active', mode === 'secrets');
  els.tabDepsBtn.classList.toggle('active', mode === 'deps');
  els.tabSastBtn.classList.toggle('active', mode === 'sast');
  els.tabLogsBtn.classList.toggle('active', mode === 'logs');

  els.targetScanForm.classList.toggle('hidden', mode !== 'target');
  els.secretScanForm.classList.toggle('hidden', mode !== 'secrets');
  els.depScanForm.classList.toggle('hidden', mode !== 'deps');
  els.sastScanForm.classList.toggle('hidden', mode !== 'sast');
  els.logScanForm.classList.toggle('hidden', mode !== 'logs');
}

async function pollJob(jobId) {
  while (true) {
    const job = await apiFetch(`/api/jobs/${jobId}`);
    setProgress(true, job.percent || 10, job.message || 'Scanning...');
    if (job.status === 'completed') {
      return job.reportId;
    }
    if (job.status === 'failed') {
      throw new Error(job.error || 'Scan failed');
    }
    await new Promise((r) => setTimeout(r, 300));
  }
}

async function startTargetScan(targetOverride) {
  showError('');
  const target = targetOverride || els.targetInput.value.trim();
  if (!target) return;

  els.runTargetScanBtn.disabled = true;
  setProgress(true, 5, `Queueing scan for ${target}...`);
  try {
    const job = await apiFetch('/api/jobs/scan', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({
        target,
        ports: els.portsInput.value.trim() || 'top',
        enablePorts: els.optPorts.checked,
        enableDns: els.optDns.checked,
        enableTls: els.optTls.checked ? undefined : false,
        enableHttp: els.optHttp.checked,
        enablePaths: els.optPaths.checked,
        enableAppSec: els.optAppSec.checked,
        enableCrawl: els.optCrawl?.checked !== false,
        enableRules: els.optRules?.checked !== false,
        enableCt: Boolean(els.optCt?.checked),
        enableRace: Boolean(els.optRace?.checked),
        authHeader: els.authHeaderInput?.value.trim() || undefined,
        altAuthHeader: els.altAuthHeaderInput?.value.trim() || undefined,
        scope: els.scopeInput?.value.trim() || undefined,
      }),
    });
    const reportId = await pollJob(job.jobId);
    await loadReportById(reportId);
  } catch (err) {
    showError(err.message);
  } finally {
    els.runTargetScanBtn.disabled = false;
    setTimeout(() => setProgress(false), 600);
  }
}

// Launcher tab bindings
els.tabTargetBtn.addEventListener('click', () => switchLauncherTab('target'));
els.tabSecretBtn.addEventListener('click', () => switchLauncherTab('secrets'));
els.tabDepsBtn.addEventListener('click', () => switchLauncherTab('deps'));
els.tabSastBtn.addEventListener('click', () => switchLauncherTab('sast'));
els.tabLogsBtn.addEventListener('click', () => switchLauncherTab('logs'));

els.targetScanForm.addEventListener('submit', (e) => {
  e.preventDefault();
  startTargetScan();
});

els.secretScanForm.addEventListener('submit', async (e) => {
  e.preventDefault();
  showError('');
  els.runSecretScanBtn.disabled = true;
  setProgress(true, 35, 'Auditing local files and git commit history...');
  try {
    const report = await apiFetch('/api/secret-scan', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({
        directory: els.secretDirInput.value.trim() || '.',
        includeGitHistory: els.optGitHistory.checked,
        maxCommits: Number(els.maxCommitsInput.value) || 20,
      }),
    });
    setProgress(true, 100, 'Secret audit complete.');
    renderReport(report);
    await refreshHistory();
  } catch (err) {
    showError(err.message);
  } finally {
    els.runSecretScanBtn.disabled = false;
    setTimeout(() => setProgress(false), 600);
  }
});

els.depScanForm.addEventListener('submit', async (e) => {
  e.preventDefault();
  showError('');
  els.runDepScanBtn.disabled = true;
  setProgress(true, 40, 'Auditing dependency manifests and lockfiles...');
  try {
    const report = await apiFetch('/api/dep-scan', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({
        directory: els.depDirInput.value.trim() || '.',
        online: els.optDepOnline.checked,
      }),
    });
    setProgress(true, 100, 'Supply-chain audit complete.');
    renderReport(report);
    await refreshHistory();
  } catch (err) {
    showError(err.message);
  } finally {
    els.runDepScanBtn.disabled = false;
    setTimeout(() => setProgress(false), 600);
  }
});

els.sastScanForm.addEventListener('submit', async (e) => {
  e.preventDefault();
  showError('');
  els.runSastScanBtn.disabled = true;
  setProgress(true, 40, 'Scanning Multi-Lang Code, IaC (Docker/TF/K8s) & CI workflows...');
  try {
    const report = await apiFetch('/api/sast-scan', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({
        directory: els.sastDirInput.value.trim() || '.',
        includeTests: els.optSastIncludeTests.checked,
      }),
    });
    setProgress(true, 100, 'SAST & CI audit complete.');
    renderReport(report);
    await refreshHistory();
  } catch (err) {
    showError(err.message);
  } finally {
    els.runSastScanBtn.disabled = false;
    setTimeout(() => setProgress(false), 600);
  }
});

els.loadSampleLogBtn.addEventListener('click', async () => {
  showError('');
  try {
    const res = await apiFetch('/api/log-sample');
    els.logTextInput.value = res.sampleLog || '';
  } catch (err) {
    showError(err.message);
  }
});

els.logScanForm.addEventListener('submit', async (e) => {
  e.preventDefault();
  showError('');
  els.runLogScanBtn.disabled = true;
  setProgress(true, 40, 'Running Mini-SIEM signature & brute-force analysis...');
  try {
    const payload = {};
    if (els.logTextInput.value.trim()) payload.logText = els.logTextInput.value;
    else if (els.logFileInput.value.trim()) payload.filePath = els.logFileInput.value.trim();
    else payload.useSample = true;

    const report = await apiFetch('/api/log-scan', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify(payload),
    });
    setProgress(true, 100, 'Log threat analysis complete.');
    renderReport(report);
    await refreshHistory();
  } catch (err) {
    showError(err.message);
  } finally {
    els.runLogScanBtn.disabled = false;
    setTimeout(() => setProgress(false), 600);
  }
});

els.compareSelect.addEventListener('change', async () => {
  const baselineId = els.compareSelect.value;
  if (!baselineId || !state.activeReport) {
    els.diffBanner.classList.add('hidden');
    clearNode(els.diffBanner);
    return;
  }
  try {
    const diff = await apiFetch(`/api/scans/${state.activeReport.id}/diff?baseline=${encodeURIComponent(baselineId)}`);
    clearNode(els.diffBanner);
    const deltaSign = diff.scoreDelta > 0 ? `+${diff.scoreDelta}` : String(diff.scoreDelta);
    els.diffBanner.appendChild(el('strong', '', `Baseline Comparison: Score ${deltaSign}`));
    els.diffBanner.appendChild(el('span', 'tag-chip', `New: ${diff.newCount}`));
    els.diffBanner.appendChild(el('span', 'tag-chip', `Fixed: ${diff.fixedCount}`));
    els.diffBanner.appendChild(el('span', 'tag-chip', `Unchanged: ${diff.unchangedCount}`));
    els.diffBanner.classList.remove('hidden');
  } catch (err) {
    showError(err.message);
  }
});

els.toggleLabBtn.addEventListener('click', async () => {
  showError('');
  try {
    if (state.labStatus.running) {
      const res = await apiFetch('/api/demo-target/stop', { method: 'POST', headers: { 'Content-Type': 'application/json' }, body: '{}' });
      renderLabStatus(res);
    } else {
      const res = await apiFetch('/api/demo-target/start', { method: 'POST', headers: { 'Content-Type': 'application/json' }, body: '{}' });
      renderLabStatus(res);
      els.targetInput.value = res.url;
      els.portsInput.value = String(res.port);
    }
  } catch (err) {
    showError(err.message);
  }
});

els.scanLabBtn.addEventListener('click', () => {
  if (!state.labStatus.url) return;
  switchLauncherTab('target');
  els.targetInput.value = state.labStatus.url;
  els.portsInput.value = String(state.labStatus.port);
  startTargetScan(state.labStatus.url);
});

els.refreshHistoryBtn.addEventListener('click', () => refreshHistory().catch((e) => showError(e.message)));
els.viewFindingsBtn.addEventListener('click', () => switchSubtab('findings'));
els.viewPortsBtn.addEventListener('click', () => switchSubtab('ports'));
els.viewTelemetryBtn.addEventListener('click', () => switchSubtab('telemetry'));
els.viewBreachBtn.addEventListener('click', () => switchSubtab('breach'));
els.findingSearchInput.addEventListener('input', renderFindings);
els.severityFilter.addEventListener('change', renderFindings);
if (els.verifiedOnlyCheck) {
  els.verifiedOnlyCheck.addEventListener('change', renderFindings);
}
if (els.bountyOnlyCheck) {
  els.bountyOnlyCheck.addEventListener('change', renderFindings);
}

document.querySelectorAll('.kpi-card').forEach((card) => {
  card.addEventListener('click', () => {
    const sev = card.getAttribute('data-sev');
    els.severityFilter.value = els.severityFilter.value === sev ? 'ALL' : sev;
    switchSubtab('findings');
    renderFindings();
  });
});

function downloadExport(fmt) {
  if (!state.activeReport) return;
  const extra =
    (fmt === 'h1' || fmt === 'markdown') && els.verifiedOnlyCheck?.checked ? '&verifiedOnly=true' : '';
  window.location.href = `/api/scans/${state.activeReport.id}/export?format=${fmt}${extra}`;
}

els.exportJsonBtn.addEventListener('click', () => downloadExport('json'));
els.exportSarifBtn.addEventListener('click', () => downloadExport('sarif'));
els.exportHtmlBtn.addEventListener('click', () => downloadExport('html'));
els.exportMdBtn.addEventListener('click', () => downloadExport('markdown'));
if (els.exportBountyBtn) {
  els.exportBountyBtn.addEventListener('click', () => downloadExport('h1'));
}
if (els.exportSbomBtn) {
  els.exportSbomBtn.addEventListener('click', () => downloadExport('sbom'));
}

Promise.all([refreshLabStatus(), refreshHistory()]).then(() => {
  if (state.history.length > 0) {
    loadReportById(state.history[0].id).catch(() => {});
  }
});
