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
  targetScanForm: document.getElementById('targetScanForm'),
  secretScanForm: document.getElementById('secretScanForm'),
  targetInput: document.getElementById('targetInput'),
  portsInput: document.getElementById('portsInput'),
  optPorts: document.getElementById('optPorts'),
  optTls: document.getElementById('optTls'),
  optHttp: document.getElementById('optHttp'),
  optPaths: document.getElementById('optPaths'),
  secretDirInput: document.getElementById('secretDirInput'),
  maxCommitsInput: document.getElementById('maxCommitsInput'),
  optGitHistory: document.getElementById('optGitHistory'),
  runTargetScanBtn: document.getElementById('runTargetScanBtn'),
  runSecretScanBtn: document.getElementById('runSecretScanBtn'),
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
  kpiCritical: document.getElementById('kpiCritical'),
  kpiHigh: document.getElementById('kpiHigh'),
  kpiMedium: document.getElementById('kpiMedium'),
  kpiLow: document.getElementById('kpiLow'),
  kpiInfo: document.getElementById('kpiInfo'),
  exportJsonBtn: document.getElementById('exportJsonBtn'),
  exportSarifBtn: document.getElementById('exportSarifBtn'),
  exportHtmlBtn: document.getElementById('exportHtmlBtn'),
  viewFindingsBtn: document.getElementById('viewFindingsBtn'),
  viewPortsBtn: document.getElementById('viewPortsBtn'),
  viewTelemetryBtn: document.getElementById('viewTelemetryBtn'),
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

async function refreshHistory() {
  const data = await apiFetch('/api/scans');
  state.history = data.scans || [];
  clearNode(els.historyList);

  if (state.history.length === 0) {
    els.historyList.appendChild(el('div', 'empty-note', 'No scans recorded yet.'));
    return;
  }

  for (const item of state.history) {
    const row = el('div', `history-item${state.activeReport?.id === item.id ? ' active' : ''}`);
    const main = el('div', 'history-main');
    main.appendChild(el('div', 'history-target', item.target));
    const grade = item.summary?.grade || '-';
    const score = item.summary?.score ?? '--';
    const kindLabel = item.type === 'secret-scan' ? 'Secrets' : 'Target';
    main.appendChild(
      el('div', 'history-sub', `${kindLabel} • Score ${score}/100 (${grade}) • ${item.summary?.totalFindings || 0} findings`),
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

  const summary = report.summary || { score: 0, grade: '-', riskLevel: 'UNKNOWN', counts: {} };
  const targetLabel = report.target?.baseUrl || report.rootDir || 'Target';

  els.reportTargetTitle.textContent = targetLabel;
  els.scoreValue.textContent = String(summary.score);
  els.gradeBadge.textContent = `Grade ${summary.grade}`;

  const circumference = 314;
  const offset = circumference - (circumference * Math.max(0, Math.min(100, summary.score))) / 100;
  els.gaugeArc.style.strokeDashoffset = String(offset);
  els.gaugeArc.style.stroke =
    summary.score >= 85 ? '#10b981' : summary.score >= 60 ? '#eab308' : '#ff3b5c';

  els.riskLevelPill.textContent = `${summary.riskLevel} RISK`;
  els.riskLevelPill.className = `pill sev-bg-${summary.riskLevel === 'MINIMAL' ? 'LOW' : summary.riskLevel}`;

  const modeStr =
    report.type === 'secret-scan'
      ? `Secret Audit • ${report.filesScanned || 0} files scanned • ${report.commitsScanned || 0} commits`
      : `Target Posture Scan • ${report.durationMs || 0}ms`;
  els.reportMetaLine.textContent = `${modeStr} • Completed ${new Date(report.completedAt || report.startedAt).toLocaleString()}`;

  els.kpiCritical.textContent = String(summary.counts?.CRITICAL || 0);
  els.kpiHigh.textContent = String(summary.counts?.HIGH || 0);
  els.kpiMedium.textContent = String(summary.counts?.MEDIUM || 0);
  els.kpiLow.textContent = String(summary.counts?.LOW || 0);
  els.kpiInfo.textContent = String(summary.counts?.INFO || 0);

  renderFindings();
  renderPorts();
  renderTelemetry();
}

function renderFindings() {
  const report = state.activeReport;
  if (!report) return;
  clearNode(els.findingsView);

  const sevFilter = els.severityFilter.value;
  const query = els.findingSearchInput.value.trim().toLowerCase();

  const filtered = (report.findings || []).filter((f) => {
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

    if (f.remediation) {
      const remLine = el('div', 'finding-detail');
      remLine.appendChild(el('strong', '', 'Remediation: '));
      remLine.appendChild(document.createTextNode(f.remediation));
      card.appendChild(remLine);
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
  if (!report?.modules) {
    els.telemetryView.appendChild(el('div', 'empty-note', 'HTTP/TLS telemetry is available for target scans.'));
    return;
  }

  const grid = el('div', 'telemetry-grid');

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

  if (report.modules.paths) {
    const pathMod = report.modules.paths;
    const card = el('div', 'tele-card');
    card.appendChild(el('h4', '', 'Endpoint Discovery'));
    addTelemetryRow(card, 'Paths Probed', pathMod.probedCount);
    addTelemetryRow(card, 'Exposed Paths Found', pathMod.exposedPaths?.length || 0);
    addTelemetryRow(card, 'security.txt', pathMod.securityTxtPresent ? 'Present' : 'Missing');
    grid.appendChild(card);
  }

  els.telemetryView.appendChild(grid);
}

function switchSubtab(tab) {
  state.activeTab = tab;
  els.viewFindingsBtn.classList.toggle('active', tab === 'findings');
  els.viewPortsBtn.classList.toggle('active', tab === 'ports');
  els.viewTelemetryBtn.classList.toggle('active', tab === 'telemetry');
  els.findingsView.classList.toggle('hidden', tab !== 'findings');
  els.portsView.classList.toggle('hidden', tab !== 'ports');
  els.telemetryView.classList.toggle('hidden', tab !== 'telemetry');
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
        enableTls: els.optTls.checked ? undefined : false,
        enableHttp: els.optHttp.checked,
        enablePaths: els.optPaths.checked,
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

// Event bindings
els.tabTargetBtn.addEventListener('click', () => {
  els.tabTargetBtn.classList.add('active');
  els.tabSecretBtn.classList.remove('active');
  els.targetScanForm.classList.remove('hidden');
  els.secretScanForm.classList.add('hidden');
});

els.tabSecretBtn.addEventListener('click', () => {
  els.tabSecretBtn.classList.add('active');
  els.tabTargetBtn.classList.remove('active');
  els.secretScanForm.classList.remove('hidden');
  els.targetScanForm.classList.add('hidden');
});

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

els.toggleLabBtn.addEventListener('click', async () => {
  showError('');
  try {
    if (state.labStatus.running) {
      const res = await apiFetch('/api/demo-target/stop', { method: 'POST' });
      renderLabStatus(res);
    } else {
      const res = await apiFetch('/api/demo-target/start', { method: 'POST' });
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
  els.tabTargetBtn.click();
  els.targetInput.value = state.labStatus.url;
  els.portsInput.value = String(state.labStatus.port);
  startTargetScan(state.labStatus.url);
});

els.refreshHistoryBtn.addEventListener('click', () => refreshHistory().catch((e) => showError(e.message)));
els.viewFindingsBtn.addEventListener('click', () => switchSubtab('findings'));
els.viewPortsBtn.addEventListener('click', () => switchSubtab('ports'));
els.viewTelemetryBtn.addEventListener('click', () => switchSubtab('telemetry'));
els.findingSearchInput.addEventListener('input', renderFindings);
els.severityFilter.addEventListener('change', renderFindings);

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
  window.location.href = `/api/scans/${state.activeReport.id}/export?format=${fmt}`;
}

els.exportJsonBtn.addEventListener('click', () => downloadExport('json'));
els.exportSarifBtn.addEventListener('click', () => downloadExport('sarif'));
els.exportHtmlBtn.addEventListener('click', () => downloadExport('html'));

Promise.all([refreshLabStatus(), refreshHistory()]).then(() => {
  if (state.history.length > 0) {
    loadReportById(state.history[0].id).catch(() => {});
  }
});
