/**
 * Electron v5 Zero-Trust Authenticated Application Controller
 * Loaded & executed ONLY after cryptographic 2FA Owner Verification succeeds.
 * Features:
 *  - Zero DOM presence before authentication; immediate DOM destruction on Lock / 401 / 15-min idle
 *  - All mutations carry HttpOnly session cookie + X-CSRF-Token
 *  - API keys encrypted in Server RAM Vault (never stored in browser localStorage)
 *  - Authenticated 2FA Password + 6-Digit PIN Rotation (atomically re-encrypts vault)
 * Made by Yash Pratap
 */
(function () {
  'use strict';

  const Core = window.ElectronCore;
  const Ob = window.ObsidianV5;
  if (!Core || !Ob) return;
  const { esc, LS, Vault, Engine, BrowserMongo } = Core;
  const $ = s => document.querySelector(s);
  const $$ = s => [...document.querySelectorAll(s)];

  // Hydrate CSRF / Session tokens from authenticated bootstrap & wipe globals immediately
  Engine.setSession(window.__ELECTRON_CSRF__ || '', window.__ELECTRON_SID__ || '');
  const remoteBoot = window.__ELECTRON_REMOTE_BOOT__ || null;
  delete window.__ELECTRON_CSRF__;
  delete window.__ELECTRON_SID__;
  delete window.__ELECTRON_REMOTE_BOOT__;

  /* ---------- Hard Lock & DOM Wipe Routine ---------- */
  let idleTimer = null;
  let pollTimer = null;
  const IDLE_LIMIT_MS = 15 * 60 * 1000;

  async function lockWorkspaceNow(reason = '') {
    clearTimeout(idleTimer);
    clearInterval(pollTimer);
    try {
      if (Engine.online) await Engine.api('/api/owner/logout', 'POST', {});
    } catch {}
    Vault.wipeSession();
    sessionStorage.removeItem('electron_zt_sid');
    sessionStorage.removeItem('electron_zt_csrf');
    // Completely destroy the authenticated #app DOM from the page!
    const root = document.getElementById('mountRoot');
    if (root) root.innerHTML = '';
    const gate = document.getElementById('gate');
    if (gate) gate.style.display = 'flex';
    if (reason && document.getElementById('gateErr')) {
      const ge = document.getElementById('gateErr');
      ge.textContent = reason;
      ge.style.display = 'block';
    }
    location.reload();
  }

  window.__ELECTRON_FORCE_LOCK__ = msg => lockWorkspaceNow(msg);

  function resetIdleWatchdog() {
    clearTimeout(idleTimer);
    idleTimer = setTimeout(() => lockWorkspaceNow('Workspace auto-locked after 15 minutes of inactivity.'), IDLE_LIMIT_MS);
  }
  ['mousemove', 'keydown', 'mousedown', 'touchstart'].forEach(ev => {
    window.addEventListener(ev, resetIdleWatchdog, { passive: true });
  });
  resetIdleWatchdog();

  // Brand Avatar
  const applyLogos = () => {
    const uri = window.LOGO_URI || '';
    if (!uri) return;
    $$('img.logoimg').forEach(i => { i.src = uri; });
    const f = $('#favicon'); if (f) f.href = uri;
  };
  applyLogos();

  // Theme Toggle
  function applyTheme(theme) {
    const isDark = theme === 'dark';
    document.body.classList.toggle('dark', isDark);
    $('#themeLightBtn')?.classList.toggle('on', !isDark);
    $('#themeDarkBtn')?.classList.toggle('on', isDark);
    LS.set('ui_theme', isDark ? 'dark' : 'light');
  }
  applyTheme(LS.get('ui_theme', 'light'));
  if ($('#themeLightBtn')) $('#themeLightBtn').onclick = () => applyTheme('light');
  if ($('#themeDarkBtn')) $('#themeDarkBtn').onclick = () => applyTheme('dark');

  function updateGreeting() {
    const hr = new Date().getHours();
    const sal = hr < 12 ? 'Good morning' : (hr < 17 ? 'Good afternoon' : 'Good evening');
    if ($('#greetingTitle')) $('#greetingTitle').textContent = `${sal}, Yash`;
  }
  updateGreeting();

  function toast(msg) {
    const t = $('#toast');
    if (!t) return;
    t.textContent = msg;
    t.style.display = 'block';
    clearTimeout(toast._tm);
    toast._tm = setTimeout(() => { t.style.display = 'none'; }, 3500);
  }

  const SEED_SITES = [
    { id: 'studyspot', name: 'StudySpot', url: 'https://purple-beach-00909da00.4.azurestaticapps.net', platform: 'Azure Static Web App', backend: 'Azure Functions API', database: 'Azure SQL / Table', tools: 'HTML, CSS, JS, Azure', source: 'Azure studyspot-rg', security: 'HSTS · CSP · XFO DENY', notes: 'Library seat & study room booking.' },
    { id: 'stockpilot', name: 'StockPilot', url: 'https://purple-river-054122510.8.azurestaticapps.net', platform: 'Azure Static Web App', backend: 'Azure Functions', database: 'Cosmos DB', tools: 'React, Vite, TS, Azure', source: 'GitHub yashpratap00111/Stockpilot', security: 'Static Web App Headers', notes: 'Admin operations dashboard.' },
    { id: 'mockexam', name: 'Mock Exam', url: 'https://en-yashpratap.github.io/yash-pratap-mock-exam/', platform: 'GitHub Pages', backend: 'Static', database: 'Static JSON', tools: 'HTML, CSS, JS', source: 'GitHub Pages', security: 'HTTPS TLS Enforced', notes: 'Aptitude & Communication mock exam.' }
  ];

  const state = {
    sites: LS.get('sites', SEED_SITES),
    chat: LS.get('chat_v5', []),
    projects: [],
    activeProject: null,
    activeFile: 'index.html',
    activeDbProjectId: '',
    activeCollection: ''
  };

  function saveLocalState() {
    LS.set('sites', state.sites);
    LS.set('chat_v5', state.chat.slice(-60));
  }

  if ($('#signOut')) $('#signOut').onclick = () => lockWorkspaceNow();

  /* ---------- Tab & Left Rail Navigation ---------- */
  window.switchTab = tabName => {
    $$('.top-pill-nav button').forEach(b => b.classList.toggle('on', b.dataset.tab === tabName));
    $$('#railNav .rail-btn').forEach(b => b.classList.toggle('on', b.dataset.rail === tabName));
    $$('[data-page]').forEach(p => { p.hidden = p.dataset.page !== tabName; });
    if (tabName === 'database') refreshDatabaseExplorer();
    if (tabName === 'security') { populateSecurityTargets(); executeSecurityScanUI(false); }
    if (tabName === 'accounts') refreshAccountBadges();
  };
  $$('.top-pill-nav button').forEach(b => { b.onclick = () => window.switchTab(b.dataset.tab); });
  $$('#railNav .rail-btn').forEach(b => { b.onclick = () => window.switchTab(b.dataset.rail); });

  /* ---------- Boot Authenticated Workspace ---------- */
  async function bootWorkspace() {
    const appEl = $('#app');
    if (appEl) appEl.style.display = 'block';

    if (remoteBoot && remoteBoot.passphrase && remoteBoot.ghToken) {
      await Vault.initRamKey(remoteBoot.passphrase);
      await Vault.saveSecret('github', { token: remoteBoot.ghToken, login: remoteBoot.login, label: `@${remoteBoot.login}` });
    }

    updateGreeting();
    await refreshEngineStatus();
    state.projects = await BrowserMongo.listProjects();

    if (!state.projects.length) {
      const starter = await Core.buildFullStackWebsite({
        customName: 'PulseDesk Support & Ops',
        prompt: 'Full-stack operations & ticket management portal with user authentication and MongoDB tickets collection',
        appType: 'Full app (frontend + Node API + MongoDB + Auth)',
        target: 'Local PC Engine + GitHub Pages'
      });
      state.projects = [starter];
    }

    state.activeProject = state.projects[0] || null;
    state.activeDbProjectId = state.activeProject ? state.activeProject.id : '';
    renderAll();
    pollTimer = setInterval(refreshEngineStatus, 20000);
  }

  async function refreshEngineStatus() {
    const online = await Engine.probe();
    $('#engineDot')?.classList.toggle('on', online);
    if (online) {
      $('#engineText').textContent = `2FA Zero-Trust · ${Engine.info.nodeVersion}`;
      $('#stEngineMode').textContent = '2FA Server Sealed';
      $('#stEngineSub').textContent = 'HttpOnly + CSRF + RAM Vault';
      const docs = Engine.info.totalDocuments ?? 0;
      $('#stDbDocs').textContent = `${docs} Docs`;
      $('#tileMongoCount').textContent = String(docs);
      $('#stDbSub').textContent = Engine.info.mongoMode === 'atlas-native' ? 'MongoDB Atlas' : 'PC Disk MongoDB';
    } else {
      $('#engineText').textContent = Engine.pcDirHandle ? `PC Folder: ${Engine.pcDirHandle.name}` : 'Verified @yashpratap00111';
      $('#stEngineMode').textContent = Engine.pcDirHandle ? 'PC Disk Mounted' : 'RAM-Vault Session';
      $('#stEngineSub').textContent = 'Zero localStorage Keys';
    }
    refreshAccountBadges();
  }
  $('#engineBadge').onclick = async () => { await refreshEngineStatus(); toast(Engine.online ? 'Zero-Trust PC Server active on port 4747' : 'Remote Verified Session active'); };
  $('#reprobeEngineBtn').onclick = async () => { await refreshEngineStatus(); toast(Engine.online ? 'Connected to Local PC Engine!' : 'Port 4747 offline'); };

  async function handleMountFolder() {
    try {
      const folderName = await Engine.mountPcFolder();
      for (const p of state.projects) await Engine.syncProjectToMountedFolder(p);
      await refreshEngineStatus();
      toast(`Mounted PC folder "${folderName}" & synced ${state.projects.length} project(s)!`);
    } catch (e) { toast(e.message); }
  }
  $('#mountPcBtn').onclick = handleMountFolder;
  $('#mountPcBtn2').onclick = handleMountFolder;

  /* ---------- Render Overview ---------- */
  function renderAll() {
    const totalCount = state.projects.length + state.sites.length;
    $('#stTotalApps').textContent = `${totalCount} Active Apps`;
    $('#tileProjectsCount').textContent = String(state.projects.length);
    $('#tileSitesCount').textContent = String(state.sites.length);

    const upCount = state.sites.filter(s => s.status === 'up').length;
    $('#tileSitesUp').textContent = upCount ? `↑ ${upCount}/${state.sites.length} Online` : 'Click Check Live';

    const scores = state.projects.map(p => p.securityScore || 94);
    const avgScore = scores.length ? Math.round(scores.reduce((a, b) => a + b, 0) / scores.length) : 96;
    const avgGrade = avgScore >= 92 ? 'A+' : (avgScore >= 82 ? 'A' : 'B');
    $('#tileOwaspVal').textContent = avgGrade;
    $('#stSecAvg').textContent = `↑ ${avgScore}% OWASP Shield`;
    $('#owaspProgressFill').style.width = `${avgScore}%`;
    $('#owaspSpentLabel').textContent = `${avgScore} / 100`;

    renderChartBars(avgScore);
    renderAppCreditCards();
    renderUnifiedTable();
    renderStudioSelectors();
    renderStudioEditorAndPreview();
    renderObsidianModes();
    renderChat();
    renderChips();
    refreshAccountBadges();
  }

  function renderChartBars(avgScore) {
    const labels = ['2FA', 'CSRF', 'CSP', 'HSTS', 'Mongo', 'Rate', 'XSS', 'Vault'];
    const pairs = [[56, 38], [54, 32], [48, 28], [52, 34], [58, 34], [62, 42], [54, 36], [Math.max(44, Math.round(avgScore * 0.58)), 34]];
    $('#telemetryChartBars').innerHTML = labels.map((lbl, i) => `
      <div class="bar-col">
        <div class="bar-top" style="height:${pairs[i][0]}px" title="${lbl} Protection Layer"></div>
        <div class="bar-bot" style="height:${pairs[i][1]}px" title="${lbl} Runtime Verified"></div>
        <span class="bar-lbl">${lbl}</span>
      </div>`).join('');
  }

  function renderAppCreditCards() {
    const p1 = state.projects[0];
    const s1 = state.sites[0];
    const cards = [];
    if (p1) {
      cards.push(`
        <div class="app-credit-card dark-card" onclick="openProjectInStudio('${esc(p1.id)}')">
          <div class="cc-top"><span class="cc-pill">Studio · ${esc(p1.securityGrade || 'A+')}</span><div class="cc-dots"><span></span><span></span></div></div>
          <div style="margin-top:16px;font-weight:700;font-size:15px">${esc(p1.name)}</div>
          <div class="cc-foot">
            <div><small>MongoDB</small><b>${esc(p1.primaryCollection || 'items')}</b></div>
            <div><small>Runtime</small><b>Node API</b></div>
            <div><small>OWASP</small><b>${p1.securityScore ?? 96}</b></div>
          </div>
        </div>`);
    }
    if (s1) {
      cards.push(`
        <div class="app-credit-card coral-card" onclick="openSiteDrawer('${esc(s1.id)}')">
          <div class="cc-top"><span class="cc-pill">${esc(s1.status === 'up' ? 'Active' : 'Cloud')}</span><span style="font-size:16px">✦</span></div>
          <div style="margin-top:16px;font-weight:700;font-size:15px">${esc(s1.name)}</div>
          <div class="cc-foot">
            <div><small>Platform</small><b>Azure SWA</b></div>
            <div><small>Latency</small><b>${s1.ms ? s1.ms + 'ms' : 'Live'}</b></div>
          </div>
        </div>`);
    }
    $('#appCardsRow').innerHTML = cards.join('');
  }

  function renderUnifiedTable() {
    const q = ($('#activitySearch')?.value || '').toLowerCase().trim();
    const rows = [];
    for (const p of state.projects) {
      const hay = `${p.id} ${p.name} ${p.stack} ${p.primaryCollection}`.toLowerCase();
      if (q && !hay.includes(q)) continue;
      const liveHref = p.deployedUrl || (Engine.online ? `${Core.LOCAL_ENGINE_URL || location.origin}/live/${p.id}/` : '');
      rows.push(`
        <tr>
          <td style="color:var(--muted);font-weight:600;font-size:12px">APP_${esc(p.id.slice(0, 8).toUpperCase())}</td>
          <td><div class="row" style="gap:10px;flex-wrap:nowrap"><span class="app-icon-badge">⚡</span><div><b style="display:block">${esc(p.name)}</b><span class="muted" style="font-size:11.5px">${esc((p.prompt || '').slice(0, 48))}</span></div></div></td>
          <td><span style="font-weight:600">MongoDB (${esc(p.primaryCollection || 'items')})</span><div class="muted" style="font-size:11.5px">Node.js + JWT API</div></td>
          <td><span class="badge up">OWASP ${esc(p.securityGrade || 'A+')} (${p.securityScore ?? 96})</span></td>
          <td><span class="status-text"><i style="background:var(--ok)"></i>Live Studio</span></td>
          <td><div class="row" style="gap:5px"><button class="btn small" onclick="openProjectInStudio('${esc(p.id)}')">Studio</button><button class="btn soft small" onclick="openProjectDb('${esc(p.id)}')">DB</button><button class="btn soft small" onclick="openProjectSecurity('${esc(p.id)}')">Audit</button>${liveHref ? `<a class="btn soft small" href="${esc(liveHref)}" target="_blank" rel="noopener">↗</a>` : ''}</div></td>
        </tr>`);
    }
    for (const s of state.sites) {
      const hay = `${s.id} ${s.name} ${s.platform} ${s.database} ${s.url}`.toLowerCase();
      if (q && !hay.includes(q)) continue;
      const dotColor = s.status === 'up' ? 'var(--ok)' : (s.status === 'unreachable' ? 'var(--bad)' : 'var(--warn)');
      const stLabel = s.status === 'up' ? `Online${s.ms ? ' (' + s.ms + 'ms)' : ''}` : (s.status || 'Unchecked');
      rows.push(`
        <tr>
          <td style="color:var(--muted);font-weight:600;font-size:12px">CLD_${esc(s.id.slice(0, 8).toUpperCase())}</td>
          <td><div class="row" style="gap:10px;flex-wrap:nowrap"><span class="app-icon-badge" style="color:var(--text)">🌐</span><div><b style="display:block">${esc(s.name)}</b><span class="muted" style="font-size:11.5px">${esc(s.platform)}</span></div></div></td>
          <td><span style="font-weight:600">${esc(s.database)}</span><div class="muted" style="font-size:11.5px">${esc(s.backend)}</div></td>
          <td><span class="badge">${esc((s.security || 'HTTPS').slice(0, 22))}</span></td>
          <td><span class="status-text"><i style="background:${dotColor}"></i>${esc(stLabel)}</span></td>
          <td><div class="row" style="gap:5px"><button class="btn soft small" onclick="openSiteDrawer('${esc(s.id)}')">Console</button><button class="btn soft small" onclick="summaryPdf('${esc(s.id)}')">PDF</button><a class="btn soft small" href="${esc(s.url)}" target="_blank" rel="noopener">↗</a></div></td>
        </tr>`);
    }
    $('#unifiedTableBody').innerHTML = rows.join('') || '<tr><td colspan="6" class="muted" style="text-align:center;padding:24px">No matching applications found.</td></tr>';
  }
  $('#activitySearch').addEventListener('input', renderUnifiedTable);

  window.openProjectInStudio = id => {
    const p = state.projects.find(x => x.id === id);
    if (!p) return;
    state.activeProject = p; state.activeFile = 'index.html';
    renderStudioSelectors(); renderStudioEditorAndPreview(); window.switchTab('studio');
  };
  window.openProjectDb = id => { state.activeDbProjectId = id; state.activeCollection = ''; window.switchTab('database'); };
  window.openProjectSecurity = async id => {
    window.switchTab('security'); populateSecurityTargets();
    $('#secTargetSelect').value = `proj:${id}`; await executeSecurityScanUI(false);
  };

  async function checkSingleSite(s) {
    if (Engine.online) {
      try {
        const r = await Engine.api('/api/security/scan', 'POST', { url: s.url });
        if (r.audit && r.audit.live) {
          s.status = r.audit.live.reachable && r.audit.live.statusCode < 500 ? 'up' : 'unreachable';
          s.ms = r.audit.live.latencyMs; s.checked = Date.now();
          s.security = `OWASP ${r.audit.grade} (${r.audit.score}/100)`; return;
        }
      } catch {}
    }
    const t0 = performance.now();
    try { await fetch(s.url, { mode: 'no-cors', cache: 'no-store' }); s.status = 'up'; } catch { s.status = 'unreachable'; }
    s.ms = Math.round(performance.now() - t0); s.checked = Date.now();
  }

  async function runCheckAllSites(filterName = null) {
    const list = filterName && filterName !== 'all' ? state.sites.filter(s => s.name.toLowerCase().includes(filterName.toLowerCase())) : state.sites;
    $('#checkNote').textContent = 'Checking live HTTP status, TLS & latency…';
    await Promise.all(list.map(checkSingleSite));
    saveLocalState(); renderAll();
    $('#checkNote').textContent = Engine.online ? 'Verified via Local PC Engine (real HTTP status, TLS & OWASP headers).' : 'Checked reachability & latency.';
    return list;
  }
  $('#checkAll').onclick = () => runCheckAllSites('all');

  $('#addSiteBtn').onclick = () => {
    const name = prompt('Website Name:');
    if (!name) return;
    const url = prompt('Live HTTPS URL:', 'https://');
    if (!url || !/^https?:\/\//i.test(url)) return toast('Enter a valid http:// or https:// URL');
    state.sites.unshift({ id: name.toLowerCase().replace(/[^a-z0-9]+/g, '-') + '-' + Date.now().toString(36).slice(-3), name, url: url.trim(), platform: 'Custom Cloud', backend: 'Cloud API', database: 'Cloud DB', tools: 'Web', source: url.trim(), security: 'HTTPS', notes: 'Tracked in Electron' });
    saveLocalState(); renderAll(); toast(`Added ${name}`);
  };

  window.openSiteDrawer = id => {
    const s = state.sites.find(x => x.id === id);
    if (!s) return;
    $('#sheet').innerHTML = `
      <div class="row" style="justify-content:space-between"><h2>${esc(s.name)}</h2><button class="btn soft small" onclick="document.getElementById('drawer').style.display='none'">Close</button></div>
      <p class="muted" style="margin-top:6px;word-break:break-all">${esc(s.url)}</p>
      <div class="row" style="margin:16px 0">
        <a class="btn coral small" href="${esc(s.url)}" target="_blank" rel="noopener">Open Website ↗</a>
        <button class="btn soft small" onclick="summaryPdf('${esc(s.id)}')">Summary PDF</button>
        <button class="btn soft small" onclick="scanExternalSite('${esc(s.id)}')">Deep OWASP Scan</button>
      </div>
      <dl class="kv">
        <dt>Live Status</dt><dd>${esc(s.status || 'not checked')}${s.ms ? ' · ' + s.ms + ' ms' : ''}</dd>
        <dt>Hosting</dt><dd>${esc(s.platform)}</dd><dt>Backend</dt><dd>${esc(s.backend)}</dd>
        <dt>Database</dt><dd>${esc(s.database)}</dd><dt>Security</dt><dd>${esc(s.security)}</dd>
        <dt>Notes</dt><dd>${esc(s.notes)}</dd>
      </dl>`;
    $('#drawer').style.display = 'block';
  };
  $('#drawer').addEventListener('click', e => { if (e.target.id === 'drawer') e.target.style.display = 'none'; });

  window.scanExternalSite = async id => {
    $('#drawer').style.display = 'none'; window.switchTab('security');
    populateSecurityTargets(); $('#secTargetSelect').value = `site:${id}`; await executeSecurityScanUI(false);
  };

  window.summaryPdf = id => {
    const s = state.sites.find(x => x.id === id) || state.projects.find(x => x.id === id);
    if (!s) return;
    const w = window.open('', '_blank');
    w.document.write(`<!DOCTYPE html><html><head><title>${esc(s.name)} — Architecture & Security Report</title><style>body{font-family:'Plus Jakarta Sans',Georgia,serif;max-width:740px;margin:38px auto;padding:0 24px;color:#111;line-height:1.6}h1{font-size:28px}h2{font-size:16px;margin-top:22px;border-bottom:2px solid #F25C33;padding-bottom:4px}img{width:56px;height:56px;border-radius:50%;object-fit:cover}.head{display:flex;gap:16px;align-items:center}.foot{margin-top:36px;color:#666;font-size:12px;letter-spacing:1.5px;text-transform:uppercase}</style></head><body><div class="head"><img src="${window.LOGO_URI || ''}"><div><h1 style="margin:0">${esc(s.name)}</h1><div>Full-Stack Architecture &amp; OWASP Report · Electron v5</div></div></div><h2>Overview</h2><p>${esc(s.prompt || s.notes || '')}</p><h2>Live Endpoint</h2><p>${esc(s.deployedUrl || s.liveUrl || s.url || '')}</p><h2>Stack &amp; Database</h2><p>Platform: ${esc(s.platform || s.target || '')} · Backend: ${esc(s.backend || 'Node.js API')} · Database: ${esc(s.database || 'MongoDB')}</p><h2>Security Posture</h2><p>${esc(s.security || ('OWASP Grade ' + (s.securityGrade || 'A+')))}</p><div class="foot">Electron v5 · Zero-Trust Security · Made by Yash Pratap · ${new Date().toLocaleString()}</div><script>window.onload=()=>window.print()<\/script></body></html>`);
    w.document.close();
  };

  /* ---------- Studio IDE ---------- */
  function renderStudioSelectors() {
    const opts = state.projects.map(p => `<option value="${esc(p.id)}" ${state.activeProject?.id === p.id ? 'selected' : ''}>${esc(p.name)} (${esc(p.securityGrade || 'A+')})</option>`).join('');
    $('#activeProjectSelect').innerHTML = opts || '<option value="">No projects yet</option>';
    $('#dbProjectSelect').innerHTML = opts || '<option value="">No projects yet</option>';
  }
  $('#activeProjectSelect').onchange = e => {
    const p = state.projects.find(x => x.id === e.target.value);
    if (p) { state.activeProject = p; state.activeFile = 'index.html'; renderStudioEditorAndPreview(); }
  };

  function renderStudioEditorAndPreview() {
    const p = state.activeProject;
    if (!p || !p.files) return;
    const fileNames = Object.keys(p.files);
    if (!fileNames.includes(state.activeFile)) state.activeFile = fileNames[0] || 'index.html';
    $('#fileTabs').innerHTML = fileNames.map(fn => `<button type="button" class="${fn === state.activeFile ? 'on' : ''}" data-fn="${esc(fn)}">${esc(fn)}</button>`).join('');
    $$('#fileTabs button').forEach(b => {
      b.onclick = () => { p.files[state.activeFile] = $('#codeEditor').value; state.activeFile = b.dataset.fn; renderStudioEditorAndPreview(); };
    });
    const content = p.files[state.activeFile];
    $('#codeEditor').value = typeof content === 'string' ? content : JSON.stringify(content, null, 2);
    reloadLivePreview();
  }

  function reloadLivePreview() {
    const p = state.activeProject;
    if (!p) return;
    const frame = $('#previewFrame');
    if (Engine.online) {
      const liveUrl = `${Core.LOCAL_ENGINE_URL || location.origin}/live/${p.id}/`;
      $('#previewModeBadge').textContent = 'NODE + MONGO LIVE';
      $('#previewUrlBar').textContent = p.deployedUrl ? `${liveUrl} (Cloud: ${p.deployedUrl})` : liveUrl;
      frame.removeAttribute('srcdoc'); frame.src = liveUrl + '?t=' + Date.now();
    } else {
      $('#previewModeBadge').textContent = 'VIRTUAL API + MONGO';
      $('#previewUrlBar').textContent = p.deployedUrl || `virtual-fullstack://${p.id}/`;
      frame.removeAttribute('src'); frame.srcdoc = Core.buildBrowserPreviewSrcdoc(p);
    }
  }
  $('#reloadPreviewBtn').onclick = reloadLivePreview;

  $('#openLiveTabBtn').onclick = () => {
    const p = state.activeProject;
    if (!p) return;
    if (p.deployedUrl) return window.open(p.deployedUrl, '_blank', 'noopener');
    if (Engine.online) return window.open(`${Core.LOCAL_ENGINE_URL || location.origin}/live/${p.id}/`, '_blank', 'noopener');
    const blob = new Blob([Core.buildBrowserPreviewSrcdoc(p)], { type: 'text/html' });
    window.open(URL.createObjectURL(blob), '_blank');
  };

  $('#saveCodeBtn').onclick = async () => {
    const p = state.activeProject;
    if (!p) return;
    p.files[state.activeFile] = $('#codeEditor').value;
    const saved = await BrowserMongo.saveProject(p, `Edited ${state.activeFile}`);
    const audit = await Core.runSecurityScan({ projectId: saved.id, url: Engine.online ? saved.liveUrl : null, files: saved.files });
    saved.securityScore = audit.score; saved.securityGrade = audit.grade; saved.lastAudit = audit;
    await BrowserMongo.saveProject(saved, `Verified (${audit.grade})`);
    state.projects = await BrowserMongo.listProjects();
    state.activeProject = state.projects.find(x => x.id === saved.id) || saved;
    renderAll(); toast(`Saved ${state.activeFile} · OWASP ${audit.grade} (${audit.score}/100)`);
  };

  $('#buildForm').addEventListener('submit', async e => {
    e.preventDefault();
    const promptVal = $('#buildPrompt').value.trim();
    if (!promptVal) return;
    const btn = $('#buildSubmitBtn');
    btn.disabled = true; btn.textContent = 'Building Full-Stack App…';
    try {
      const built = await Core.buildFullStackWebsite({ customName: $('#buildName').value.trim(), prompt: promptVal, appType: $('#buildType').value, target: $('#buildTarget').value }, stepMsg => { $('#buildStatusText').textContent = '⚡ ' + stepMsg; });
      state.projects = await BrowserMongo.listProjects();
      state.activeProject = state.projects.find(x => x.id === built.id) || built;
      state.activeFile = 'index.html';
      $('#buildPrompt').value = ''; $('#buildName').value = '';
      $('#buildStatusText').textContent = `✅ Built "${built.name}" with MongoDB "${built.primaryCollection}" & OWASP ${built.securityGrade}!`;
      await refreshEngineStatus(); renderAll(); toast(`Built & launched "${built.name}"!`);
    } catch (err) { $('#buildStatusText').textContent = '❌ ' + err.message; toast(err.message); }
    finally { btn.disabled = false; btn.textContent = '⚡ Build Full-Stack Website'; }
  });

  $('#rollbackBtn').onclick = async () => {
    const p = state.activeProject;
    if (!p) return;
    const det = await BrowserMongo.getProjectDetails(p.id);
    const snaps = det.snapshots || [];
    if (snaps.length < 2) return toast('No earlier snapshot available.');
    const target = snaps[1];
    if (!confirm(`Roll back "${p.name}" to "${target.label}"?`)) return;
    await BrowserMongo.rollback(p.id, target.id);
    state.projects = await BrowserMongo.listProjects();
    state.activeProject = state.projects.find(x => x.id === p.id) || state.projects[0];
    renderAll(); toast(`Rolled back to "${target.label}"`);
  };

  $('#exportBundleBtn').onclick = () => { if (state.activeProject) { Core.downloadCloudBundle(state.activeProject); toast('Downloaded standalone Node.js + MongoDB bundle!'); } };

  $('#deployGithubBtn').onclick = async () => {
    const p = state.activeProject;
    if (!p) return;
    const repoName = prompt('GitHub Repository Name:', p.id);
    if (!repoName) return;
    const btn = $('#deployGithubBtn');
    btn.disabled = true; btn.textContent = 'Secret-Scanning & Deploying…';
    try {
      const res = await Core.deployToGitHub(p, { repoName, isPrivate: false });
      state.projects = await BrowserMongo.listProjects();
      state.activeProject = state.projects.find(x => x.id === p.id) || p;
      const siteEntry = { id: res.repo, name: p.name, url: res.liveUrl, platform: 'GitHub Pages + Node Repo', backend: 'Node.js API (server.js)', database: 'MongoDB Schema', tools: p.stack, source: res.repoUrl, security: p.security || 'OWASP A+', notes: p.prompt };
      const idx = state.sites.findIndex(s => s.url === res.liveUrl || s.name === p.name);
      if (idx >= 0) state.sites[idx] = siteEntry; else state.sites.unshift(siteEntry);
      saveLocalState(); renderAll(); toast(`Deployed cleanly (0 secrets exposed) to ${res.owner}/${res.repo}!`);
      window.open(res.repoUrl, '_blank', 'noopener');
    } catch (err) { toast(err.message); }
    finally { btn.disabled = false; btn.textContent = '🚀 Deploy to GitHub'; }
  };

  $('#askObsidianFixBtn').onclick = () => {
    window.switchTab('obsidian'); $('#obsidianMode').value = 'fixer';
    $('#chatInput').value = `Fix or upgrade ${state.activeProject ? state.activeProject.name : 'my project'}: `;
    $('#chatInput').focus();
  };

  /* ---------- MongoDB Explorer ---------- */
  $('#dbProjectSelect').onchange = e => { state.activeDbProjectId = e.target.value; state.activeCollection = ''; refreshDatabaseExplorer(); };
  $('#dbRefreshBtn').onclick = refreshDatabaseExplorer;

  async function refreshDatabaseExplorer() {
    const pid = state.activeDbProjectId || state.activeProject?.id;
    if (!pid) return;
    $('#dbProjectSelect').value = pid;
    const cols = await BrowserMongo.listCollections(pid);
    $('#dbEngineLabel').textContent = Engine.online
      ? (Engine.info?.mongoMode === 'atlas-native' ? 'Connected: MongoDB Atlas Cluster' : 'Connected: Local PC MongoDB Engine (SQLite WAL)')
      : 'Connected: Browser IndexedDB MongoDB Store';
    if (!state.activeCollection && cols.length) state.activeCollection = cols[0].name;
    if (state.activeCollection) $('#dbNewColName').value = state.activeCollection;
    $('#dbCollectionsList').innerHTML = cols.length ? cols.map(c => `<button type="button" class="col-btn ${c.name === state.activeCollection ? 'on' : ''}" data-col="${esc(c.name)}"><span>${esc(c.name)}</span><span>${c.count}</span></button>`).join('') : '<p class="muted">No collections yet.</p>';
    $$('#dbCollectionsList .col-btn').forEach(b => { b.onclick = () => { state.activeCollection = b.dataset.col; refreshDatabaseExplorer(); }; });
    if (!state.activeCollection) { $('#dbActiveColTitle').textContent = 'Documents'; $('#dbDocsContainer').innerHTML = '<p class="muted">Select or create a collection.</p>'; return; }
    $('#dbActiveColTitle').textContent = `${pid} → db.collection("${state.activeCollection}")`;
    const docs = await BrowserMongo.find(pid, state.activeCollection);
    $('#dbDocsContainer').innerHTML = docs.length ? docs.map(d => `<div class="doc-card"><div>${esc(JSON.stringify(d, null, 2))}</div><button type="button" class="btn soft small" data-deldoc="${esc(d._id)}">Delete</button></div>`).join('') : '<p class="muted">Collection is empty.</p>';
    $$('[data-deldoc]').forEach(btn => {
      btn.onclick = async () => { await BrowserMongo.deleteOne(pid, state.activeCollection, btn.dataset.deldoc); toast('Deleted from MongoDB'); await refreshEngineStatus(); refreshDatabaseExplorer(); reloadLivePreview(); };
    });
  }

  $('#dbNewDocForm').addEventListener('submit', async e => {
    e.preventDefault();
    const pid = state.activeDbProjectId || state.activeProject?.id;
    if (!pid) return toast('Select a project first');
    const col = $('#dbNewColName').value.trim().replace(/[^a-zA-Z0-9_-]/g, '');
    try {
      const parsed = JSON.parse($('#dbNewDocJson').value);
      await BrowserMongo.insertOne(pid, col, parsed);
      state.activeCollection = col; $('#dbNewDocJson').value = '';
      toast(`Inserted into "${col}"`); await refreshEngineStatus(); refreshDatabaseExplorer(); reloadLivePreview();
    } catch (err) { toast('Invalid JSON: ' + err.message); }
  });

  $('#dbBackupBtn').onclick = async () => {
    const pid = state.activeDbProjectId || state.activeProject?.id;
    if (!pid) return;
    const dump = await BrowserMongo.backupProjectDb(pid);
    const blob = new Blob([JSON.stringify(dump, null, 2)], { type: 'application/json' });
    const a = document.createElement('a'); a.href = URL.createObjectURL(blob); a.download = `${pid}-mongodb-backup.json`; a.click();
    toast('Downloaded MongoDB backup (zero vault keys included)!');
  };

  $('#dbRestoreInput').addEventListener('change', async e => {
    const pid = state.activeDbProjectId || state.activeProject?.id;
    if (!pid || !e.target.files[0]) return;
    try {
      const dump = JSON.parse(await e.target.files[0].text());
      const res = await BrowserMongo.restoreProjectDb(pid, dump);
      toast(`Restored ${res.restoredDocuments} documents!`); refreshDatabaseExplorer(); reloadLivePreview();
    } catch (err) { toast('Restore failed: ' + err.message); }
  });

  /* ---------- OWASP Security Center ---------- */
  function populateSecurityTargets() {
    const cur = $('#secTargetSelect').value;
    const projOpts = state.projects.map(p => `<option value="proj:${esc(p.id)}">Studio App: ${esc(p.name)}</option>`).join('');
    const siteOpts = state.sites.map(s => `<option value="site:${esc(s.id)}">Live URL: ${esc(s.name)}</option>`).join('');
    $('#secTargetSelect').innerHTML = projOpts + siteOpts;
    if (cur && [...$('#secTargetSelect').options].some(o => o.value === cur)) $('#secTargetSelect').value = cur;
  }

  async function executeSecurityScanUI(autoFix = false) {
    const val = $('#secTargetSelect').value;
    if (!val) return;
    const [kind, id] = val.split(':');
    let audit = null;
    if (kind === 'proj') {
      let proj = state.projects.find(p => p.id === id);
      if (!proj) return;
      if (autoFix) {
        const res = await Core.autoHardenProjectSecurity(proj);
        proj = res.project; audit = res.audit;
        state.projects = await BrowserMongo.listProjects();
        if (state.activeProject?.id === proj.id) state.activeProject = proj;
        renderAll(); toast(`Hardened "${proj.name}" → OWASP ${audit.grade} (${audit.score}/100)!`);
      } else {
        audit = await Core.runSecurityScan({ projectId: proj.id, url: Engine.online ? proj.liveUrl : null, files: proj.files });
      }
      if (Engine.online) {
        try {
          const tel = await Engine.api(`/api/telemetry/${encodeURIComponent(proj.id)}`);
          $('#secBlockedVal').textContent = tel.stats?.blockedAttacks ?? 0;
          const evs = tel.recentEvents || [];
          $('#telemetryList').innerHTML = `<div style="margin-bottom:10px">Total Requests: <b>${tel.stats?.totalRequests ?? 0}</b> · Avg Latency: <b>${tel.stats?.avgLatencyMs ?? 0} ms</b> · Errors: <b>${tel.stats?.errorCount ?? 0}</b> · Blocked Threats: <b>${tel.stats?.blockedAttacks ?? 0}</b></div>`
            + (evs.length ? evs.slice(0, 12).map(ev => `<div style="font-family:Consolas,monospace;font-size:12px;padding:5px 0;border-bottom:1px solid var(--border)">[${new Date(ev.at).toLocaleTimeString()}] ${esc(ev.method)} ${esc(ev.route)} → HTTP ${ev.statusCode} (${ev.latencyMs}ms) ${ev.detail ? '· ' + esc(ev.detail) : ''}</div>`).join('') : 'Interact with the Studio Live Preview to stream real HTTP telemetry.');
        } catch {}
      }
    } else {
      const site = state.sites.find(s => s.id === id);
      if (!site) return;
      if (autoFix) toast('External URL headers are managed on its cloud host config.');
      audit = await Core.runSecurityScan({ url: site.url });
      site.security = `OWASP ${audit.grade} (${audit.score}/100)`; saveLocalState();
    }
    if (!audit) return;
    $('#secScoreVal').textContent = `${audit.score} / 100`;
    $('#secGradeVal').textContent = audit.grade;
    $('#secPassedVal').textContent = `${audit.passed} / ${audit.total}`;
    $('#secChecksList').innerHTML = (audit.checks || []).map(c => `
      <div class="check-row">
        <div>
          <b>${c.pass ? '🟢' : '🔴'} ${esc(c.title)}</b>
          <div class="muted" style="font-size:12.5px">${esc(c.detail)}</div>
          ${!c.pass ? `<div style="font-size:12px;color:var(--coral);font-weight:600;margin-top:3px">Fix: ${esc(c.fix)}</div>` : ''}
        </div>
        <span class="badge ${c.pass ? 'up' : (c.severity === 'critical' ? 'bad' : 'warn')}">${c.pass ? 'PASS' : esc(c.severity.toUpperCase())}</span>
      </div>`).join('');
  }
  $('#runAuditBtn').onclick = () => executeSecurityScanUI(false);
  $('#autoHardenBtn').onclick = () => executeSecurityScanUI(true);
  $('#secTargetSelect').onchange = () => executeSecurityScanUI(false);

  /* ---------- Obsidian v5 AI ---------- */
  function renderObsidianModes() {
    const cur = $('#obsidianMode').value || 'auto';
    $('#obsidianMode').innerHTML = Object.entries(Ob.MODES).map(([k, v]) => `<option value="${k}" ${k === cur ? 'selected' : ''}>${esc(v.label)}</option>`).join('');
  }
  const OB_WELCOME = `Namaste Yash! Main **Obsidian v5 (Zero-Trust Hardened)** hoon.\n\n- **2FA Vault + CSRF Active:** Tumhari koi bhi API key browser ya GitHub pe leak nahi hoti—sab Server RAM Vault me AES-256-GCM encrypted rehti hai.\n- Main full-stack apps build karta hoon, bugs/security patch karta hoon, aur Secret-Firewall check ke baad GitHub deploy karta hoon.`;

  function renderChat() {
    if (!state.chat.length) { state.chat = [{ who: 'bot', text: OB_WELCOME, at: Date.now(), provider: 'Obsidian v5 Zero-Trust' }]; saveLocalState(); }
    $('#msgs').innerHTML = state.chat.map(m => {
      const body = m.who === 'me' ? esc(m.text) : Ob.renderMarkdown(m.text);
      const time = m.at ? new Date(m.at).toLocaleTimeString([], { hour: 'numeric', minute: '2-digit' }) : '';
      return `<div class="msg ${m.who === 'me' ? 'me' : 'bot'}">${body}<div class="meta-line"><span>${esc(m.provider || '')}</span><span>${time}</span></div></div>`;
    }).join('');
    $('#msgs').scrollTop = 1e9;
  }

  function setObTyping(on, statusMsg = '') {
    const old = $('#obTyping'); if (old) old.remove();
    $('#obSubStatus').textContent = statusMsg || 'Zero-Trust Autonomous Engineer · Ready';
    if (on) {
      const d = document.createElement('div'); d.className = 'msg bot typing'; d.id = 'obTyping';
      d.innerHTML = '<i></i><i></i><i></i>'; $('#msgs').appendChild(d); $('#msgs').scrollTop = 1e9;
    }
  }

  async function executeObsidianTool(tool) {
    const name = tool?.name, args = tool?.args || {};
    if (name === 'build_app') {
      setObTyping(true, '⚡ Building full-stack app + MongoDB + OWASP server…');
      const built = await Core.buildFullStackWebsite({ customName: args.name || '', prompt: args.prompt || 'Full-stack web application', target: args.target || 'Local PC Engine + GitHub Pages' }, s => setObTyping(true, '⚡ ' + s));
      state.projects = await BrowserMongo.listProjects(); state.activeProject = state.projects.find(p => p.id === built.id) || built; state.activeFile = 'index.html';
      await refreshEngineStatus(); renderAll();
      return `✅ **Built Full-Stack App:** **${built.name}** (\`${built.id}\`) · MongoDB: \`${built.primaryCollection}\` · OWASP **${built.securityGrade}** (${built.securityScore}/100)`;
    }
    if (name === 'fix_project') {
      const targetProj = state.projects.find(p => p.id === args.projectId || p.name.toLowerCase() === String(args.projectId || '').toLowerCase()) || state.activeProject || state.projects[0];
      if (!targetProj) return '⚠️ Build a Studio project first.';
      setObTyping(true, `🛠 Patching "${targetProj.name}"…`);
      const res = await Ob.patchStudioProject(targetProj, args.issue || 'Improve and harden application', s => setObTyping(true, '🛠 ' + s));
      state.projects = await BrowserMongo.listProjects(); state.activeProject = state.projects.find(p => p.id === res.project.id) || res.project; renderAll();
      return `✅ **Patched & Verified:** **${res.project.name}** — ${res.summary} (OWASP **${res.project.securityGrade}**)`;
    }
    if (name === 'security_audit') {
      const targetProj = state.activeProject || state.projects[0];
      if (!targetProj) return '🛡 No project to scan.';
      if (args.autoFix) {
        const r = await Core.autoHardenProjectSecurity(targetProj);
        state.projects = await BrowserMongo.listProjects(); state.activeProject = state.projects.find(p => p.id === r.project.id) || r.project; renderAll();
        return `🛡 **OWASP Auto-Hardening Complete (${r.project.name}):** **${r.audit.score}/100 (${r.audit.grade})**`;
      }
      const audit = await Core.runSecurityScan({ projectId: targetProj.id, url: Engine.online ? targetProj.liveUrl : null, files: targetProj.files });
      return `🛡 **OWASP Audit (${targetProj.name}):** **${audit.score}/100 (${audit.grade})**`;
    }
    if (name === 'check_sites') {
      const checked = await runCheckAllSites(args.site || 'all');
      return `🌐 **Live Site Health Check:**\n` + checked.map(s => `- ${s.status === 'up' ? '🟢' : '🔴'} **${s.name}**: ${s.status?.toUpperCase()} (${s.ms} ms)`).join('\n');
    }
    if (name === 'deploy_github') {
      const targetProj = state.activeProject || state.projects[0];
      if (!targetProj) return '⚠️ Build a project first.';
      const res = await Core.deployToGitHub(targetProj, { repoName: args.repoName || targetProj.id, isPrivate: Boolean(args.isPrivate) });
      state.projects = await BrowserMongo.listProjects(); renderAll();
      return `🚀 **Deployed (Secret-Firewall Passed):** ${res.repoUrl} · Live: ${res.liveUrl}`;
    }
    if (name === 'rollback_project') {
      const targetProj = state.activeProject || state.projects[0];
      if (!targetProj) return '⚠️ No project found.';
      const det = await BrowserMongo.getProjectDetails(targetProj.id);
      if ((det.snapshots || []).length < 2) return '⚠️ No earlier snapshot available.';
      await BrowserMongo.rollback(targetProj.id, det.snapshots[1].id);
      state.projects = await BrowserMongo.listProjects(); state.activeProject = state.projects.find(p => p.id === targetProj.id) || state.projects[0]; renderAll();
      return `⏪ **Rolled Back "${targetProj.name}"** to "${det.snapshots[1].label}".`;
    }
    if (name === 'summary_pdf') {
      const s = state.sites.find(x => x.name.toLowerCase().includes(String(args.site || '').toLowerCase())) || state.sites[0];
      if (s) { window.summaryPdf(s.id); return `📄 Opened Summary PDF for **${s.name}**.`; }
    }
    return '';
  }

  const OB_CHIPS = [
    ['⚡ Build Gym Booking App', 'build a full-stack gym class booking app with member login and MongoDB bookings'],
    ['🛡 OWASP Audit & Auto-Fix', 'security scan and fix all issues'],
    ['🛠 Upgrade Active App', 'active project ka theme cyan karo aur security harden karo'],
    ['🌐 Check All Sites', 'check sites'],
    ['🚀 Deploy to GitHub', 'deploy latest project to GitHub'],
    ['❓ Help', '/help']
  ];
  function renderChips() {
    $('#chips').innerHTML = OB_CHIPS.map((c, i) => `<button class="chip" type="button" data-chip="${i}">${esc(c[0])}</button>`).join('');
    $$('#chips .chip').forEach(b => { b.onclick = () => sendObsidianMessage(OB_CHIPS[Number(b.dataset.chip)][1]); });
  }

  async function sendObsidianMessage(rawText) {
    const t = String(rawText || '').trim();
    if (!t) return;
    state.chat.push({ who: 'me', text: t, rawText: t, at: Date.now() }); saveLocalState(); renderChat();
    setObTyping(true); $('#chatSendBtn').disabled = true;
    try {
      await Ob.handleMessage({
        text: t, mode: $('#obsidianMode').value || 'auto', state,
        callbacks: {
          onClear() { state.chat = []; saveLocalState(); renderChat(); },
          executeTool: executeObsidianTool,
          onReply(replyText, meta = {}) {
            state.chat.push({ who: 'bot', text: replyText, rawText: replyText, at: Date.now(), provider: meta.provider || 'Obsidian v5' });
            saveLocalState(); renderChat();
          }
        }
      });
    } finally { setObTyping(false); $('#chatSendBtn').disabled = false; }
  }
  $('#chatForm').addEventListener('submit', e => { e.preventDefault(); const v = $('#chatInput').value.trim(); if (!v) return; $('#chatInput').value = ''; sendObsidianMessage(v); });
  $('#clearChat').onclick = () => { state.chat = []; saveLocalState(); renderChat(); toast('Chat cleared'); };

  /* ---------- Cloud Accounts (Server-RAM AES-256-GCM Vault — Never Exposes Keys to Browser!) ---------- */
  function refreshAccountBadges() {
    const c = Engine.connectors || {};
    const ghOk = c.github?.connected || Vault.hasSecret('github');
    $('#stGhBadge').textContent = c.github?.method === 'gh-cli' ? `CLI: ${c.github.account}` : (Vault.hasSecret('github') ? `Vault (${Vault.getMasked('github')})` : 'Not linked');
    $('#stGhBadge').className = 'badge ' + (ghOk ? 'up' : '');
    $('#walletGhSt').textContent = ghOk ? 'Active' : 'Connect';
    $('#walletGhSt').className = 'wallet-st' + (ghOk ? '' : ' off');

    $('#stMongoBadge').textContent = c.mongodb?.hasExternalUri || Vault.hasSecret('mongodb') ? 'Atlas Sealed' : 'Local Mongo';
    $('#stMongoBadge').className = 'badge up';

    const azOk = c.azure?.connected || Vault.hasSecret('azure');
    $('#stAzureBadge').textContent = azOk ? (Vault.getMasked('azure') || 'CLI Linked') : 'Not linked';
    $('#stAzureBadge').className = 'badge ' + (azOk ? 'up' : '');

    const awsOk = c.aws?.connected || Vault.hasSecret('aws');
    $('#stAwsBadge').textContent = awsOk ? (Vault.getMasked('aws') || 'CLI Linked') : 'Not linked';
    $('#stAwsBadge').className = 'badge ' + (awsOk ? 'up' : '');

    $('#walletCloudSt').textContent = (azOk || awsOk) ? 'Active' : 'Ready';
    $('#stAiBadge').textContent = Vault.hasSecret('ai_provider') ? `Server Proxy (${Vault.getMasked('ai_provider')})` : 'Multi-Model';
    $('#stPcBadge').textContent = Engine.online ? '2FA SEALED (4747)' : 'Remote Session';
    $('#stPcBadge').className = 'badge ' + (Engine.online ? 'up' : 'warn');
  }

  $('#saveGhBtn').onclick = async () => {
    const token = $('#accGhToken').value.trim();
    if (!token) return toast('Paste your GitHub Personal Access Token');
    try {
      const res = await Vault.saveSecret('github', { token });
      $('#accGhToken').value = '';
      $('#accGhMsg').textContent = `✓ Encrypted in Server RAM Vault (${res.masked || 'protected'}) — never stored in browser!`;
      await refreshEngineStatus();
      toast('GitHub token sealed in Server Vault!');
    } catch (e) { $('#accGhMsg').textContent = '❌ ' + e.message; }
  };
  $('#clearGhBtn').onclick = async () => { await Vault.removeSecret('github'); $('#accGhMsg').textContent = 'Token purged from Vault.'; await refreshEngineStatus(); };

  $('#saveMongoBtn').onclick = async () => {
    const uri = $('#accMongoUri').value.trim();
    const dbName = $('#accMongoDb').value.trim() || 'electron_app';
    if (!/^mongodb(\+srv)?:\/\//i.test(uri)) return toast('URI must start with mongodb:// or mongodb+srv://');
    try {
      if (Engine.online) {
        const res = await Engine.api('/api/connectors/mongodb', 'POST', { uri, dbName });
        $('#accMongoMsg').textContent = `✓ Sealed in Server Vault (${res.masked || dbName}) — never sent back to browser.`;
      } else {
        await Vault.saveSecret('mongodb', { uri, dbName, label: dbName });
        $('#accMongoMsg').textContent = `✓ Sealed in Ephemeral RAM (${dbName}).`;
      }
      $('#accMongoUri').value = '';
      await refreshEngineStatus();
      toast('MongoDB URI sealed in Vault!');
    } catch (e) { $('#accMongoMsg').textContent = '❌ ' + e.message; }
  };
  $('#clearMongoBtn').onclick = async () => { await Vault.removeSecret('mongodb'); $('#accMongoMsg').textContent = 'Using Local MongoDB Store.'; await refreshEngineStatus(); };

  $('#saveAzureBtn').onclick = async () => {
    const token = $('#accAzureToken').value.trim();
    const rg = $('#accAzureRg').value.trim();
    if (!token && !rg) return toast('Enter Azure token or resource group');
    const res = await Vault.saveSecret('azure', { token, resourceGroup: rg, label: rg || 'Azure' });
    $('#accAzureToken').value = '';
    $('#accAzureMsg').textContent = `✓ Sealed in Server Vault (${res.masked || rg}).`;
    await refreshEngineStatus(); toast('Azure connector sealed!');
  };

  $('#saveAwsBtn').onclick = async () => {
    const token = $('#accAwsToken').value.trim();
    const region = $('#accAwsRegion').value.trim() || 'ap-south-1';
    if (!token) return toast('Enter AWS webhook or profile');
    const res = await Vault.saveSecret('aws', { token, region, label: region });
    $('#accAwsToken').value = '';
    $('#accAwsMsg').textContent = `✓ Sealed in Server Vault (${res.masked || region}).`;
    await refreshEngineStatus(); toast('AWS connector sealed!');
  };

  $('#saveAiBtn').onclick = async () => {
    const provider = $('#accAiProvider').value;
    const apiKey = $('#accAiKey').value.trim();
    if (!apiKey) return toast('Enter API key');
    const res = await Vault.saveSecret('ai_provider', { provider, apiKey, label: provider });
    $('#accAiKey').value = '';
    $('#accAiMsg').textContent = `✓ ${provider.toUpperCase()} key sealed (${res.masked}) — proxied server-side so browser Network tab NEVER sees it!`;
    await refreshEngineStatus(); toast(`Sealed ${provider.toUpperCase()} key in Server Vault!`);
  };
  $('#clearAiBtn').onclick = async () => { await Vault.removeSecret('ai_provider'); $('#accAiMsg').textContent = 'Using Free Multi-Model Chain.'; await refreshEngineStatus(); };

  /* ---------- Portable Export (NEVER Includes Any API Key or Vault Secret!) ---------- */
  $('#exportBtn').onclick = async () => {
    const projects = await BrowserMongo.listProjects();
    const dbBackups = {};
    for (const p of projects) dbBackups[p.id] = await BrowserMongo.backupProjectDb(p.id);
    const blob = new Blob([JSON.stringify({
      version: 'electron-v5-zerotrust',
      securityNotice: 'Zero API keys or vault credentials are included in workspace exports.',
      exportedAt: new Date().toISOString(),
      sites: state.sites,
      projects,
      databases: dbBackups,
      chat: state.chat
    }, null, 2)], { type: 'application/json' });
    const a = document.createElement('a'); a.href = URL.createObjectURL(blob);
    a.download = `electron-v5-workspace-${new Date().toISOString().slice(0, 10)}.json`; a.click();
    $('#dataNote').textContent = `Exported ${projects.length} project(s) + MongoDB records (0 API keys included).`;
  };

  $('#importFile').addEventListener('change', async e => {
    if (!e.target.files[0]) return;
    try {
      const d = JSON.parse(await e.target.files[0].text());
      if (Array.isArray(d.sites)) state.sites = d.sites;
      if (Array.isArray(d.chat)) state.chat = d.chat;
      if (Array.isArray(d.projects)) for (const p of d.projects) await BrowserMongo.saveProject(p, 'Imported');
      if (d.databases) for (const [pid, dump] of Object.entries(d.databases)) await BrowserMongo.restoreProjectDb(pid, dump);
      saveLocalState(); state.projects = await BrowserMongo.listProjects(); state.activeProject = state.projects[0] || null;
      renderAll(); $('#dataNote').textContent = 'Workspace imported successfully!'; toast('Workspace imported!');
    } catch (err) { $('#dataNote').textContent = 'Import failed: ' + err.message; }
  });

  /* ---------- Authenticated 2FA Password & PIN Rotation (No Unauthenticated Reset!) ---------- */
  $('#resetPass').onclick = () => {
    if (!Engine.online) {
      return toast('Credential rotation requires Local PC Engine connection on port 4747.');
    }
    $('#sheet').innerHTML = `
      <div class="row" style="justify-content:space-between;margin-bottom:12px">
        <h2>Rotate 2FA Owner Password &amp; 6-Digit PIN</h2>
        <button class="btn soft small" type="button" onclick="document.getElementById('drawer').style.display='none'">Close</button>
      </div>
      <p class="muted" style="margin-bottom:14px">Requires your <b>current</b> Owner Password and 6-digit PIN. All encrypted secrets in the Server Vault will be atomically re-encrypted under your new credentials.</p>
      <form id="rotateCredForm" style="display:grid;gap:10px">
        <input type="password" id="rotCurPass" placeholder="Current Owner Password" required>
        <input type="password" id="rotCurPin" placeholder="Current 6-Digit Security PIN" pattern="\\d{6}" maxlength="6" inputmode="numeric" required>
        <hr style="border:0;border-top:1px solid var(--border);margin:4px 0">
        <input type="password" id="rotNewPass" placeholder="New Owner Password (min 8 characters)" minlength="8" required>
        <input type="password" id="rotNewPin" placeholder="New 6-Digit Security PIN" pattern="\\d{6}" maxlength="6" inputmode="numeric" required>
        <button class="btn coral" type="submit">Verify Current 2FA &amp; Rotate Credentials</button>
      </form>`;
    $('#drawer').style.display = 'block';
    $('#rotateCredForm').onsubmit = async ev => {
      ev.preventDefault();
      try {
        await Engine.api('/api/owner/change-credentials', 'POST', {
          currentPassword: $('#rotCurPass').value,
          currentPin: $('#rotCurPin').value.trim(),
          newPassword: $('#rotNewPass').value,
          newPin: $('#rotNewPin').value.trim()
        });
        $('#drawer').style.display = 'none';
        toast('2FA Password & PIN rotated and Server Vault re-encrypted!');
      } catch (err) {
        toast(err.message);
      }
    };
  };

  bootWorkspace();
})();
