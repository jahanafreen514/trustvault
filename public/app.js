const state = {
  user: null,
  health: null,
  owned: [],
  sharedWithMe: [],
  auditEntries: [],
  auditVerification: null,
  dashboard: null,
  sessions: [],
  currentView: 'dashboard',
  ownedFilter: 'all',
  ownedSort: 'newest',
  searchQuery: '',
  auditActionFilter: 'ALL',
  auditSearch: '',
  activePreviewUrl: null,
  activePreviewDocId: null,
  eventSource: null
};

const els = {
  publicPortal: document.getElementById('public-portal'),
  publicDbBadge: document.getElementById('public-db-badge'),
  vault3dStage: document.getElementById('vault-3d-stage'),
  vault3dCard: document.getElementById('vault-3d-card'),
  authModal: document.getElementById('auth-modal'),
  appShell: document.getElementById('app-shell'),
  sidebar: document.getElementById('sidebar'),
  shareLoginBanner: document.getElementById('share-login-banner'),
  tabLogin: document.getElementById('tab-login'),
  tabSignup: document.getElementById('tab-signup'),
  loginForm: document.getElementById('login-form'),
  signupForm: document.getElementById('signup-form'),
  authError: document.getElementById('auth-error'),
  dbBadge: document.getElementById('db-badge'),
  storageBadge: document.getElementById('storage-badge'),
  userAvatar: document.getElementById('user-avatar'),
  userNameLabel: document.getElementById('user-name-label'),
  userEmailLabel: document.getElementById('user-email-label'),
  userRoleBadge: document.getElementById('user-role-badge'),
  ownedCountBadge: document.getElementById('owned-count-badge'),
  sharedCountBadge: document.getElementById('shared-count-badge'),
  globalSearch: document.getElementById('global-search'),
  dropZone: document.getElementById('drop-zone'),
  fileInput: document.getElementById('file-input'),
  selectedFileLabel: document.getElementById('selected-file-label'),
  uploadForm: document.getElementById('upload-form'),
  ownedList: document.getElementById('owned-list'),
  sharedList: document.getElementById('shared-list'),
  auditList: document.getElementById('audit-list'),
  sessionsList: document.getElementById('sessions-list'),
  archDetails: document.getElementById('arch-details'),
  chainStatusBadge: document.getElementById('chain-status-badge'),
  kpiOwnedCount: document.getElementById('kpi-owned-count'),
  kpiOwnedSize: document.getElementById('kpi-owned-size'),
  kpiActiveShares: document.getElementById('kpi-active-shares'),
  kpiSharedCount: document.getElementById('kpi-shared-count'),
  kpiChainStatus: document.getElementById('kpi-chain-status'),
  kpiChainCount: document.getElementById('kpi-chain-count'),
  shareLandingCard: document.getElementById('share-landing-card'),
  shareModal: document.getElementById('share-modal'),
  shareModalTitle: document.getElementById('share-modal-title'),
  shareModalSub: document.getElementById('share-modal-sub'),
  shareForm: document.getElementById('share-form'),
  shareModalList: document.getElementById('share-modal-list'),
  revokedModalList: document.getElementById('revoked-modal-list'),
  latestShareLinkBox: document.getElementById('latest-share-link-box'),
  latestShareLink: document.getElementById('latest-share-link'),
  previewModal: document.getElementById('preview-modal'),
  previewModalTitle: document.getElementById('preview-modal-title'),
  previewModalSub: document.getElementById('preview-modal-sub'),
  previewBody: document.getElementById('preview-body'),
  docAuditModal: document.getElementById('doc-audit-modal'),
  docAuditTitle: document.getElementById('doc-audit-title'),
  docAuditSub: document.getElementById('doc-audit-sub'),
  docAuditList: document.getElementById('doc-audit-list'),
  toastContainer: document.getElementById('toast-container')
};

function escapeHtml(value) {
  return String(value ?? '')
    .replace(/&/g, '&amp;')
    .replace(/</g, '&lt;')
    .replace(/>/g, '&gt;')
    .replace(/"/g, '&quot;')
    .replace(/'/g, '&#39;');
}

function formatBytes(bytes) {
  if (bytes < 1024) return `${bytes} B`;
  if (bytes < 1024 * 1024) return `${(bytes / 1024).toFixed(1)} KB`;
  return `${(bytes / (1024 * 1024)).toFixed(2)} MB`;
}

function formatDate(ts) {
  return new Date(ts).toLocaleString();
}

function formatRelative(ts) {
  const diffSec = Math.max(0, Math.floor((Date.now() - Number(ts)) / 1000));
  if (diffSec < 10) return 'just now';
  if (diffSec < 60) return `${diffSec}s ago`;
  const diffMin = Math.floor(diffSec / 60);
  if (diffMin < 60) return `${diffMin}m ago`;
  const diffHr = Math.floor(diffMin / 60);
  if (diffHr < 24) return `${diffHr}h ago`;
  return new Date(ts).toLocaleDateString();
}

function fileTypeChip(mimeType, filename) {
  const lower = String(filename || '').toLowerCase();
  if (mimeType?.startsWith('image/')) return 'IMG';
  if (mimeType === 'application/pdf' || lower.endsWith('.pdf')) return 'PDF';
  if (mimeType?.startsWith('text/') || lower.endsWith('.txt') || lower.endsWith('.md')) return 'TXT';
  if (mimeType?.includes('json') || lower.endsWith('.json')) return 'JSON';
  if (lower.endsWith('.csv') || lower.endsWith('.xlsx')) return 'DATA';
  return 'FILE';
}

function showToast(message, type = 'info') {
  const toast = document.createElement('div');
  toast.className = `toast ${type}`;
  toast.textContent = message;
  els.toastContainer.appendChild(toast);
  setTimeout(() => toast.remove(), 4200);
}

async function copyText(text, label = 'Copied to clipboard!') {
  try {
    await navigator.clipboard.writeText(text);
    showToast(label, 'success');
  } catch {
    showToast('Copy failed — please copy manually.', 'error');
  }
}

async function api(path, options = {}) {
  const headers = { ...(options.headers || {}) };
  const isFormData = options.body instanceof FormData;
  if (options.body !== undefined && !isFormData && !headers['Content-Type']) {
    headers['Content-Type'] = 'application/json';
  }

  const res = await fetch(path, {
    ...options,
    headers,
    credentials: 'same-origin'
  });

  const data = await res.json().catch(() => ({}));
  if (!res.ok) {
    const err = new Error(data?.error?.message || `Request failed (${res.status})`);
    err.status = res.status;
    err.code = data?.error?.code;
    throw err;
  }
  return data;
}

function openAuthModal(tab = 'login') {
  els.authError.classList.add('hidden');
  if (tab === 'signup') {
    els.tabSignup.classList.add('active');
    els.tabLogin.classList.remove('active');
    els.signupForm.classList.remove('hidden');
    els.loginForm.classList.add('hidden');
  } else {
    els.tabLogin.classList.add('active');
    els.tabSignup.classList.remove('active');
    els.loginForm.classList.remove('hidden');
    els.signupForm.classList.add('hidden');
  }
  els.authModal.classList.remove('hidden');
}

function closeModal(id) {
  const modal = document.getElementById(id);
  if (modal) modal.classList.add('hidden');
  if (id === 'preview-modal' && state.activePreviewUrl) {
    URL.revokeObjectURL(state.activePreviewUrl);
    state.activePreviewUrl = null;
    state.activePreviewDocId = null;
    els.previewBody.innerHTML = '';
  }
}

function setLiveStatus(connected) {
  const pill = document.getElementById('live-status-pill');
  const text = document.getElementById('live-status-text');
  if (!pill || !text) return;
  pill.classList.toggle('reconnecting', !connected);
  text.textContent = connected ? 'Live' : 'Reconnecting…';
}

function disconnectRealtime() {
  if (state.eventSource) {
    state.eventSource.close();
    state.eventSource = null;
  }
  setLiveStatus(false);
}

function refreshActiveViews() {
  loadDocuments();
  loadDashboard();
  if (state.currentView === 'audit') loadAuditLogs();
  if (state.currentView === 'security') loadSecurityPanel();
}

function connectRealtime() {
  disconnectRealtime();
  if (typeof EventSource === 'undefined') return;

  const es = new EventSource('/api/stream', { withCredentials: true });
  state.eventSource = es;

  es.addEventListener('connected', () => {
    setLiveStatus(true);
  });

  es.addEventListener('vault_update', () => {
    refreshActiveViews();
  });

  es.addEventListener('share_granted', (ev) => {
    const payload = JSON.parse(ev.data || '{}');
    showToast(`Real-time: ${payload.fromEmail || 'An owner'} shared a document (${payload.permission || 'view'}) with you.`, 'success');
    refreshActiveViews();
  });

  es.addEventListener('share_revoked', (ev) => {
    const payload = JSON.parse(ev.data || '{}');
    showToast(`Real-time: Access revoked by ${payload.fromEmail || 'the owner'}.`, 'error');
    if (state.activePreviewDocId && payload.documentId === state.activePreviewDocId) {
      closeModal('preview-modal');
    }
    const shareToken = detectShareRoute();
    if (shareToken) {
      openShareLanding(shareToken);
    }
    refreshActiveViews();
  });

  es.addEventListener('audit_event', (ev) => {
    const payload = JSON.parse(ev.data || '{}');
    showToast(`Live audit: ${payload.actorEmail || 'A user'} performed ${payload.type || 'ACTION'} on "${payload.title || 'document'}".`);
    refreshActiveViews();
  });

  es.onerror = () => {
    setLiveStatus(false);
  };
}

function switchView(viewName) {
  state.currentView = viewName;
  els.sidebar.classList.remove('open');
  document.querySelectorAll('.nav-btn').forEach((btn) => {
    btn.classList.toggle('active', btn.dataset.view === viewName);
  });
  document.querySelectorAll('.view-section').forEach((sec) => {
    sec.classList.toggle('hidden', sec.id !== `view-${viewName}`);
  });
  if (viewName === 'dashboard') loadDashboard();
  if (viewName === 'owned' || viewName === 'shared') loadDocuments();
  if (viewName === 'audit') loadAuditLogs();
  if (viewName === 'security') loadSecurityPanel();
  if (viewName === 'contact') prefillWorkspaceContact();
}

function detectShareRoute() {
  const match = window.location.pathname.match(/^\/share\/([A-Za-z0-9_-]+)$/);
  return match ? match[1] : null;
}

function prefillWorkspaceContact() {
  const form = document.getElementById('workspace-contact-form');
  if (form && state.user) {
    if (!form.name.value) form.name.value = state.user.name;
    if (!form.email.value) form.email.value = state.user.email;
  }
}

function setAuthenticated(user) {
  state.user = user;
  if (user) {
    els.publicPortal.classList.add('hidden');
    els.authModal.classList.add('hidden');
    els.appShell.classList.remove('hidden');
    els.userNameLabel.textContent = user.name;
    els.userEmailLabel.textContent = user.email;
    els.userAvatar.textContent = (user.name || 'U').trim().charAt(0).toUpperCase();
    els.userRoleBadge.textContent = user.role;

    const shareToken = detectShareRoute();
    connectRealtime();
    if (shareToken) {
      openShareLanding(shareToken);
    } else {
      switchView('dashboard');
      loadDocuments();
    }
  } else {
    disconnectRealtime();
    els.appShell.classList.add('hidden');
    els.publicPortal.classList.remove('hidden');
    const shareToken = detectShareRoute();
    els.shareLoginBanner.classList.toggle('hidden', !shareToken);
    if (shareToken) {
      openAuthModal('login');
    }
    state.owned = [];
    state.sharedWithMe = [];
    state.auditEntries = [];
    state.dashboard = null;
  }
}

function renderDashboard() {
  const d = state.dashboard;
  if (!d) return;
  const s = d.stats;

  document.getElementById('dash-owned-count').textContent = String(s.ownedCount);
  document.getElementById('dash-owned-size').textContent = `${formatBytes(s.totalOwnedBytes)} stored privately`;
  document.getElementById('dash-active-shares').textContent = String(s.activeOutboundShares);
  document.getElementById('dash-shared-docs').textContent = `${s.sharedOwnedCount} shared · ${s.privateCount} private`;
  document.getElementById('dash-shared-me').textContent = String(s.sharedWithMeCount);
  document.getElementById('dash-shared-split').textContent = `${s.viewOnlySharedCount} view · ${s.downloadSharedCount} download`;

  const chainOk = d.auditVerification?.valid;
  const chainEl = document.getElementById('dash-chain-status');
  chainEl.textContent = chainOk ? 'Verified' : 'Tamper Alert';
  chainEl.className = `kpi-value ${chainOk ? 'kpi-ok' : ''}`;
  document.getElementById('dash-chain-count').textContent =
    `${d.auditVerification?.totalEntries ?? 0} events · ${s.activeSessionsCount} active session(s)`;

  const totalItems = Math.max(1, s.ownedCount + s.sharedWithMeCount);
  const permBars = [
    { label: 'Private Owned Files', count: s.privateCount, cls: '' },
    { label: 'Shared Owned Files', count: s.sharedOwnedCount, cls: '' },
    { label: 'Received (View Only)', count: s.viewOnlySharedCount, cls: 'warn' },
    { label: 'Received (Download)', count: s.downloadSharedCount, cls: '' }
  ];
  document.getElementById('dash-permission-bars').innerHTML = permBars
    .map((b) => {
      const pct = Math.round((b.count / totalItems) * 100);
      return `
        <div class="chart-bar-row">
          <div class="chart-bar-head">
            <span>${escapeHtml(b.label)}</span>
            <strong>${b.count} (${pct}%)</strong>
          </div>
          <div class="chart-track">
            <div class="chart-fill ${b.cls}" style="width:${pct}%"></div>
          </div>
        </div>
      `;
    })
    .join('');

  const actionKeys = ['UPLOAD', 'SHARE', 'VIEW', 'DOWNLOAD', 'REVOKE', 'ACCESS_DENIED', 'DELETE'];
  const maxAction = Math.max(1, ...actionKeys.map((k) => d.actionCounts[k] || 0));
  document.getElementById('dash-action-bars').innerHTML = actionKeys
    .map((k) => {
      const count = d.actionCounts[k] || 0;
      const pct = Math.round((count / maxAction) * 100);
      const cls = k === 'ACCESS_DENIED' || k === 'REVOKE' || k === 'DELETE' ? 'danger' : '';
      return `
        <div class="chart-bar-row">
          <div class="chart-bar-head">
            <span>${k}</span>
            <strong>${count}</strong>
          </div>
          <div class="chart-track">
            <div class="chart-fill ${cls}" style="width:${pct}%"></div>
          </div>
        </div>
      `;
    })
    .join('');

  document.getElementById('dash-recent-activity').innerHTML = d.recentActivity.length
    ? renderAuditEntries(d.recentActivity)
    : `<div class="empty-state">No audit events yet. Upload a document to begin.</div>`;
}

function updateKpis() {
  const totalBytes = state.owned.reduce((acc, d) => acc + Number(d.sizeBytes || 0), 0);
  const totalShares = state.owned.reduce((acc, d) => acc + Number(d.activeShareCount || 0), 0);

  els.ownedCountBadge.textContent = String(state.owned.length);
  els.sharedCountBadge.textContent = String(state.sharedWithMe.length);

  els.kpiOwnedCount.textContent = String(state.owned.length);
  els.kpiOwnedSize.textContent = `${formatBytes(totalBytes)} stored privately`;
  els.kpiActiveShares.textContent = String(totalShares);
  els.kpiSharedCount.textContent = String(state.sharedWithMe.length);

  if (state.auditVerification) {
    els.kpiChainStatus.textContent = state.auditVerification.valid ? 'Verified' : 'Tamper Alert';
    els.kpiChainStatus.className = `kpi-value ${state.auditVerification.valid ? 'kpi-ok' : ''}`;
    els.kpiChainCount.textContent = `${state.auditVerification.totalEntries} immutable events`;
  }
}

function renderDocuments() {
  updateKpis();
  const q = state.searchQuery.trim().toLowerCase();

  let ownedFiltered = state.owned.filter((doc) => {
    if (state.ownedFilter === 'private' && doc.activeShareCount > 0) return false;
    if (state.ownedFilter === 'shared' && doc.activeShareCount === 0) return false;
    if (!q) return true;
    return (
      doc.title.toLowerCase().includes(q) ||
      doc.originalFilename.toLowerCase().includes(q) ||
      doc.id.toLowerCase().includes(q)
    );
  });

  if (state.ownedSort === 'name') {
    ownedFiltered = [...ownedFiltered].sort((a, b) => a.title.localeCompare(b.title));
  } else if (state.ownedSort === 'largest') {
    ownedFiltered = [...ownedFiltered].sort((a, b) => b.sizeBytes - a.sizeBytes);
  } else {
    ownedFiltered = [...ownedFiltered].sort((a, b) => b.createdAt - a.createdAt);
  }

  els.ownedList.innerHTML = ownedFiltered.length
    ? ownedFiltered
        .map((doc) => {
          const shareBadge =
            doc.activeShareCount > 0
              ? `<span class="badge badge-shared">Shared (${doc.activeShareCount})</span>`
              : `<span class="badge badge-private">Private</span>`;
          return `
            <div class="item-card">
              <div class="doc-left">
                <div class="file-type-chip">${escapeHtml(fileTypeChip(doc.mimeType, doc.originalFilename))}</div>
                <div class="item-info">
                  <div class="item-title">
                    <span>${escapeHtml(doc.title)}</span>
                    ${shareBadge}
                  </div>
                  <div class="mono-detail">${escapeHtml(doc.originalFilename)} · ${formatBytes(doc.sizeBytes)} · Uploaded ${escapeHtml(formatDate(doc.createdAt))}</div>
                  <div class="mono-detail">ID: ${escapeHtml(doc.id)} · SHA-256: ${escapeHtml(doc.sha256.slice(0, 16))}…</div>
                </div>
              </div>
              <div class="item-actions">
                <button class="btn btn-ghost btn-sm" data-action="view-doc" data-doc-id="${escapeHtml(doc.id)}" data-title="${escapeHtml(doc.title)}" data-mime="${escapeHtml(doc.mimeType)}">Preview</button>
                <button class="btn btn-ghost btn-sm" data-action="download-doc" data-doc-id="${escapeHtml(doc.id)}" data-filename="${escapeHtml(doc.originalFilename)}">Download</button>
                <button class="btn btn-primary btn-sm" data-action="open-share" data-doc-id="${escapeHtml(doc.id)}" data-title="${escapeHtml(doc.title)}">Share / Revoke</button>
                <button class="btn btn-ghost btn-sm" data-action="open-doc-audit" data-doc-id="${escapeHtml(doc.id)}" data-title="${escapeHtml(doc.title)}">Audit</button>
                <button class="btn btn-danger btn-sm" data-action="delete-doc" data-doc-id="${escapeHtml(doc.id)}">Delete</button>
              </div>
            </div>
          `;
        })
        .join('')
    : `<div class="empty-state">No matching documents in your private vault.</div>`;

  const sharedFiltered = state.sharedWithMe.filter((doc) => {
    if (!q) return true;
    return (
      doc.title.toLowerCase().includes(q) ||
      doc.originalFilename.toLowerCase().includes(q) ||
      (doc.ownerEmail || '').toLowerCase().includes(q)
    );
  });

  els.sharedList.innerHTML = sharedFiltered.length
    ? sharedFiltered
        .map((doc) => `
          <div class="item-card">
            <div class="doc-left">
              <div class="file-type-chip">${escapeHtml(fileTypeChip(doc.mimeType, doc.originalFilename))}</div>
              <div class="item-info">
                <div class="item-title">
                  <span>${escapeHtml(doc.title)}</span>
                  <span class="badge badge-${escapeHtml(doc.permission)}">${doc.permission === 'download' ? 'VIEW & DOWNLOAD' : 'VIEW ONLY'}</span>
                </div>
                <div class="mono-detail">Owner: ${escapeHtml(doc.ownerName || doc.ownerEmail)} · ${escapeHtml(doc.originalFilename)} (${formatBytes(doc.sizeBytes)})</div>
                <div class="mono-detail">Shared at: ${escapeHtml(formatDate(doc.sharedAt))} · ID: ${escapeHtml(doc.id)}</div>
              </div>
            </div>
            <div class="item-actions">
              <button class="btn btn-primary btn-sm" data-action="view-doc" data-doc-id="${escapeHtml(doc.id)}" data-title="${escapeHtml(doc.title)}" data-mime="${escapeHtml(doc.mimeType)}">Preview</button>
              ${
                doc.permission === 'download'
                  ? `<button class="btn btn-ghost btn-sm" data-action="download-doc" data-doc-id="${escapeHtml(doc.id)}" data-filename="${escapeHtml(doc.originalFilename)}">Download</button>`
                  : `<span class="muted">View-only access</span>`
              }
            </div>
          </div>
        `)
        .join('')
    : `<div class="empty-state">No active shared documents found for your account.</div>`;
}

function renderAuditEntries(entries) {
  if (!entries.length) {
    return `<div class="empty-state">No matching audit entries found.</div>`;
  }
  return entries
    .map((e) => {
      const badgeClass =
        e.action === 'ACCESS_DENIED' || e.action === 'REVOKE' || e.action === 'DELETE'
          ? 'badge-denied'
          : e.action === 'DOWNLOAD'
          ? 'badge-download'
          : 'badge-shared';

      return `
        <div class="item-card">
          <div class="item-info">
            <div class="item-title">
              <span class="badge ${badgeClass}">${escapeHtml(e.action)}</span>
              <span>${escapeHtml(e.actorEmail)}</span>
              ${e.documentTitle ? `<span class="muted">on "${escapeHtml(e.documentTitle)}"</span>` : ''}
            </div>
            <div class="mono-detail">
              #${e.seq} · <span data-ts="${e.createdAt}" title="${escapeHtml(formatDate(e.createdAt))}">${escapeHtml(formatRelative(e.createdAt))}</span>
              ${e.targetEmail ? ` · Target: ${escapeHtml(e.targetEmail)}` : ''}
              ${e.permission ? ` · Permission: ${escapeHtml(e.permission)}` : ''}
            </div>
            <div class="mono-detail">Entry Hash: ${escapeHtml(e.entryHash.slice(0, 22))}… ← Prev: ${escapeHtml(e.prevHash.slice(0, 14))}…</div>
          </div>
        </div>
      `;
    })
    .join('');
}

function renderFilteredAudit() {
  const q = state.auditSearch.trim().toLowerCase();
  const filtered = state.auditEntries.filter((e) => {
    if (state.auditActionFilter !== 'ALL' && e.action !== state.auditActionFilter) return false;
    if (!q) return true;
    return (
      (e.actorEmail || '').toLowerCase().includes(q) ||
      (e.documentTitle || '').toLowerCase().includes(q) ||
      (e.targetEmail || '').toLowerCase().includes(q) ||
      (e.documentId || '').toLowerCase().includes(q)
    );
  });
  els.auditList.innerHTML = renderAuditEntries(filtered);
}

async function loadDashboard() {
  try {
    const data = await api('/api/dashboard');
    state.dashboard = data;
    state.auditVerification = data.auditVerification;
    renderDashboard();
    updateKpis();
  } catch (err) {
    if (err.status === 401) return setAuthenticated(null);
    showToast(err.message, 'error');
  }
}

async function loadDocuments() {
  try {
    const data = await api('/api/documents');
    state.owned = data.owned;
    state.sharedWithMe = data.sharedWithMe;
    renderDocuments();
  } catch (err) {
    if (err.status === 401) return setAuthenticated(null);
    showToast(err.message, 'error');
  }
}

async function loadAuditLogs() {
  try {
    const data = await api('/api/audit-logs');
    state.auditEntries = data.entries;
    state.auditVerification = data.verification;
    updateKpis();

    if (data.verification?.valid) {
      els.chainStatusBadge.textContent = `✓ Chain Verified (${data.verification.totalEntries} entries)`;
      els.chainStatusBadge.classList.remove('broken');
    } else {
      els.chainStatusBadge.textContent = '⚠ Chain Integrity Error';
      els.chainStatusBadge.classList.add('broken');
    }
    renderFilteredAudit();
  } catch (err) {
    if (err.status === 401) return setAuthenticated(null);
    showToast(err.message, 'error');
  }
}

async function loadSecurityPanel() {
  try {
    const [sessData, healthData] = await Promise.all([api('/api/auth/sessions'), api('/api/health')]);
    state.sessions = sessData.sessions;
    state.health = healthData;

    els.sessionsList.innerHTML = state.sessions.length
      ? state.sessions
          .map(
            (s) => `
            <div class="item-card">
              <div class="item-info">
                <div class="item-title">
                  <span>Session ${escapeHtml(s.id.slice(0, 8))}…</span>
                  ${s.isCurrent ? '<span class="badge badge-download">Current Session</span>' : '<span class="badge badge-shared">Active</span>'}
                </div>
                <div class="mono-detail">Created: ${escapeHtml(formatDate(s.createdAt))} · Expires: ${escapeHtml(formatDate(s.expiresAt))}</div>
              </div>
            </div>
          `
          )
          .join('')
      : `<div class="empty-state">No active sessions.</div>`;

    els.archDetails.innerHTML = `
      <div class="arch-row">
        <strong>Active Database Engine: ${escapeHtml((healthData.dialect || 'unknown').toUpperCase())}</strong>
        <span>Driver: ${healthData.dialect === 'postgres' ? 'PostgreSQL (pg pool + managed DB)' : 'SQLite (node:sqlite WAL)'}</span>
      </div>
      <div class="arch-row">
        <strong>File Storage Location: ${escapeHtml(healthData.storage || 'database')}</strong>
        <span>All uploaded files are stored privately inside the <code>document_blobs</code> table (BYTEA/BLOB), never in a static public folder.</span>
      </div>
      <div class="arch-row">
        <strong>Schema Tables (001 &amp; 002 migrations)</strong>
        <span><code>users</code>, <code>sessions</code>, <code>documents</code>, <code>document_blobs</code>, <code>document_shares</code>, <code>audit_logs</code>, <code>contact_messages</code>.</span>
      </div>
      <div class="arch-row">
        <strong>Server-Side Enforcement</strong>
        <span>Authorization, view/download checks, immediate revocation, and SHA-256 hash-chaining execute inside backend transactions.</span>
      </div>
    `;
  } catch (err) {
    if (err.status === 401) return setAuthenticated(null);
    showToast(err.message, 'error');
  }
}

async function openShareLanding(token) {
  switchView('share-landing');
  els.shareLandingCard.innerHTML = `<p class="muted">Verifying share link with server…</p>`;
  try {
    const data = await api(`/api/share/${encodeURIComponent(token)}`);
    const doc = data.document;
    els.shareLandingCard.innerHTML = `
      <div class="item-title mb-12">
        <span>${escapeHtml(doc.title)}</span>
        <span class="badge badge-${escapeHtml(data.permission)}">${data.permission === 'download' ? 'VIEW & DOWNLOAD' : 'VIEW ONLY'}</span>
      </div>
      <div class="mono-detail mb-12">Shared by ${escapeHtml(doc.ownerName || doc.ownerEmail)} · ${escapeHtml(doc.originalFilename)} (${formatBytes(doc.sizeBytes)})</div>
      <div class="item-actions">
        <button class="btn btn-primary btn-sm" data-action="view-share-token" data-token="${escapeHtml(token)}" data-title="${escapeHtml(doc.title)}" data-mime="${escapeHtml(doc.mimeType)}">Preview File</button>
        ${
          data.permission === 'download'
            ? `<button class="btn btn-ghost btn-sm" data-action="download-share-token" data-token="${escapeHtml(token)}" data-filename="${escapeHtml(doc.originalFilename)}">Download File</button>`
            : `<span class="muted">Download disabled by owner</span>`
        }
      </div>
    `;
  } catch (err) {
    els.shareLandingCard.innerHTML = `<div class="inline-error">${escapeHtml(err.message)}</div>`;
  }
}

async function openShareModal(documentId, title) {
  els.shareModalTitle.textContent = `Manage Access — "${title}"`;
  els.shareModalSub.textContent = `Document ID: ${documentId}`;
  els.shareForm.documentId.value = documentId;
  els.latestShareLinkBox.classList.add('hidden');
  els.shareModal.classList.remove('hidden');
  await refreshShareModalList(documentId);
}

async function refreshShareModalList(documentId) {
  try {
    const data = await api(`/api/documents/${encodeURIComponent(documentId)}`);
    els.shareModalList.innerHTML = data.shares.length
      ? data.shares
          .map(
            (s) => `
            <div class="item-card">
              <div class="item-info">
                <div class="item-title">
                  <span>${escapeHtml(s.userName || s.userEmail)}</span>
                  <span class="badge badge-${escapeHtml(s.permission)}">${escapeHtml(s.permission)}</span>
                </div>
                <div class="mono-detail">${escapeHtml(s.userEmail)} · Updated ${escapeHtml(formatDate(s.updatedAt))}</div>
              </div>
              <div class="item-actions">
                <select class="perm-select" data-action="change-share-perm" data-doc-id="${escapeHtml(documentId)}" data-email="${escapeHtml(s.userEmail)}">
                  <option value="view" ${s.permission === 'view' ? 'selected' : ''}>View only</option>
                  <option value="download" ${s.permission === 'download' ? 'selected' : ''}>View &amp; Download</option>
                </select>
                <button class="btn btn-danger btn-sm" data-action="revoke-share" data-doc-id="${escapeHtml(documentId)}" data-user-id="${escapeHtml(s.userId)}">
                  Revoke
                </button>
              </div>
            </div>
          `
          )
          .join('')
      : `<div class="empty-state">Private — not shared with anyone yet.</div>`;

    const revoked = data.revokedShares || [];
    els.revokedModalList.innerHTML = revoked.length
      ? revoked
          .map(
            (r) => `
            <div class="item-card">
              <div class="item-info">
                <div class="item-title">
                  <span>${escapeHtml(r.userName || r.userEmail)}</span>
                  <span class="badge badge-denied">REVOKED</span>
                </div>
                <div class="mono-detail">${escapeHtml(r.userEmail)} · Revoked ${escapeHtml(formatDate(r.revokedAt))}</div>
              </div>
            </div>
          `
          )
          .join('')
      : `<div class="empty-state">No revoked shares yet.</div>`;
  } catch (err) {
    showToast(err.message, 'error');
  }
}

async function previewFromEndpoint(url, title, mimeType, docId = null) {
  try {
    const res = await fetch(url, { credentials: 'same-origin' });
    if (!res.ok) {
      const errData = await res.json().catch(() => ({}));
      throw new Error(errData?.error?.message || `Access denied (${res.status})`);
    }
    const contentType = res.headers.get('content-type') || mimeType || 'application/octet-stream';
    const blob = await res.blob();

    if (state.activePreviewUrl) {
      URL.revokeObjectURL(state.activePreviewUrl);
    }
    state.activePreviewUrl = URL.createObjectURL(blob);
    state.activePreviewDocId = docId;

    els.previewModalTitle.textContent = title;
    els.previewModalSub.textContent = `Cache-Control: no-store · Content-Type: ${contentType}`;
    els.previewBody.innerHTML = '';

    if (contentType.startsWith('image/')) {
      const img = document.createElement('img');
      img.src = state.activePreviewUrl;
      img.alt = title;
      els.previewBody.appendChild(img);
    } else if (contentType.startsWith('text/') || contentType.includes('json')) {
      const text = await blob.text();
      const pre = document.createElement('pre');
      pre.textContent = text;
      els.previewBody.appendChild(pre);
    } else if (contentType === 'application/pdf') {
      const iframe = document.createElement('iframe');
      iframe.src = state.activePreviewUrl;
      els.previewBody.appendChild(iframe);
    } else {
      const info = document.createElement('p');
      info.className = 'muted';
      info.textContent = `Binary file (${formatBytes(blob.size)}, ${contentType}) authorized by server.`;
      els.previewBody.appendChild(info);
    }

    els.previewModal.classList.remove('hidden');
  } catch (err) {
    showToast(err.message, 'error');
    loadDocuments();
  }
}

async function downloadFromEndpoint(url, filename) {
  try {
    const res = await fetch(url, { credentials: 'same-origin' });
    if (!res.ok) {
      const errData = await res.json().catch(() => ({}));
      throw new Error(errData?.error?.message || `Download denied (${res.status})`);
    }
    const blob = await res.blob();
    const objectUrl = URL.createObjectURL(blob);
    const a = document.createElement('a');
    a.href = objectUrl;
    a.download = filename || 'document';
    document.body.appendChild(a);
    a.click();
    a.remove();
    URL.revokeObjectURL(objectUrl);
    showToast('Document downloaded.', 'success');
  } catch (err) {
    showToast(err.message, 'error');
    loadDocuments();
  }
}

async function openDocumentAudit(docId, title) {
  try {
    const data = await api(`/api/documents/${encodeURIComponent(docId)}/audit`);
    els.docAuditTitle.textContent = `Audit Trail — ${title}`;
    els.docAuditSub.textContent = data.verification.valid
      ? `✓ Global hash chain verified (${data.verification.totalEntries} total entries)`
      : '⚠ Hash chain integrity error';
    els.docAuditList.innerHTML = renderAuditEntries(data.entries);
    els.docAuditModal.classList.remove('hidden');
  } catch (err) {
    showToast(err.message, 'error');
  }
}

// 3D Interactive Vault Tilt
if (els.vault3dStage && els.vault3dCard) {
  els.vault3dStage.addEventListener('mousemove', (e) => {
    const rect = els.vault3dStage.getBoundingClientRect();
    const x = (e.clientX - rect.left) / rect.width - 0.5;
    const y = (e.clientY - rect.top) / rect.height - 0.5;
    const rotateY = (x * 24).toFixed(2);
    const rotateX = (-y * 20).toFixed(2);
    els.vault3dCard.style.transform = `rotateX(${rotateX}deg) rotateY(${rotateY}deg)`;
  });
  els.vault3dStage.addEventListener('mouseleave', () => {
    els.vault3dCard.style.transform = 'rotateX(7deg) rotateY(-11deg)';
  });
}

// Public portal buttons & contact form
document.getElementById('open-login-btn').addEventListener('click', () => openAuthModal('login'));
document.getElementById('open-signup-btn').addEventListener('click', () => openAuthModal('signup'));
document.getElementById('hero-start-btn').addEventListener('click', () => openAuthModal('signup'));
document.getElementById('close-auth-modal-btn').addEventListener('click', () => closeModal('auth-modal'));

async function handleContactSubmit(form, resultBanner) {
  resultBanner.classList.add('hidden');
  try {
    const data = await api('/api/contact', {
      method: 'POST',
      body: JSON.stringify(Object.fromEntries(new FormData(form).entries()))
    });
    form.reset();
    resultBanner.textContent = `Message saved! Reference Ticket ID: ${data.ticketId}`;
    resultBanner.classList.remove('hidden');
    showToast('Message submitted and stored in database.', 'success');
  } catch (err) {
    showToast(err.message, 'error');
  }
}

document.getElementById('public-contact-form').addEventListener('submit', (e) => {
  e.preventDefault();
  handleContactSubmit(e.target, document.getElementById('public-contact-result'));
});

document.getElementById('workspace-contact-form').addEventListener('submit', (e) => {
  e.preventDefault();
  handleContactSubmit(e.target, document.getElementById('workspace-contact-result'));
});

// Auth tabs & forms
els.tabLogin.addEventListener('click', () => openAuthModal('login'));
els.tabSignup.addEventListener('click', () => openAuthModal('signup'));

els.loginForm.addEventListener('submit', async (e) => {
  e.preventDefault();
  els.authError.classList.add('hidden');
  try {
    const data = await api('/api/auth/login', {
      method: 'POST',
      body: JSON.stringify(Object.fromEntries(new FormData(e.target).entries()))
    });
    setAuthenticated(data.user);
    showToast(`Signed in as ${data.user.name}.`, 'success');
  } catch (err) {
    els.authError.textContent = err.message;
    els.authError.classList.remove('hidden');
  }
});

els.signupForm.addEventListener('submit', async (e) => {
  e.preventDefault();
  els.authError.classList.add('hidden');
  try {
    const data = await api('/api/auth/signup', {
      method: 'POST',
      body: JSON.stringify(Object.fromEntries(new FormData(e.target).entries()))
    });
    setAuthenticated(data.user);
    showToast(`Vault account created for ${data.user.name}.`, 'success');
  } catch (err) {
    els.authError.textContent = err.message;
    els.authError.classList.remove('hidden');
  }
});

document.getElementById('logout-btn').addEventListener('click', async () => {
  await api('/api/auth/logout', { method: 'POST' }).catch(() => {});
  setAuthenticated(null);
  showToast('Server session revoked and signed out.');
});

// Workspace navigation & quick jumps
document.getElementById('open-sidebar-btn').addEventListener('click', () => els.sidebar.classList.add('open'));
document.getElementById('close-sidebar-btn').addEventListener('click', () => els.sidebar.classList.remove('open'));
document.querySelector('.side-nav').addEventListener('click', (e) => {
  const btn = e.target.closest('.nav-btn');
  if (btn) switchView(btn.dataset.view);
});

document.getElementById('back-to-vault-btn').addEventListener('click', () => {
  window.history.pushState({}, '', '/');
  switchView('dashboard');
});

document.getElementById('quick-upload-btn').addEventListener('click', () => {
  switchView('owned');
  els.fileInput.click();
});

document.getElementById('dash-upload-btn').addEventListener('click', () => {
  switchView('owned');
  els.fileInput.click();
});

document.getElementById('refresh-dashboard-btn').addEventListener('click', loadDashboard);

// Search, filters, sort
els.globalSearch.addEventListener('input', (e) => {
  state.searchQuery = e.target.value;
  if (state.currentView !== 'owned' && state.currentView !== 'shared') {
    switchView('owned');
  } else {
    renderDocuments();
  }
});

document.getElementById('owned-filter-pills').addEventListener('click', (e) => {
  const pill = e.target.closest('.filter-pill');
  if (!pill) return;
  state.ownedFilter = pill.dataset.filter;
  document.querySelectorAll('#owned-filter-pills .filter-pill').forEach((p) => {
    p.classList.toggle('active', p.dataset.filter === state.ownedFilter);
  });
  renderDocuments();
});

document.getElementById('owned-sort').addEventListener('change', (e) => {
  state.ownedSort = e.target.value;
  renderDocuments();
});

document.getElementById('refresh-docs-btn').addEventListener('click', loadDocuments);
document.getElementById('refresh-shared-btn').addEventListener('click', loadDocuments);
document.getElementById('refresh-audit-btn').addEventListener('click', loadAuditLogs);

// Drag & drop upload
els.fileInput.addEventListener('change', () => {
  const f = els.fileInput.files?.[0];
  els.selectedFileLabel.textContent = f
    ? `Selected: ${f.name} (${formatBytes(f.size)})`
    : 'Private by default · Max 10 MB · Stored securely in database';
});

['dragenter', 'dragover'].forEach((evt) => {
  els.dropZone.addEventListener(evt, (e) => {
    e.preventDefault();
    els.dropZone.classList.add('dragover');
  });
});

['dragleave', 'drop'].forEach((evt) => {
  els.dropZone.addEventListener(evt, (e) => {
    e.preventDefault();
    els.dropZone.classList.remove('dragover');
  });
});

els.dropZone.addEventListener('drop', (e) => {
  if (e.dataTransfer?.files?.length) {
    els.fileInput.files = e.dataTransfer.files;
    els.fileInput.dispatchEvent(new Event('change'));
  }
});

els.uploadForm.addEventListener('submit', async (e) => {
  e.preventDefault();
  const btn = document.getElementById('upload-submit-btn');
  btn.disabled = true;
  btn.textContent = 'Uploading…';
  try {
    await api('/api/documents', { method: 'POST', body: new FormData(e.target) });
    e.target.reset();
    els.selectedFileLabel.textContent = 'Private by default · Max 10 MB · Stored securely in database';
    showToast('Document uploaded privately to database.', 'success');
    await Promise.all([loadDocuments(), loadDashboard()]);
  } catch (err) {
    showToast(err.message, 'error');
  } finally {
    btn.disabled = false;
    btn.textContent = 'Upload Privately';
  }
});

// Share modal form & live permission switch
els.shareForm.addEventListener('submit', async (e) => {
  e.preventDefault();
  const documentId = els.shareForm.documentId.value;
  const email = els.shareForm.email.value;
  const permission = els.shareForm.permission.value;
  try {
    const data = await api(`/api/documents/${encodeURIComponent(documentId)}/share`, {
      method: 'POST',
      body: JSON.stringify({ email, permission })
    });
    els.shareForm.email.value = '';
    els.latestShareLink.textContent = `${window.location.origin}/share/${data.shareToken}`;
    els.latestShareLinkBox.classList.remove('hidden');
    showToast(`Granted ${permission} access to ${email}.`, 'success');
    await Promise.all([refreshShareModalList(documentId), loadDocuments(), loadDashboard()]);
  } catch (err) {
    showToast(err.message, 'error');
  }
});

document.getElementById('copy-share-link-btn').addEventListener('click', () => {
  copyText(els.latestShareLink.textContent, 'Share link copied!');
});

els.shareModalList.addEventListener('change', async (e) => {
  const select = e.target.closest('[data-action="change-share-perm"]');
  if (!select) return;
  const documentId = select.dataset.docId;
  const email = select.dataset.email;
  const permission = select.value;
  try {
    const data = await api(`/api/documents/${encodeURIComponent(documentId)}/share`, {
      method: 'POST',
      body: JSON.stringify({ email, permission })
    });
    els.latestShareLink.textContent = `${window.location.origin}/share/${data.shareToken}`;
    els.latestShareLinkBox.classList.remove('hidden');
    showToast(`Updated ${email} to ${permission}.`, 'success');
    await Promise.all([refreshShareModalList(documentId), loadDashboard()]);
  } catch (err) {
    showToast(err.message, 'error');
    refreshShareModalList(documentId);
  }
});

// Audit filters, verify, export
document.getElementById('audit-action-filter').addEventListener('change', (e) => {
  state.auditActionFilter = e.target.value;
  renderFilteredAudit();
});

document.getElementById('audit-search').addEventListener('input', (e) => {
  state.auditSearch = e.target.value;
  renderFilteredAudit();
});

document.getElementById('verify-chain-btn').addEventListener('click', async () => {
  try {
    const data = await api('/api/audit-logs/verify');
    state.auditVerification = data.verification;
    updateKpis();
    if (data.verification.valid) {
      showToast(`Hash chain intact (${data.verification.totalEntries} entries verified).`, 'success');
    } else {
      showToast(`Tampering detected at sequence #${data.verification.brokenAtSeq}!`, 'error');
    }
  } catch (err) {
    showToast(err.message, 'error');
  }
});

document.getElementById('export-audit-btn').addEventListener('click', () => {
  const blob = new Blob([JSON.stringify({ verification: state.auditVerification, entries: state.auditEntries }, null, 2)], {
    type: 'application/json'
  });
  const url = URL.createObjectURL(blob);
  const a = document.createElement('a');
  a.href = url;
  a.download = `trustvault-audit-${new Date().toISOString().slice(0, 10)}.json`;
  document.body.appendChild(a);
  a.click();
  a.remove();
  URL.revokeObjectURL(url);
  showToast('Audit log exported.', 'success');
});

document.getElementById('logout-others-btn').addEventListener('click', async () => {
  try {
    const res = await api('/api/auth/logout-others', { method: 'POST' });
    showToast(`Revoked ${res.revokedCount} other session(s).`, 'success');
    loadSecurityPanel();
  } catch (err) {
    showToast(err.message, 'error');
  }
});

// Delegated clicks
document.body.addEventListener('click', async (e) => {
  const jumpBtn = e.target.closest('[data-jump-view]');
  if (jumpBtn) {
    switchView(jumpBtn.dataset.jumpView);
    return;
  }

  const closeBtn = e.target.closest('[data-close-modal]');
  if (closeBtn) {
    closeModal(closeBtn.dataset.closeModal);
    return;
  }

  const btn = e.target.closest('[data-action]');
  if (!btn) return;
  const action = btn.dataset.action;

  if (action === 'view-doc') {
    previewFromEndpoint(`/api/documents/${encodeURIComponent(btn.dataset.docId)}/view`, btn.dataset.title, btn.dataset.mime, btn.dataset.docId);
  } else if (action === 'download-doc') {
    downloadFromEndpoint(`/api/documents/${encodeURIComponent(btn.dataset.docId)}/download`, btn.dataset.filename);
  } else if (action === 'view-share-token') {
    previewFromEndpoint(`/api/share/${encodeURIComponent(btn.dataset.token)}/view`, btn.dataset.title, btn.dataset.mime);
  } else if (action === 'download-share-token') {
    downloadFromEndpoint(`/api/share/${encodeURIComponent(btn.dataset.token)}/download`, btn.dataset.filename);
  } else if (action === 'open-share') {
    openShareModal(btn.dataset.docId, btn.dataset.title);
  } else if (action === 'open-doc-audit') {
    openDocumentAudit(btn.dataset.docId, btn.dataset.title);
  } else if (action === 'revoke-share') {
    try {
      await api(`/api/documents/${encodeURIComponent(btn.dataset.docId)}/revoke`, {
        method: 'POST',
        body: JSON.stringify({ userId: btn.dataset.userId })
      });
      showToast('Access revoked immediately.', 'success');
      await Promise.all([refreshShareModalList(btn.dataset.docId), loadDocuments(), loadDashboard()]);
    } catch (err) {
      showToast(err.message, 'error');
    }
  } else if (action === 'delete-doc') {
    try {
      await api(`/api/documents/${encodeURIComponent(btn.dataset.docId)}`, { method: 'DELETE' });
      showToast('Document deleted (audit trail preserved).', 'success');
      await Promise.all([loadDocuments(), loadDashboard()]);
    } catch (err) {
      showToast(err.message, 'error');
    }
  }
});

async function init() {
  try {
    const health = await api('/api/health');
    state.health = health;
    const label = health.dialect === 'postgres' ? 'PostgreSQL' : 'SQLite';
    els.dbBadge.textContent = label;
    els.publicDbBadge.textContent = label;
    els.storageBadge.textContent = health.dialect === 'postgres' ? 'PG BYTEA' : 'SQLite BLOB';
  } catch {
    els.dbBadge.textContent = 'DB';
    els.publicDbBadge.textContent = 'DB';
  }

  try {
    const me = await api('/api/auth/me');
    setAuthenticated(me.user);
  } catch {
    setAuthenticated(null);
  }
}

init();

setInterval(() => {
  if (!state.user) return;
  document.querySelectorAll('[data-ts]').forEach((el) => {
    el.textContent = formatRelative(el.dataset.ts);
  });
}, 15000);
