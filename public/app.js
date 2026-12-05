const state = {
  user: null,
  owned: [],
  sharedWithMe: [],
  auditEntries: [],
  auditVerification: null,
  currentView: 'owned',
  activePreviewUrl: null
};

const els = {
  navTabs: document.getElementById('nav-tabs'),
  userControls: document.getElementById('user-controls'),
  userLabel: document.getElementById('user-label'),
  dbBadge: document.getElementById('db-badge'),
  sharedCountBadge: document.getElementById('shared-count-badge'),
  logoutBtn: document.getElementById('logout-btn'),
  authView: document.getElementById('auth-view'),
  mainView: document.getElementById('main-view'),
  tabLogin: document.getElementById('tab-login'),
  tabSignup: document.getElementById('tab-signup'),
  loginForm: document.getElementById('login-form'),
  signupForm: document.getElementById('signup-form'),
  authError: document.getElementById('auth-error'),
  uploadForm: document.getElementById('upload-form'),
  ownedList: document.getElementById('owned-list'),
  sharedList: document.getElementById('shared-list'),
  auditList: document.getElementById('audit-list'),
  chainStatusBadge: document.getElementById('chain-status-badge'),
  shareModal: document.getElementById('share-modal'),
  shareModalTitle: document.getElementById('share-modal-title'),
  shareModalSub: document.getElementById('share-modal-sub'),
  shareForm: document.getElementById('share-form'),
  shareModalList: document.getElementById('share-modal-list'),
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

function showToast(message, type = 'info') {
  const toast = document.createElement('div');
  toast.className = `toast ${type}`;
  toast.textContent = message;
  els.toastContainer.appendChild(toast);
  setTimeout(() => toast.remove(), 4200);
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

function closeModal(id) {
  const modal = document.getElementById(id);
  if (modal) modal.classList.add('hidden');
  if (id === 'preview-modal' && state.activePreviewUrl) {
    URL.revokeObjectURL(state.activePreviewUrl);
    state.activePreviewUrl = null;
    els.previewBody.innerHTML = '';
  }
}

function switchView(viewName) {
  state.currentView = viewName;
  document.querySelectorAll('.nav-btn').forEach((btn) => {
    btn.classList.toggle('active', btn.dataset.view === viewName);
  });
  document.querySelectorAll('.view-section').forEach((sec) => {
    sec.classList.toggle('hidden', sec.id !== `view-${viewName}`);
  });
  if (viewName === 'owned' || viewName === 'shared') loadDocuments();
  if (viewName === 'audit') loadAuditLogs();
}

function setAuthenticated(user) {
  state.user = user;
  if (user) {
    els.authView.classList.add('hidden');
    els.mainView.classList.remove('hidden');
    els.navTabs.classList.remove('hidden');
    els.userControls.classList.remove('hidden');
    els.userLabel.textContent = user.role === 'admin' ? `${user.name} (admin)` : user.name;
    loadDocuments();
  } else {
    els.authView.classList.remove('hidden');
    els.mainView.classList.add('hidden');
    els.navTabs.classList.add('hidden');
    els.userControls.classList.add('hidden');
    state.owned = [];
    state.sharedWithMe = [];
    state.auditEntries = [];
  }
}

function renderDocuments() {
  if (state.sharedWithMe.length > 0) {
    els.sharedCountBadge.textContent = String(state.sharedWithMe.length);
    els.sharedCountBadge.classList.remove('hidden');
  } else {
    els.sharedCountBadge.classList.add('hidden');
  }

  els.ownedList.innerHTML = state.owned.length
    ? state.owned
        .map((doc) => {
          const shareBadge =
            doc.activeShareCount > 0
              ? `<span class="badge badge-shared">Shared (${doc.activeShareCount})</span>`
              : `<span class="badge badge-private">Private</span>`;
          return `
            <div class="item-card">
              <div class="item-info">
                <div class="item-title">
                  <span>${escapeHtml(doc.title)}</span>
                  ${shareBadge}
                </div>
                <div class="mono-detail">${escapeHtml(doc.originalFilename)} · ${formatBytes(doc.sizeBytes)} · ${escapeHtml(doc.mimeType)}</div>
                <div class="mono-detail">ID: ${escapeHtml(doc.id)} · SHA-256: ${escapeHtml(doc.sha256.slice(0, 16))}…</div>
              </div>
              <div class="item-actions">
                <button class="btn btn-ghost btn-sm" data-action="view-doc" data-doc-id="${escapeHtml(doc.id)}" data-title="${escapeHtml(doc.title)}" data-mime="${escapeHtml(doc.mimeType)}">View</button>
                <button class="btn btn-ghost btn-sm" data-action="download-doc" data-doc-id="${escapeHtml(doc.id)}" data-filename="${escapeHtml(doc.originalFilename)}">Download</button>
                <button class="btn btn-primary btn-sm" data-action="open-share" data-doc-id="${escapeHtml(doc.id)}" data-title="${escapeHtml(doc.title)}">Share / Revoke</button>
                <button class="btn btn-ghost btn-sm" data-action="open-doc-audit" data-doc-id="${escapeHtml(doc.id)}" data-title="${escapeHtml(doc.title)}">Audit</button>
                <button class="btn btn-danger btn-sm" data-action="delete-doc" data-doc-id="${escapeHtml(doc.id)}">Delete</button>
              </div>
            </div>
          `;
        })
        .join('')
    : `<div class="empty-state">You have not uploaded any documents yet.</div>`;

  els.sharedList.innerHTML = state.sharedWithMe.length
    ? state.sharedWithMe
        .map((doc) => `
          <div class="item-card">
            <div class="item-info">
              <div class="item-title">
                <span>${escapeHtml(doc.title)}</span>
                <span class="badge badge-${escapeHtml(doc.permission)}">${doc.permission === 'download' ? 'VIEW & DOWNLOAD' : 'VIEW ONLY'}</span>
              </div>
              <div class="mono-detail">Owner: ${escapeHtml(doc.ownerName || doc.ownerEmail)} · ${escapeHtml(doc.originalFilename)} (${formatBytes(doc.sizeBytes)})</div>
              <div class="mono-detail">ID: ${escapeHtml(doc.id)}</div>
            </div>
            <div class="item-actions">
              <button class="btn btn-primary btn-sm" data-action="view-doc" data-doc-id="${escapeHtml(doc.id)}" data-title="${escapeHtml(doc.title)}" data-mime="${escapeHtml(doc.mimeType)}">View</button>
              ${
                doc.permission === 'download'
                  ? `<button class="btn btn-ghost btn-sm" data-action="download-doc" data-doc-id="${escapeHtml(doc.id)}" data-filename="${escapeHtml(doc.originalFilename)}">Download</button>`
                  : `<span class="muted">Download disabled</span>`
              }
            </div>
          </div>
        `)
        .join('')
    : `<div class="empty-state">No documents are currently shared with you.</div>`;
}

function renderAuditEntries(entries) {
  if (!entries.length) {
    return `<div class="empty-state">No audit entries recorded yet.</div>`;
  }
  return entries
    .map((e) => {
      const badgeClass = e.action === 'ACCESS_DENIED' || e.action === 'REVOKE' || e.action === 'DELETE'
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
              #${e.seq} · ${escapeHtml(formatDate(e.createdAt))}
              ${e.targetEmail ? ` · Target: ${escapeHtml(e.targetEmail)}` : ''}
              ${e.permission ? ` · Perm: ${escapeHtml(e.permission)}` : ''}
            </div>
            <div class="mono-detail">Hash: ${escapeHtml(e.entryHash.slice(0, 20))}… ← Prev: ${escapeHtml(e.prevHash.slice(0, 12))}…</div>
          </div>
        </div>
      `;
    })
    .join('');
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

    if (data.verification?.valid) {
      els.chainStatusBadge.textContent = `✓ Hash Chain Verified (${data.verification.totalEntries} entries)`;
      els.chainStatusBadge.classList.remove('broken');
    } else {
      els.chainStatusBadge.textContent = `⚠ Chain Integrity Error`;
      els.chainStatusBadge.classList.add('broken');
    }
    els.auditList.innerHTML = renderAuditEntries(data.entries);
  } catch (err) {
    if (err.status === 401) return setAuthenticated(null);
    showToast(err.message, 'error');
  }
}

async function openShareModal(documentId, title) {
  els.shareModalTitle.textContent = `Share "${title}"`;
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
                <div class="mono-detail">${escapeHtml(s.userEmail)}</div>
              </div>
              <button class="btn btn-danger btn-sm" data-action="revoke-share" data-doc-id="${escapeHtml(documentId)}" data-user-id="${escapeHtml(s.userId)}">
                Revoke Immediately
              </button>
            </div>
          `
          )
          .join('')
      : `<div class="empty-state">Private — not shared with anyone yet.</div>`;
  } catch (err) {
    showToast(err.message, 'error');
  }
}

async function previewDocument(docId, title, mimeType) {
  try {
    const res = await fetch(`/api/documents/${encodeURIComponent(docId)}/view`, {
      credentials: 'same-origin'
    });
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

    els.previewModalTitle.textContent = title;
    els.previewModalSub.textContent = `Served with Cache-Control: no-store · Type: ${contentType}`;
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
      info.textContent = `Binary file (${formatBytes(blob.size)}, ${contentType}) verified via server-side view access.`;
      els.previewBody.appendChild(info);
    }

    els.previewModal.classList.remove('hidden');
  } catch (err) {
    showToast(err.message, 'error');
    loadDocuments();
  }
}

async function downloadDocument(docId, filename) {
  try {
    const res = await fetch(`/api/documents/${encodeURIComponent(docId)}/download`, {
      credentials: 'same-origin'
    });
    if (!res.ok) {
      const errData = await res.json().catch(() => ({}));
      throw new Error(errData?.error?.message || `Download denied (${res.status})`);
    }
    const blob = await res.blob();
    const url = URL.createObjectURL(blob);
    const a = document.createElement('a');
    a.href = url;
    a.download = filename || 'document';
    document.body.appendChild(a);
    a.click();
    a.remove();
    URL.revokeObjectURL(url);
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
      : `⚠ Hash chain check failed`;
    els.docAuditList.innerHTML = renderAuditEntries(data.entries);
    els.docAuditModal.classList.remove('hidden');
  } catch (err) {
    showToast(err.message, 'error');
  }
}

// Event bindings
els.tabLogin.addEventListener('click', () => {
  els.tabLogin.classList.add('active');
  els.tabSignup.classList.remove('active');
  els.loginForm.classList.remove('hidden');
  els.signupForm.classList.add('hidden');
  els.authError.classList.add('hidden');
});

els.tabSignup.addEventListener('click', () => {
  els.tabSignup.classList.add('active');
  els.tabLogin.classList.remove('active');
  els.signupForm.classList.remove('hidden');
  els.loginForm.classList.add('hidden');
  els.authError.classList.add('hidden');
});

els.loginForm.addEventListener('submit', async (e) => {
  e.preventDefault();
  els.authError.classList.add('hidden');
  try {
    const data = await api('/api/auth/login', {
      method: 'POST',
      body: JSON.stringify(Object.fromEntries(new FormData(e.target).entries()))
    });
    setAuthenticated(data.user);
    showToast(`Welcome back, ${data.user.name}!`, 'success');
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
    showToast(`Account created! Welcome, ${data.user.name}.`, 'success');
  } catch (err) {
    els.authError.textContent = err.message;
    els.authError.classList.remove('hidden');
  }
});

els.logoutBtn.addEventListener('click', async () => {
  await api('/api/auth/logout', { method: 'POST' }).catch(() => {});
  setAuthenticated(null);
  showToast('Session revoked and logged out.');
});

els.navTabs.addEventListener('click', (e) => {
  const btn = e.target.closest('.nav-btn');
  if (btn) switchView(btn.dataset.view);
});

document.getElementById('refresh-docs-btn').addEventListener('click', loadDocuments);
document.getElementById('refresh-shared-btn').addEventListener('click', loadDocuments);
document.getElementById('refresh-audit-btn').addEventListener('click', loadAuditLogs);

els.uploadForm.addEventListener('submit', async (e) => {
  e.preventDefault();
  const fd = new FormData(e.target);
  try {
    await api('/api/documents', { method: 'POST', body: fd });
    e.target.reset();
    showToast('File uploaded privately.', 'success');
    await loadDocuments();
  } catch (err) {
    showToast(err.message, 'error');
  }
});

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
    els.latestShareLink.textContent = `${window.location.origin}/api/share/${data.shareToken}/${permission === 'download' ? 'download' : 'view'}`;
    els.latestShareLinkBox.classList.remove('hidden');
    showToast(`Shared (${permission}) with ${email}.`, 'success');
    await Promise.all([refreshShareModalList(documentId), loadDocuments()]);
  } catch (err) {
    showToast(err.message, 'error');
  }
});

document.body.addEventListener('click', async (e) => {
  const closeBtn = e.target.closest('[data-close-modal]');
  if (closeBtn) {
    closeModal(closeBtn.dataset.closeModal);
    return;
  }

  const btn = e.target.closest('[data-action]');
  if (!btn) return;
  const action = btn.dataset.action;

  if (action === 'view-doc') {
    previewDocument(btn.dataset.docId, btn.dataset.title, btn.dataset.mime);
  } else if (action === 'download-doc') {
    downloadDocument(btn.dataset.docId, btn.dataset.filename);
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
      await Promise.all([refreshShareModalList(btn.dataset.docId), loadDocuments()]);
    } catch (err) {
      showToast(err.message, 'error');
    }
  } else if (action === 'delete-doc') {
    try {
      await api(`/api/documents/${encodeURIComponent(btn.dataset.docId)}`, { method: 'DELETE' });
      showToast('Document deleted (audit trail preserved).', 'success');
      await loadDocuments();
    } catch (err) {
      showToast(err.message, 'error');
    }
  }
});

async function init() {
  try {
    const health = await api('/api/health');
    els.dbBadge.textContent = health.dialect;
  } catch {
    els.dbBadge.textContent = 'db';
  }

  try {
    const me = await api('/api/auth/me');
    setAuthenticated(me.user);
  } catch {
    setAuthenticated(null);
  }
}

init();
