import assert from 'node:assert/strict';
import test from 'node:test';
import { createApp } from '../src/app.js';
import { getConfig } from '../src/config.js';
import { createDb } from '../src/db/index.js';
import { verifyAuditChain } from '../src/services/auditService.js';

async function startTestServer({ adminEmails = ['admin@trustvault.local'] } = {}) {
  const db = createDb({ sqlitePath: ':memory:' });
  await db.init();
  const config = {
    ...getConfig(),
    adminEmails,
    maxUploadBytes: 2 * 1024 * 1024
  };
  const app = createApp({ db, config });

  const server = await new Promise((resolve) => {
    const s = app.listen(0, '127.0.0.1', () => resolve(s));
  });
  const { port } = server.address();
  const baseUrl = `http://127.0.0.1:${port}`;

  return {
    db,
    baseUrl,
    async close() {
      app.locals.realtime?.closeAll();
      await new Promise((resolve) => server.close(resolve));
      await db.close();
    }
  };
}

async function apiJson(baseUrl, path, { method = 'GET', token, body } = {}) {
  const headers = {};
  if (token) headers.Authorization = `Bearer ${token}`;
  if (body !== undefined) headers['Content-Type'] = 'application/json';
  const res = await fetch(`${baseUrl}${path}`, {
    method,
    headers,
    body: body !== undefined ? JSON.stringify(body) : undefined
  });
  const data = await res.json().catch(() => ({}));
  return { status: res.status, data, headers: res.headers };
}

async function signupUser(baseUrl, name, email, extra = {}) {
  const res = await apiJson(baseUrl, '/api/auth/signup', {
    method: 'POST',
    body: { name, email, password: 'Password123!', ...extra }
  });
  assert.equal(res.status, 201);
  return { user: res.data.user, token: res.data.token };
}

async function uploadFile(baseUrl, token, { title, filename = 'secret.txt', content = 'Top Secret Data', mimeType = 'text/plain' }) {
  const form = new FormData();
  if (title) form.append('title', title);
  form.append('file', new Blob([content], { type: mimeType }), filename);

  const res = await fetch(`${baseUrl}/api/documents`, {
    method: 'POST',
    headers: { Authorization: `Bearer ${token}` },
    body: form
  });
  const data = await res.json();
  return { status: res.status, data };
}

test('T1 & G1: Server-side sessions, role escalation prevention, and immediate logout revocation', async () => {
  const ctx = await startTestServer();
  try {
    // Unauthenticated access refused
    const unauth = await apiJson(ctx.baseUrl, '/api/documents');
    assert.equal(unauth.status, 401);

    // Client attempts self-escalation by sending role: "admin" in signup body -> ignored
    const alice = await signupUser(ctx.baseUrl, 'Alice', 'alice@example.com', { role: 'admin' });
    assert.equal(alice.user.role, 'user');

    // Cookie session works and server-side logout revokes token immediately
    const loginRes = await fetch(`${ctx.baseUrl}/api/auth/login`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ email: 'alice@example.com', password: 'Password123!' })
    });
    assert.equal(loginRes.status, 200);
    const cookie = loginRes.headers.get('set-cookie').split(';')[0];

    const meBefore = await fetch(`${ctx.baseUrl}/api/auth/me`, { headers: { Cookie: cookie } });
    assert.equal(meBefore.status, 200);

    const logoutRes = await fetch(`${ctx.baseUrl}/api/auth/logout`, {
      method: 'POST',
      headers: { Cookie: cookie }
    });
    assert.equal(logoutRes.status, 200);

    // Reusing the exact same session cookie after logout fails with 401
    const meAfter = await fetch(`${ctx.baseUrl}/api/auth/me`, { headers: { Cookie: cookie } });
    assert.equal(meAfter.status, 401);
  } finally {
    await ctx.close();
  }
});

test('T2 & G1: Documents are private by default and unshared users cannot reach metadata, view, download, or audit', async () => {
  const ctx = await startTestServer();
  try {
    const alice = await signupUser(ctx.baseUrl, 'Alice', 'alice@example.com');
    const bob = await signupUser(ctx.baseUrl, 'Bob', 'bob@example.com');

    const up = await uploadFile(ctx.baseUrl, alice.token, {
      title: 'Board Merger Plan',
      content: 'Confidential acquisition details'
    });
    assert.equal(up.status, 201);
    const docId = up.data.document.id;

    // Bob tries every direct path using Alice's document ID
    const meta = await apiJson(ctx.baseUrl, `/api/documents/${docId}`, { token: bob.token });
    assert.equal(meta.status, 403);
    assert.equal(meta.data.document, undefined);

    const view = await fetch(`${ctx.baseUrl}/api/documents/${docId}/view`, {
      headers: { Authorization: `Bearer ${bob.token}` }
    });
    assert.equal(view.status, 403);

    const dl = await fetch(`${ctx.baseUrl}/api/documents/${docId}/download`, {
      headers: { Authorization: `Bearer ${bob.token}` }
    });
    assert.equal(dl.status, 403);

    const audit = await apiJson(ctx.baseUrl, `/api/documents/${docId}/audit`, { token: bob.token });
    assert.equal(audit.status, 403);

    // Bob's document list does not include Alice's private document
    const bobList = await apiJson(ctx.baseUrl, '/api/documents', { token: bob.token });
    assert.equal(bobList.data.owned.length, 0);
    assert.equal(bobList.data.sharedWithMe.length, 0);
  } finally {
    await ctx.close();
  }
});

test('T3 & G2: Revoke blocks document ID, direct download, and share token immediately, and share tokens cannot be stolen by another user', async () => {
  const ctx = await startTestServer();
  try {
    const alice = await signupUser(ctx.baseUrl, 'Alice', 'alice@example.com');
    const bob = await signupUser(ctx.baseUrl, 'Bob', 'bob@example.com');
    const charlie = await signupUser(ctx.baseUrl, 'Charlie', 'charlie@example.com');

    const up = await uploadFile(ctx.baseUrl, alice.token, {
      title: 'Payroll 2026',
      content: 'Salary ledger bytes'
    });
    const docId = up.data.document.id;

    const shareRes = await apiJson(ctx.baseUrl, `/api/documents/${docId}/share`, {
      method: 'POST',
      token: alice.token,
      body: { email: 'bob@example.com', permission: 'download' }
    });
    assert.equal(shareRes.status, 201);
    const shareToken = shareRes.data.shareToken;

    // Charlie tries to use Bob's share token -> refused!
    const charlieSteal = await fetch(`${ctx.baseUrl}/api/share/${shareToken}/download`, {
      headers: { Authorization: `Bearer ${charlie.token}` }
    });
    assert.equal(charlieSteal.status, 403);

    // Bob can access via both document ID and share token before revoke
    const bobDlBefore = await fetch(`${ctx.baseUrl}/api/documents/${docId}/download`, {
      headers: { Authorization: `Bearer ${bob.token}` }
    });
    assert.equal(bobDlBefore.status, 200);
    assert.match(bobDlBefore.headers.get('cache-control') || '', /no-store/);
    assert.equal(await bobDlBefore.text(), 'Salary ledger bytes');

    const bobTokenBefore = await fetch(`${ctx.baseUrl}/api/share/${shareToken}/view`, {
      headers: { Authorization: `Bearer ${bob.token}` }
    });
    assert.equal(bobTokenBefore.status, 200);

    // Alice revokes Bob's access
    const revokeRes = await apiJson(ctx.baseUrl, `/api/documents/${docId}/revoke`, {
      method: 'POST',
      token: alice.token,
      body: { userId: bob.user.id }
    });
    assert.equal(revokeRes.status, 200);

    // Immediately after revoke, EVERY path is refused for Bob
    const afterMeta = await apiJson(ctx.baseUrl, `/api/documents/${docId}`, { token: bob.token });
    assert.equal(afterMeta.status, 403);

    const afterView = await fetch(`${ctx.baseUrl}/api/documents/${docId}/view`, {
      headers: { Authorization: `Bearer ${bob.token}` }
    });
    assert.equal(afterView.status, 403);

    const afterDl = await fetch(`${ctx.baseUrl}/api/documents/${docId}/download`, {
      headers: { Authorization: `Bearer ${bob.token}` }
    });
    assert.equal(afterDl.status, 403);

    const afterTokenView = await fetch(`${ctx.baseUrl}/api/share/${shareToken}/view`, {
      headers: { Authorization: `Bearer ${bob.token}` }
    });
    assert.equal(afterTokenView.status, 403);

    const afterTokenDl = await fetch(`${ctx.baseUrl}/api/share/${shareToken}/download`, {
      headers: { Authorization: `Bearer ${bob.token}` }
    });
    assert.equal(afterTokenDl.status, 403);

    // Re-sharing rotates shareToken so the old leaked token stays permanently dead
    const reshareRes = await apiJson(ctx.baseUrl, `/api/documents/${docId}/share`, {
      method: 'POST',
      token: alice.token,
      body: { email: 'bob@example.com', permission: 'view' }
    });
    assert.equal(reshareRes.status, 201);
    assert.notEqual(reshareRes.data.shareToken, shareToken);

    const oldTokenStillDead = await fetch(`${ctx.baseUrl}/api/share/${shareToken}/view`, {
      headers: { Authorization: `Bearer ${bob.token}` }
    });
    assert.equal(oldTokenStillDead.status, 403);

    const newTokenWorks = await fetch(`${ctx.baseUrl}/api/share/${reshareRes.data.shareToken}/view`, {
      headers: { Authorization: `Bearer ${bob.token}` }
    });
    assert.equal(newTokenWorks.status, 200);
  } finally {
    await ctx.close();
  }
});

test('T4 & G3: View-only users cannot download or alter sharing on the server', async () => {
  const ctx = await startTestServer();
  try {
    const alice = await signupUser(ctx.baseUrl, 'Alice', 'alice@example.com');
    const bob = await signupUser(ctx.baseUrl, 'Bob', 'bob@example.com');

    const up = await uploadFile(ctx.baseUrl, alice.token, { title: 'Read-Only Policy' });
    const docId = up.data.document.id;

    const share = await apiJson(ctx.baseUrl, `/api/documents/${docId}/share`, {
      method: 'POST',
      token: alice.token,
      body: { email: 'bob@example.com', permission: 'view' }
    });
    const shareToken = share.data.shareToken;

    // View succeeds
    const viewRes = await fetch(`${ctx.baseUrl}/api/documents/${docId}/view`, {
      headers: { Authorization: `Bearer ${bob.token}` }
    });
    assert.equal(viewRes.status, 200);

    // Download via document ID OR share token is refused
    const dlById = await fetch(`${ctx.baseUrl}/api/documents/${docId}/download`, {
      headers: { Authorization: `Bearer ${bob.token}` }
    });
    assert.equal(dlById.status, 403);

    const dlByToken = await fetch(`${ctx.baseUrl}/api/share/${shareToken}/download`, {
      headers: { Authorization: `Bearer ${bob.token}` }
    });
    assert.equal(dlByToken.status, 403);

    // Bob cannot upgrade his own permission
    const selfUpgrade = await apiJson(ctx.baseUrl, `/api/documents/${docId}/share`, {
      method: 'POST',
      token: bob.token,
      body: { email: 'bob@example.com', permission: 'download' }
    });
    assert.equal(selfUpgrade.status, 403);
  } finally {
    await ctx.close();
  }
});

test('T5 & G4: Owners only — shared user with download access still cannot share, revoke, delete, or read audit log; admin can read audit', async () => {
  const ctx = await startTestServer({ adminEmails: ['secadmin@example.com'] });
  try {
    const alice = await signupUser(ctx.baseUrl, 'Alice', 'alice@example.com');
    const bob = await signupUser(ctx.baseUrl, 'Bob', 'bob@example.com');
    const charlie = await signupUser(ctx.baseUrl, 'Charlie', 'charlie@example.com');
    const admin = await signupUser(ctx.baseUrl, 'SecAdmin', 'secadmin@example.com');

    const up = await uploadFile(ctx.baseUrl, alice.token, { title: 'Owner Contract' });
    const docId = up.data.document.id;

    await apiJson(ctx.baseUrl, `/api/documents/${docId}/share`, {
      method: 'POST',
      token: alice.token,
      body: { email: 'bob@example.com', permission: 'download' }
    });

    // Bob (even with download permission) cannot share, revoke, delete, or view audit
    const bobShare = await apiJson(ctx.baseUrl, `/api/documents/${docId}/share`, {
      method: 'POST',
      token: bob.token,
      body: { email: 'charlie@example.com', permission: 'view' }
    });
    assert.equal(bobShare.status, 403);

    const bobRevoke = await apiJson(ctx.baseUrl, `/api/documents/${docId}/revoke`, {
      method: 'POST',
      token: bob.token,
      body: { userId: bob.user.id }
    });
    assert.equal(bobRevoke.status, 403);

    const bobDelete = await apiJson(ctx.baseUrl, `/api/documents/${docId}`, {
      method: 'DELETE',
      token: bob.token
    });
    assert.equal(bobDelete.status, 403);

    const bobAudit = await apiJson(ctx.baseUrl, `/api/documents/${docId}/audit`, {
      token: bob.token
    });
    assert.equal(bobAudit.status, 403);

    // Admin can read document audit trail
    const adminAudit = await apiJson(ctx.baseUrl, `/api/documents/${docId}/audit`, {
      token: admin.token
    });
    assert.equal(adminAudit.status, 200);
    assert.ok(adminAudit.data.entries.length >= 2);
  } finally {
    await ctx.close();
  }
});

test('T6: Stored XSS & path traversal neutralization on uploaded filenames and inline views', async () => {
  const ctx = await startTestServer();
  try {
    const alice = await signupUser(ctx.baseUrl, 'Alice', 'alice@example.com');
    const up = await uploadFile(ctx.baseUrl, alice.token, {
      title: 'Untrusted HTML',
      filename: '../../evil.html',
      content: '<script>alert("xss")</script>',
      mimeType: 'text/html'
    });
    assert.equal(up.status, 201);
    assert.equal(up.data.document.originalFilename, 'evil.html');

    const viewRes = await fetch(`${ctx.baseUrl}/api/documents/${up.data.document.id}/view`, {
      headers: { Authorization: `Bearer ${alice.token}` }
    });
    assert.equal(viewRes.status, 200);
    assert.equal(viewRes.headers.get('content-type'), 'text/plain; charset=utf-8');
    assert.equal(viewRes.headers.get('x-content-type-options'), 'nosniff');
    assert.match(viewRes.headers.get('content-security-policy') || '', /sandbox/);
  } finally {
    await ctx.close();
  }
});

test('T7 & G5: Complete append-only tamper-evident audit trail preserved across delete & guarded by DB triggers', async () => {
  const ctx = await startTestServer();
  try {
    const alice = await signupUser(ctx.baseUrl, 'Alice', 'alice@example.com');
    const bob = await signupUser(ctx.baseUrl, 'Bob', 'bob@example.com');

    const up = await uploadFile(ctx.baseUrl, alice.token, { title: 'Audit Spec' });
    const docId = up.data.document.id;

    await apiJson(ctx.baseUrl, `/api/documents/${docId}/share`, {
      method: 'POST',
      token: alice.token,
      body: { email: 'bob@example.com', permission: 'view' }
    });

    // Bob views (allowed) then attempts download (denied)
    await fetch(`${ctx.baseUrl}/api/documents/${docId}/view`, {
      headers: { Authorization: `Bearer ${bob.token}` }
    });
    await fetch(`${ctx.baseUrl}/api/documents/${docId}/download`, {
      headers: { Authorization: `Bearer ${bob.token}` }
    });

    // Alice revokes Bob, downloads, and deletes document
    await apiJson(ctx.baseUrl, `/api/documents/${docId}/revoke`, {
      method: 'POST',
      token: alice.token,
      body: { userId: bob.user.id }
    });
    await fetch(`${ctx.baseUrl}/api/documents/${docId}/download`, {
      headers: { Authorization: `Bearer ${alice.token}` }
    });
    const del = await apiJson(ctx.baseUrl, `/api/documents/${docId}`, {
      method: 'DELETE',
      token: alice.token
    });
    assert.equal(del.status, 200);

    // Audit log is still intact for the deleted document!
    const docAudit = await apiJson(ctx.baseUrl, `/api/documents/${docId}/audit`, {
      token: alice.token
    });
    assert.equal(docAudit.status, 200);
    const actions = docAudit.data.entries.map((e) => e.action).reverse();
    assert.deepEqual(actions, ['UPLOAD', 'SHARE', 'VIEW', 'ACCESS_DENIED', 'REVOKE', 'DOWNLOAD', 'DELETE']);
    assert.equal(docAudit.data.verification.valid, true);

    const chainCheck = await verifyAuditChain(ctx.db);
    assert.equal(chainCheck.valid, true);

    // Database triggers physically prevent UPDATE or DELETE on audit_logs
    await assert.rejects(() =>
      ctx.db.query(`UPDATE audit_logs SET action = 'VIEW' WHERE seq = 1`)
    );
    await assert.rejects(() =>
      ctx.db.query(`DELETE FROM audit_logs WHERE seq = 1`)
    );
  } finally {
    await ctx.close();
  }
});

test('Sessions management, share-link metadata landing, and revocation history', async () => {
  const ctx = await startTestServer();
  try {
    const alice1 = await signupUser(ctx.baseUrl, 'Alice', 'alice@example.com');
    const aliceLogin2 = await apiJson(ctx.baseUrl, '/api/auth/login', {
      method: 'POST',
      body: { email: 'alice@example.com', password: 'Password123!' }
    });
    assert.equal(aliceLogin2.status, 200);
    const alice2Token = aliceLogin2.data.token;

    const sessRes = await apiJson(ctx.baseUrl, '/api/auth/sessions', { token: alice2Token });
    assert.equal(sessRes.status, 200);
    assert.equal(sessRes.data.sessions.length, 2);

    // Revoke other sessions from alice2 -> alice1 stops working, alice2 stays active
    const revokeOthers = await apiJson(ctx.baseUrl, '/api/auth/logout-others', {
      method: 'POST',
      token: alice2Token
    });
    assert.equal(revokeOthers.status, 200);
    assert.equal(revokeOthers.data.revokedCount, 1);

    const alice1Me = await apiJson(ctx.baseUrl, '/api/auth/me', { token: alice1.token });
    assert.equal(alice1Me.status, 401);
    const alice2Me = await apiJson(ctx.baseUrl, '/api/auth/me', { token: alice2Token });
    assert.equal(alice2Me.status, 200);

    // Share metadata endpoint + revocation history
    const bob = await signupUser(ctx.baseUrl, 'Bob', 'bob@example.com');
    const charlie = await signupUser(ctx.baseUrl, 'Charlie', 'charlie@example.com');
    const up = await uploadFile(ctx.baseUrl, alice2Token, { title: 'Board Deck' });
    const docId = up.data.document.id;

    const shareRes = await apiJson(ctx.baseUrl, `/api/documents/${docId}/share`, {
      method: 'POST',
      token: alice2Token,
      body: { email: 'bob@example.com', permission: 'view' }
    });
    const shareToken = shareRes.data.shareToken;

    const bobMeta = await apiJson(ctx.baseUrl, `/api/share/${shareToken}`, { token: bob.token });
    assert.equal(bobMeta.status, 200);
    assert.equal(bobMeta.data.permission, 'view');

    const charlieMeta = await apiJson(ctx.baseUrl, `/api/share/${shareToken}`, { token: charlie.token });
    assert.equal(charlieMeta.status, 403);

    await apiJson(ctx.baseUrl, `/api/documents/${docId}/revoke`, {
      method: 'POST',
      token: alice2Token,
      body: { userId: bob.user.id }
    });

    const bobMetaAfter = await apiJson(ctx.baseUrl, `/api/share/${shareToken}`, { token: bob.token });
    assert.equal(bobMetaAfter.status, 403);

    const ownerDetails = await apiJson(ctx.baseUrl, `/api/documents/${docId}`, { token: alice2Token });
    assert.equal(ownerDetails.data.shares.length, 0);
    assert.equal(ownerDetails.data.revokedShares.length, 1);
    assert.equal(ownerDetails.data.revokedShares[0].userEmail, 'bob@example.com');
  } finally {
    await ctx.close();
  }
});

test('Dashboard analytics endpoint and persistent contact_messages form', async () => {
  const ctx = await startTestServer();
  try {
    const alice = await signupUser(ctx.baseUrl, 'Alice', 'alice@example.com');
    const bob = await signupUser(ctx.baseUrl, 'Bob', 'bob@example.com');

    await uploadFile(ctx.baseUrl, alice.token, { title: 'Private Doc', content: 'abc' });
    const sharedUp = await uploadFile(ctx.baseUrl, alice.token, { title: 'Shared Doc', content: '123456' });
    await apiJson(ctx.baseUrl, `/api/documents/${sharedUp.data.document.id}/share`, {
      method: 'POST',
      token: alice.token,
      body: { email: 'bob@example.com', permission: 'view' }
    });

    const dash = await apiJson(ctx.baseUrl, '/api/dashboard', { token: alice.token });
    assert.equal(dash.status, 200);
    assert.equal(dash.data.stats.ownedCount, 2);
    assert.equal(dash.data.stats.privateCount, 1);
    assert.equal(dash.data.stats.sharedOwnedCount, 1);
    assert.equal(dash.data.stats.activeOutboundShares, 1);
    assert.equal(dash.data.auditVerification.valid, true);
    assert.equal(dash.data.actionCounts.UPLOAD, 2);
    assert.equal(dash.data.actionCounts.SHARE, 1);

    // Public contact submission persists to contact_messages table
    const badContact = await apiJson(ctx.baseUrl, '/api/contact', {
      method: 'POST',
      body: { name: 'Visitor', email: 'not-an-email', subject: 'Hi', message: 'Test' }
    });
    assert.equal(badContact.status, 400);

    const contactRes = await apiJson(ctx.baseUrl, '/api/contact', {
      method: 'POST',
      body: { name: 'Visitor', email: 'visitor@example.com', subject: 'Security Question', message: 'Looks great!' }
    });
    assert.equal(contactRes.status, 201);
    assert.ok(contactRes.data.ticketId);

    const dbRow = await ctx.db.query(`SELECT * FROM contact_messages WHERE id = $1`, [contactRes.data.ticketId]);
    assert.equal(dbRow.rowCount, 1);
    assert.equal(dbRow.rows[0].email, 'visitor@example.com');
  } finally {
    await ctx.close();
  }
});

test('Real-time SSE stream pushes share_granted and share_revoked only to targeted recipient', async () => {
  const ctx = await startTestServer();
  try {
    // Unauthenticated SSE stream refused
    const unauthStream = await fetch(`${ctx.baseUrl}/api/stream`);
    assert.equal(unauthStream.status, 401);

    const alice = await signupUser(ctx.baseUrl, 'Alice', 'alice@example.com');
    const bob = await signupUser(ctx.baseUrl, 'Bob', 'bob@example.com');
    const charlie = await signupUser(ctx.baseUrl, 'Charlie', 'charlie@example.com');

    const controllerBob = new AbortController();
    const controllerCharlie = new AbortController();

    const bobStreamRes = await fetch(`${ctx.baseUrl}/api/stream`, {
      headers: { Authorization: `Bearer ${bob.token}` },
      signal: controllerBob.signal
    });
    assert.equal(bobStreamRes.status, 200);

    const charlieStreamRes = await fetch(`${ctx.baseUrl}/api/stream`, {
      headers: { Authorization: `Bearer ${charlie.token}` },
      signal: controllerCharlie.signal
    });
    assert.equal(charlieStreamRes.status, 200);

    const bobReader = bobStreamRes.body.getReader();
    const charlieReader = charlieStreamRes.body.getReader();
    const decoder = new TextDecoder();

    let bobText = '';
    const readBobUntil = async (needle) => {
      const deadline = Date.now() + 2500;
      while (!bobText.includes(needle) && Date.now() < deadline) {
        const { value, done } = await bobReader.read();
        if (done) break;
        bobText += decoder.decode(value, { stream: true });
      }
      return bobText;
    };

    await readBobUntil('event: connected');

    const up = await uploadFile(ctx.baseUrl, alice.token, { title: 'Live Brief' });
    const docId = up.data.document.id;

    await apiJson(ctx.baseUrl, `/api/documents/${docId}/share`, {
      method: 'POST',
      token: alice.token,
      body: { email: 'bob@example.com', permission: 'view' }
    });
    await readBobUntil('event: share_granted');
    assert.match(bobText, /event: share_granted/);

    await apiJson(ctx.baseUrl, `/api/documents/${docId}/revoke`, {
      method: 'POST',
      token: alice.token,
      body: { userId: bob.user.id }
    });
    await readBobUntil('event: share_revoked');
    assert.match(bobText, /event: share_revoked/);

    // Charlie only received the initial connected frame, never Bob's private share events
    const charlieInitial = decoder.decode((await charlieReader.read()).value || new Uint8Array());
    assert.match(charlieInitial, /event: connected/);
    assert.doesNotMatch(charlieInitial, /share_granted/);

    controllerBob.abort();
    controllerCharlie.abort();
  } finally {
    await ctx.close();
  }
});
