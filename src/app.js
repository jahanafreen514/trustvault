import crypto from 'node:crypto';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import cookieParser from 'cookie-parser';
import express from 'express';
import multer from 'multer';
import { extractSessionToken, hashSessionToken, requireAuth, SESSION_COOKIE_NAME } from './auth.js';
import { AppError, badRequest } from './errors.js';
import { createRealtimeHub } from './realtime.js';
import { getDocumentAuditLogs, listAuditLogsForUser, verifyAuditChain } from './services/auditService.js';
import { listUserSessions, login, logout, revokeOtherSessions, signup } from './services/authService.js';
import {
  accessDocumentContent,
  deleteDocument,
  getDocumentDetails,
  getShareTokenDetails,
  listMyDocuments,
  revokeDocumentShare,
  safeInlineMimeType,
  shareDocument,
  uploadDocument
} from './services/documentService.js';

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const PUBLIC_DIR = path.resolve(__dirname, '..', 'public');

function setSessionCookie(req, res, token, expiresAt) {
  const isHttps = req.secure || req.get('x-forwarded-proto') === 'https';
  res.cookie(SESSION_COOKIE_NAME, token, {
    httpOnly: true,
    sameSite: 'lax',
    secure: Boolean(isHttps),
    expires: new Date(expiresAt),
    path: '/'
  });
}

function asyncHandler(fn) {
  return (req, res, next) => {
    Promise.resolve(fn(req, res, next)).catch(next);
  };
}

function sendFileResponse(res, { document, buffer, mode }) {
  res.setHeader('Cache-Control', 'no-store, no-cache, must-revalidate, private');
  res.setHeader('Pragma', 'no-cache');
  res.setHeader('X-Content-Type-Options', 'nosniff');

  if (mode === 'download') {
    res.setHeader('Content-Type', document.mimeType || 'application/octet-stream');
    res.setHeader('Content-Disposition', `attachment; filename="${document.originalFilename}"`);
    return res.send(buffer);
  }

  // Inline view: neutralize active HTML/SVG/XML scripts and enforce sandbox CSP.
  const safeType = safeInlineMimeType(document.mimeType);
  res.setHeader('Content-Type', safeType);
  res.setHeader('Content-Disposition', `inline; filename="${document.originalFilename}"`);
  res.setHeader('Content-Security-Policy', "sandbox; default-src 'none'; img-src 'self' data:; style-src 'unsafe-inline'");
  return res.send(buffer);
}

export function createApp({ db, config, realtime = createRealtimeHub() }) {
  const app = express();
  app.locals.realtime = realtime;
  app.set('trust proxy', 1);
  app.use(express.json({ limit: '256kb' }));
  app.use(cookieParser());

  const upload = multer({
    storage: multer.memoryStorage(),
    limits: { fileSize: config.maxUploadBytes }
  });

  const auth = requireAuth(db);

  app.get('/api/health', asyncHandler(async (_req, res) => {
    await db.query('SELECT 1 AS ok');
    res.json({
      ok: true,
      dialect: db.dialect,
      storage: db.dialect === 'postgres' ? 'postgresql_bytea' : 'sqlite_blob',
      uptimeSeconds: Math.floor(process.uptime())
    });
  }));

  // --- Accounts & Server-Side Sessions ---
  app.post('/api/auth/signup', asyncHandler(async (req, res) => {
    const { user, token, expiresAt } = await signup(db, {
      name: req.body?.name,
      email: req.body?.email,
      password: req.body?.password,
      sessionTtlSeconds: config.sessionTtlSeconds,
      adminEmails: config.adminEmails
    });
    setSessionCookie(req, res, token, expiresAt);
    res.status(201).json({ user, token });
  }));

  app.post('/api/auth/login', asyncHandler(async (req, res) => {
    const { user, token, expiresAt } = await login(db, {
      email: req.body?.email,
      password: req.body?.password,
      sessionTtlSeconds: config.sessionTtlSeconds
    });
    setSessionCookie(req, res, token, expiresAt);
    res.json({ user, token });
  }));

  app.post('/api/auth/logout', auth, asyncHandler(async (req, res) => {
    await logout(db, { sessionId: req.sessionId, user: req.user });
    realtime.disconnectSession(req.user.id, req.sessionId);
    res.clearCookie(SESSION_COOKIE_NAME, { path: '/' });
    res.json({ ok: true });
  }));

  app.get('/api/auth/me', auth, (req, res) => {
    res.json({ user: req.user });
  });

  app.get('/api/stream', auth, (req, res) => {
    const unsubscribe = realtime.subscribe(req.user.id, req.sessionId, res);
    req.on('close', unsubscribe);
  });

  app.get('/api/auth/sessions', auth, asyncHandler(async (req, res) => {
    const sessions = await listUserSessions(db, {
      userId: req.user.id,
      currentSessionId: req.sessionId
    });
    res.json({ sessions });
  }));

  app.post('/api/auth/logout-others', auth, asyncHandler(async (req, res) => {
    const result = await revokeOtherSessions(db, {
      userId: req.user.id,
      currentSessionId: req.sessionId,
      user: req.user
    });
    realtime.disconnectOtherSessions(req.user.id, req.sessionId);
    res.json(result);
  }));

  // --- Documents ---
  app.get('/api/documents', auth, asyncHandler(async (req, res) => {
    const result = await listMyDocuments(db, req.user);
    res.json(result);
  }));

  app.post('/api/documents', auth, upload.single('file'), asyncHandler(async (req, res) => {
    const doc = await uploadDocument(db, {
      owner: req.user,
      title: req.body?.title,
      file: req.file,
      maxUploadBytes: config.maxUploadBytes
    });
    realtime.emitToUser(req.user.id, 'vault_update', { type: 'UPLOAD', documentId: doc.id, title: doc.title });
    res.status(201).json({ document: doc });
  }));

  app.get('/api/documents/:id', auth, asyncHandler(async (req, res) => {
    const details = await getDocumentDetails(db, {
      documentId: req.params.id,
      requester: req.user
    });
    res.json(details);
  }));

  app.get('/api/documents/:id/view', auth, asyncHandler(async (req, res) => {
    const result = await accessDocumentContent(db, {
      documentId: req.params.id,
      requester: req.user,
      mode: 'view'
    });
    realtime.emitToUser(result.document.ownerId, 'audit_event', {
      type: 'VIEW',
      documentId: result.document.id,
      title: result.document.title,
      actorEmail: req.user.email
    });
    return sendFileResponse(res, { ...result, mode: 'view' });
  }));

  app.get('/api/documents/:id/download', auth, asyncHandler(async (req, res) => {
    const result = await accessDocumentContent(db, {
      documentId: req.params.id,
      requester: req.user,
      mode: 'download'
    });
    realtime.emitToUser(result.document.ownerId, 'audit_event', {
      type: 'DOWNLOAD',
      documentId: result.document.id,
      title: result.document.title,
      actorEmail: req.user.email
    });
    return sendFileResponse(res, { ...result, mode: 'download' });
  }));

  app.delete('/api/documents/:id', auth, asyncHandler(async (req, res) => {
    const result = await deleteDocument(db, {
      documentId: req.params.id,
      actor: req.user
    });
    realtime.emitToUser(req.user.id, 'vault_update', { type: 'DELETE', documentId: req.params.id });
    for (const targetUserId of result.revokedUserIds || []) {
      realtime.emitToUser(targetUserId, 'share_revoked', {
        documentId: req.params.id,
        fromEmail: req.user.email
      });
    }
    res.json({ deleted: result.deleted, id: result.id });
  }));

  // --- Sharing & Immediate Revocation ---
  app.post('/api/documents/:id/share', auth, asyncHandler(async (req, res) => {
    const result = await shareDocument(db, {
      documentId: req.params.id,
      actor: req.user,
      targetEmail: req.body?.email,
      permission: req.body?.permission
    });
    realtime.emitToUser(req.user.id, 'vault_update', {
      type: 'SHARE',
      documentId: req.params.id,
      targetUserId: result.share.userId
    });
    realtime.emitToUser(result.share.userId, 'share_granted', {
      documentId: req.params.id,
      permission: result.share.permission,
      fromEmail: req.user.email
    });
    res.status(201).json(result);
  }));

  app.post('/api/documents/:id/revoke', auth, asyncHandler(async (req, res) => {
    const targetUserId = req.body?.userId;
    if (!targetUserId) {
      throw badRequest('userId is required');
    }
    const result = await revokeDocumentShare(db, {
      documentId: req.params.id,
      targetUserId,
      actor: req.user
    });
    realtime.emitToUser(req.user.id, 'vault_update', { type: 'REVOKE', documentId: req.params.id, targetUserId });
    realtime.emitToUser(targetUserId, 'share_revoked', {
      documentId: req.params.id,
      fromEmail: req.user.email
    });
    res.json(result);
  }));

  app.delete('/api/documents/:id/shares/:userId', auth, asyncHandler(async (req, res) => {
    const result = await revokeDocumentShare(db, {
      documentId: req.params.id,
      targetUserId: req.params.userId,
      actor: req.user
    });
    realtime.emitToUser(req.user.id, 'vault_update', {
      type: 'REVOKE',
      documentId: req.params.id,
      targetUserId: req.params.userId
    });
    realtime.emitToUser(req.params.userId, 'share_revoked', {
      documentId: req.params.id,
      fromEmail: req.user.email
    });
    res.json(result);
  }));

  // --- Share Token Endpoints (Still Auth-Protected & Immediately Revocable) ---
  app.get('/api/share/:token', auth, asyncHandler(async (req, res) => {
    const details = await getShareTokenDetails(db, {
      shareToken: req.params.token,
      requester: req.user
    });
    res.json(details);
  }));

  app.get('/api/share/:token/view', auth, asyncHandler(async (req, res) => {
    const result = await accessDocumentContent(db, {
      shareToken: req.params.token,
      requester: req.user,
      mode: 'view'
    });
    realtime.emitToUser(result.document.ownerId, 'audit_event', {
      type: 'VIEW',
      documentId: result.document.id,
      title: result.document.title,
      actorEmail: req.user.email
    });
    return sendFileResponse(res, { ...result, mode: 'view' });
  }));

  app.get('/api/share/:token/download', auth, asyncHandler(async (req, res) => {
    const result = await accessDocumentContent(db, {
      shareToken: req.params.token,
      requester: req.user,
      mode: 'download'
    });
    realtime.emitToUser(result.document.ownerId, 'audit_event', {
      type: 'DOWNLOAD',
      documentId: result.document.id,
      title: result.document.title,
      actorEmail: req.user.email
    });
    return sendFileResponse(res, { ...result, mode: 'download' });
  }));

  // --- Dashboard & Contact ---
  app.get('/api/dashboard', auth, asyncHandler(async (req, res) => {
    const [docsData, auditData, sessions] = await Promise.all([
      listMyDocuments(db, req.user),
      listAuditLogsForUser(db, req.user),
      listUserSessions(db, { userId: req.user.id, currentSessionId: req.sessionId })
    ]);

    const ownedCount = docsData.owned.length;
    const sharedOwnedCount = docsData.owned.filter((d) => (d.activeShareCount || 0) > 0).length;
    const privateCount = ownedCount - sharedOwnedCount;
    const totalOwnedBytes = docsData.owned.reduce((sum, d) => sum + Number(d.sizeBytes || 0), 0);
    const activeOutboundShares = docsData.owned.reduce((sum, d) => sum + Number(d.activeShareCount || 0), 0);

    const sharedWithMeCount = docsData.sharedWithMe.length;
    const viewOnlySharedCount = docsData.sharedWithMe.filter((d) => d.permission === 'view').length;
    const downloadSharedCount = docsData.sharedWithMe.filter((d) => d.permission === 'download').length;

    const actionCounts = {};
    for (const entry of auditData.entries) {
      actionCounts[entry.action] = (actionCounts[entry.action] || 0) + 1;
    }

    res.json({
      stats: {
        ownedCount,
        privateCount,
        sharedOwnedCount,
        totalOwnedBytes,
        activeOutboundShares,
        sharedWithMeCount,
        viewOnlySharedCount,
        downloadSharedCount,
        activeSessionsCount: sessions.length
      },
      actionCounts,
      recentActivity: auditData.entries.slice(0, 8),
      auditVerification: auditData.verification
    });
  }));

  app.post('/api/contact', asyncHandler(async (req, res) => {
    const name = typeof req.body?.name === 'string' ? req.body.name.trim() : '';
    const email = typeof req.body?.email === 'string' ? req.body.email.trim().toLowerCase() : '';
    const subject = typeof req.body?.subject === 'string' ? req.body.subject.trim() : '';
    const message = typeof req.body?.message === 'string' ? req.body.message.trim() : '';

    if (!name || name.length > 100) throw badRequest('Name is required (1-100 characters)');
    if (!email || !/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(email)) throw badRequest('A valid email is required');
    if (!subject || subject.length > 160) throw badRequest('Subject is required (1-160 characters)');
    if (!message || message.length > 2000) throw badRequest('Message is required (1-2000 characters)');

    // Optionally associate authenticated user if a valid session exists.
    let userId = null;
    const token = extractSessionToken(req);
    if (token) {
      const sessRes = await db.query(
        `SELECT user_id FROM sessions WHERE token_hash = $1 AND revoked_at IS NULL AND expires_at > $2`,
        [hashSessionToken(token), Date.now()]
      );
      if (sessRes.rowCount > 0) userId = sessRes.rows[0].user_id;
    }

    const ticketId = crypto.randomUUID();
    const createdAt = Date.now();
    await db.query(
      `INSERT INTO contact_messages (id, name, email, subject, message, user_id, created_at)
       VALUES ($1, $2, $3, $4, $5, $6, $7)`,
      [ticketId, name, email, subject, message, userId, createdAt]
    );

    res.status(201).json({ ok: true, ticketId, createdAt });
  }));

  // --- Tamper-Evident Append-Only Audit Trail ---
  app.get('/api/documents/:id/audit', auth, asyncHandler(async (req, res) => {
    const result = await getDocumentAuditLogs(db, {
      documentId: req.params.id,
      requester: req.user
    });
    res.json(result);
  }));

  app.get('/api/audit-logs', auth, asyncHandler(async (req, res) => {
    const result = await listAuditLogsForUser(db, req.user);
    res.json(result);
  }));

  app.get('/api/audit-logs/verify', auth, asyncHandler(async (_req, res) => {
    const verification = await verifyAuditChain(db);
    res.json({ verification });
  }));

  // Static UI assets ONLY (never stores or serves uploaded user documents)
  app.use(express.static(PUBLIC_DIR));

  app.use('/api', (_req, res) => {
    res.status(404).json({ error: { code: 'NOT_FOUND', message: 'API route not found' } });
  });

  app.get('/{*splat}', (_req, res) => {
    res.sendFile(path.join(PUBLIC_DIR, 'index.html'));
  });

  app.use((err, _req, res, _next) => {
    if (err instanceof AppError) {
      return res.status(err.status).json({
        error: {
          code: err.code,
          message: err.message,
          ...(err.details ? { details: err.details } : {})
        }
      });
    }
    if (err instanceof multer.MulterError) {
      const msg = err.code === 'LIMIT_FILE_SIZE'
        ? `File exceeds maximum upload limit (${Math.round(config.maxUploadBytes / (1024 * 1024))} MB)`
        : err.message;
      return res.status(400).json({ error: { code: 'UPLOAD_ERROR', message: msg } });
    }
    if (err?.type === 'entity.parse.failed') {
      return res.status(400).json({ error: { code: 'INVALID_JSON', message: 'Malformed JSON body' } });
    }
    console.error('[trustvault] Unhandled error:', err);
    return res.status(500).json({ error: { code: 'INTERNAL_ERROR', message: 'Internal server error' } });
  });

  return app;
}
