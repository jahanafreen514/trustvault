import crypto from 'node:crypto';
import path from 'node:path';
import { badRequest, forbidden, notFound } from '../errors.js';
import { appendAuditLog, appendAuditLogTx } from './auditService.js';

const ACTIVE_UNSAFE_INLINE_TYPES = new Set([
  'text/html',
  'application/xhtml+xml',
  'image/svg+xml',
  'application/javascript',
  'text/javascript',
  'application/xml',
  'text/xml'
]);

export function sanitizeFilename(rawName) {
  const base = path.basename(String(rawName || 'document.bin'));
  const cleaned = base.replace(/[\r\n\0"\\]/g, '_').trim();
  return cleaned || 'document.bin';
}

export function safeInlineMimeType(mimeType) {
  const normalized = String(mimeType || 'application/octet-stream').split(';')[0].trim().toLowerCase();
  if (ACTIVE_UNSAFE_INLINE_TYPES.has(normalized)) {
    return 'text/plain; charset=utf-8';
  }
  return normalized || 'application/octet-stream';
}

function hashShareToken(token) {
  return crypto.createHash('sha256').update(token).digest('hex');
}

function mapDocument(row) {
  return {
    id: row.id,
    ownerId: row.owner_id,
    ownerName: row.owner_name ?? undefined,
    ownerEmail: row.owner_email ?? undefined,
    title: row.title,
    originalFilename: row.original_filename,
    mimeType: row.mime_type,
    sizeBytes: Number(row.size_bytes),
    sha256: row.sha256,
    createdAt: Number(row.created_at),
    activeShareCount: row.active_share_count !== undefined ? Number(row.active_share_count) : undefined
  };
}

function mapShare(row) {
  return {
    id: row.id,
    documentId: row.document_id,
    userId: row.user_id,
    userName: row.user_name ?? undefined,
    userEmail: row.user_email ?? undefined,
    permission: row.permission,
    createdAt: Number(row.created_at),
    updatedAt: Number(row.updated_at),
    revokedAt: row.revoked_at !== null && row.revoked_at !== undefined ? Number(row.revoked_at) : null
  };
}

export async function uploadDocument(db, { owner, title, file, maxUploadBytes = 10 * 1024 * 1024 }) {
  if (!file || !Buffer.isBuffer(file.buffer) || file.buffer.length === 0) {
    throw badRequest('A non-empty file upload is required');
  }
  if (file.buffer.length > maxUploadBytes) {
    throw badRequest(`File exceeds maximum allowed size of ${maxUploadBytes} bytes`);
  }

  const originalFilename = sanitizeFilename(file.originalname);
  const cleanTitle = typeof title === 'string' && title.trim() ? title.trim().slice(0, 140) : originalFilename;
  const mimeType = String(file.mimetype || 'application/octet-stream').slice(0, 120);
  const sha256 = crypto.createHash('sha256').update(file.buffer).digest('hex');
  const nowMs = Date.now();
  const docId = crypto.randomUUID();

  return db.withTransaction(async (tx) => {
    const docRes = await tx.query(
      `INSERT INTO documents (id, owner_id, title, original_filename, mime_type, size_bytes, sha256, created_at)
       VALUES ($1, $2, $3, $4, $5, $6, $7, $8)
       RETURNING *`,
      [docId, owner.id, cleanTitle, originalFilename, mimeType, file.buffer.length, sha256, nowMs]
    );

    await tx.query(
      `INSERT INTO document_blobs (document_id, content) VALUES ($1, $2)`,
      [docId, file.buffer]
    );

    await appendAuditLogTx(tx, {
      actorId: owner.id,
      actorEmail: owner.email,
      action: 'UPLOAD',
      documentId: docId,
      details: {
        title: cleanTitle,
        filename: originalFilename,
        mimeType,
        sizeBytes: file.buffer.length,
        sha256
      },
      createdAt: nowMs
    });

    return mapDocument({ ...docRes.rows[0], active_share_count: 0 });
  });
}

export async function listMyDocuments(db, user) {
  const [ownedRes, sharedRes] = await Promise.all([
    db.query(
      `SELECT d.*,
              (SELECT COUNT(*) FROM document_shares s WHERE s.document_id = d.id AND s.revoked_at IS NULL) AS active_share_count
       FROM documents d
       WHERE d.owner_id = $1 AND d.deleted_at IS NULL
       ORDER BY d.created_at DESC`,
      [user.id]
    ),
    db.query(
      `SELECT d.*,
              owner.name AS owner_name,
              owner.email AS owner_email,
              s.id AS share_id,
              s.permission,
              s.updated_at AS shared_at
       FROM document_shares s
       JOIN documents d ON d.id = s.document_id
       JOIN users owner ON owner.id = d.owner_id
       WHERE s.user_id = $1
         AND s.revoked_at IS NULL
         AND d.deleted_at IS NULL
       ORDER BY s.updated_at DESC`,
      [user.id]
    )
  ]);

  return {
    owned: ownedRes.rows.map(mapDocument),
    sharedWithMe: sharedRes.rows.map((row) => ({
      ...mapDocument(row),
      shareId: row.share_id,
      permission: row.permission,
      sharedAt: Number(row.shared_at)
    }))
  };
}

export async function getDocumentDetails(db, { documentId, requester }) {
  const docRes = await db.query(
    `SELECT d.*, u.name AS owner_name, u.email AS owner_email
     FROM documents d
     JOIN users u ON u.id = d.owner_id
     WHERE d.id = $1 AND d.deleted_at IS NULL`,
    [documentId]
  );
  if (docRes.rowCount === 0) {
    throw notFound('Document not found');
  }
  const doc = docRes.rows[0];
  const isOwner = doc.owner_id === requester.id;
  const isAdmin = requester.role === 'admin';

  if (isOwner) {
    const [activeSharesRes, revokedSharesRes] = await Promise.all([
      db.query(
        `SELECT s.*, u.name AS user_name, u.email AS user_email
         FROM document_shares s
         JOIN users u ON u.id = s.user_id
         WHERE s.document_id = $1 AND s.revoked_at IS NULL
         ORDER BY s.updated_at DESC`,
        [documentId]
      ),
      db.query(
        `SELECT s.*, u.name AS user_name, u.email AS user_email
         FROM document_shares s
         JOIN users u ON u.id = s.user_id
         WHERE s.document_id = $1 AND s.revoked_at IS NOT NULL
         ORDER BY s.revoked_at DESC
         LIMIT 10`,
        [documentId]
      )
    ]);
    return {
      document: mapDocument(doc),
      accessLevel: 'owner',
      shares: activeSharesRes.rows.map(mapShare),
      revokedShares: revokedSharesRes.rows.map(mapShare)
    };
  }

  const shareRes = await db.query(
    `SELECT * FROM document_shares
     WHERE document_id = $1 AND user_id = $2 AND revoked_at IS NULL`,
    [documentId, requester.id]
  );

  if (shareRes.rowCount > 0) {
    return {
      document: mapDocument(doc),
      accessLevel: shareRes.rows[0].permission,
      shares: []
    };
  }

  if (isAdmin) {
    // Admins can inspect metadata/audit trail for oversight, unless testing strict file access.
    return {
      document: mapDocument(doc),
      accessLevel: 'admin',
      shares: []
    };
  }

  await appendAuditLog(db, {
    actorId: requester.id,
    actorEmail: requester.email,
    action: 'ACCESS_DENIED',
    documentId,
    details: { reason: 'Unauthorized metadata read' }
  });
  throw forbidden('You do not have access to this document');
}

export async function shareDocument(db, { documentId, actor, targetEmail, permission }) {
  if (permission !== 'view' && permission !== 'download') {
    throw badRequest("Permission must be 'view' or 'download'");
  }
  const cleanEmail = typeof targetEmail === 'string' ? targetEmail.trim().toLowerCase() : '';
  if (!cleanEmail) {
    throw badRequest('Target user email is required');
  }

  const docCheck = await db.query(`SELECT id, owner_id, title, deleted_at FROM documents WHERE id = $1`, [documentId]);
  if (docCheck.rowCount === 0 || docCheck.rows[0].deleted_at !== null) {
    throw notFound('Document not found');
  }
  const doc = docCheck.rows[0];

  if (doc.owner_id !== actor.id && actor.role !== 'admin') {
    await appendAuditLog(db, {
      actorId: actor.id,
      actorEmail: actor.email,
      action: 'ACCESS_DENIED',
      documentId,
      details: { reason: 'Non-owner attempted to share document' }
    });
    throw forbidden('Only the document owner or an admin can share this document');
  }

  const targetRes = await db.query(`SELECT id, name, email FROM users WHERE email = $1`, [cleanEmail]);
  if (targetRes.rowCount === 0) {
    throw notFound(`No account found for ${cleanEmail}`);
  }
  const targetUser = targetRes.rows[0];
  if (targetUser.id === doc.owner_id) {
    throw badRequest('You cannot share a document with its owner');
  }

  const rawShareToken = crypto.randomBytes(24).toString('base64url');
  const shareTokenHash = hashShareToken(rawShareToken);
  const nowMs = Date.now();
  const shareId = crypto.randomUUID();

  return db.withTransaction(async (tx) => {
    const shareRes = await tx.query(
      `INSERT INTO document_shares (id, document_id, user_id, granted_by, permission, share_token_hash, created_at, updated_at, revoked_at, revoked_by)
       VALUES ($1, $2, $3, $4, $5, $6, $7, $7, NULL, NULL)
       ON CONFLICT (document_id, user_id) DO UPDATE SET
         granted_by = EXCLUDED.granted_by,
         permission = EXCLUDED.permission,
         share_token_hash = EXCLUDED.share_token_hash,
         updated_at = EXCLUDED.updated_at,
         revoked_at = NULL,
         revoked_by = NULL
       RETURNING *`,
      [shareId, documentId, targetUser.id, actor.id, permission, shareTokenHash, nowMs]
    );

    await appendAuditLogTx(tx, {
      actorId: actor.id,
      actorEmail: actor.email,
      action: 'SHARE',
      documentId,
      targetUserId: targetUser.id,
      permission,
      details: { targetEmail: targetUser.email },
      createdAt: nowMs
    });

    return {
      share: mapShare({
        ...shareRes.rows[0],
        user_name: targetUser.name,
        user_email: targetUser.email
      }),
      shareToken: rawShareToken
    };
  });
}

export async function revokeDocumentShare(db, { documentId, targetUserId, actor }) {
  const docCheck = await db.query(`SELECT id, owner_id, deleted_at FROM documents WHERE id = $1`, [documentId]);
  if (docCheck.rowCount === 0 || docCheck.rows[0].deleted_at !== null) {
    throw notFound('Document not found');
  }
  const doc = docCheck.rows[0];

  if (doc.owner_id !== actor.id && actor.role !== 'admin') {
    await appendAuditLog(db, {
      actorId: actor.id,
      actorEmail: actor.email,
      action: 'ACCESS_DENIED',
      documentId,
      targetUserId,
      details: { reason: 'Non-owner attempted to revoke share' }
    });
    throw forbidden('Only the document owner or an admin can revoke access');
  }

  const nowMs = Date.now();
  return db.withTransaction(async (tx) => {
    const revokedRes = await tx.query(
      `UPDATE document_shares
       SET revoked_at = $1,
           revoked_by = $2,
           share_token_hash = NULL,
           updated_at = $1
       WHERE document_id = $3 AND user_id = $4 AND revoked_at IS NULL
       RETURNING *`,
      [nowMs, actor.id, documentId, targetUserId]
    );

    if (revokedRes.rowCount === 0) {
      throw notFound('No active share found for this user');
    }

    const targetRes = await tx.query(`SELECT email FROM users WHERE id = $1`, [targetUserId]);
    const targetEmail = targetRes.rows[0]?.email ?? null;

    await appendAuditLogTx(tx, {
      actorId: actor.id,
      actorEmail: actor.email,
      action: 'REVOKE',
      documentId,
      targetUserId,
      details: { targetEmail },
      createdAt: nowMs
    });

    return { revoked: true, share: mapShare(revokedRes.rows[0]) };
  });
}

export async function accessDocumentContent(db, { documentId, shareToken, requester, mode }) {
  if (mode !== 'view' && mode !== 'download') {
    throw badRequest("Access mode must be 'view' or 'download'");
  }

  let doc;
  let effectivePermission;

  if (shareToken) {
    const tokenHash = hashShareToken(shareToken);
    const res = await db.query(
      `SELECT d.*, s.user_id AS shared_user_id, s.permission, s.revoked_at
       FROM document_shares s
       JOIN documents d ON d.id = s.document_id
       WHERE s.share_token_hash = $1`,
      [tokenHash]
    );

    if (res.rowCount === 0 || res.rows[0].revoked_at !== null || res.rows[0].deleted_at !== null) {
      await appendAuditLog(db, {
        actorId: requester.id,
        actorEmail: requester.email,
        action: 'ACCESS_DENIED',
        documentId: res.rows[0]?.id ?? null,
        details: { reason: 'Invalid or revoked share link', mode }
      });
      throw forbidden('Share link is invalid or has been revoked');
    }

    const row = res.rows[0];
    if (row.shared_user_id !== requester.id) {
      await appendAuditLog(db, {
        actorId: requester.id,
        actorEmail: requester.email,
        action: 'ACCESS_DENIED',
        documentId: row.id,
        details: { reason: 'User attempted to use another user’s share token', mode }
      });
      throw forbidden('This share link was not issued to your account');
    }

    doc = row;
    effectivePermission = row.permission;
  } else {
    const docRes = await db.query(`SELECT * FROM documents WHERE id = $1 AND deleted_at IS NULL`, [documentId]);
    if (docRes.rowCount === 0) {
      throw notFound('Document not found');
    }
    doc = docRes.rows[0];

    if (doc.owner_id === requester.id) {
      effectivePermission = 'owner';
    } else {
      const shareRes = await db.query(
        `SELECT permission FROM document_shares
         WHERE document_id = $1 AND user_id = $2 AND revoked_at IS NULL`,
        [documentId, requester.id]
      );
      if (shareRes.rowCount === 0) {
        await appendAuditLog(db, {
          actorId: requester.id,
          actorEmail: requester.email,
          action: 'ACCESS_DENIED',
          documentId: doc.id,
          details: { reason: 'No active share for user', mode }
        });
        throw forbidden('You do not have permission to access this document');
      }
      effectivePermission = shareRes.rows[0].permission;
    }
  }

  if (mode === 'download' && effectivePermission === 'view') {
    await appendAuditLog(db, {
      actorId: requester.id,
      actorEmail: requester.email,
      action: 'ACCESS_DENIED',
      documentId: doc.id,
      permission: 'view',
      details: { reason: 'View-only user attempted download', mode }
    });
    throw forbidden("Download denied: your share permission is 'view' only");
  }

  const blobRes = await db.query(`SELECT content FROM document_blobs WHERE document_id = $1`, [doc.id]);
  if (blobRes.rowCount === 0) {
    throw notFound('Document file content not found');
  }

  const action = mode === 'download' ? 'DOWNLOAD' : 'VIEW';
  await appendAuditLog(db, {
    actorId: requester.id,
    actorEmail: requester.email,
    action,
    documentId: doc.id,
    permission: effectivePermission,
    details: { via: shareToken ? 'share_token' : 'document_id' }
  });

  return {
    document: mapDocument(doc),
    permission: effectivePermission,
    buffer: Buffer.from(blobRes.rows[0].content)
  };
}

export async function deleteDocument(db, { documentId, actor }) {
  const docRes = await db.query(`SELECT * FROM documents WHERE id = $1 AND deleted_at IS NULL`, [documentId]);
  if (docRes.rowCount === 0) {
    throw notFound('Document not found');
  }
  const doc = docRes.rows[0];

  if (doc.owner_id !== actor.id && actor.role !== 'admin') {
    await appendAuditLog(db, {
      actorId: actor.id,
      actorEmail: actor.email,
      action: 'ACCESS_DENIED',
      documentId,
      details: { reason: 'Non-owner attempted to delete document' }
    });
    throw forbidden('Only the document owner or an admin can delete this document');
  }

  const nowMs = Date.now();
  let revokedUserIds = [];
  await db.withTransaction(async (tx) => {
    await tx.query(`UPDATE documents SET deleted_at = $1 WHERE id = $2`, [nowMs, documentId]);
    const revokedRes = await tx.query(
      `UPDATE document_shares
       SET revoked_at = $1, revoked_by = $2, share_token_hash = NULL, updated_at = $1
       WHERE document_id = $3 AND revoked_at IS NULL
       RETURNING user_id`,
      [nowMs, actor.id, documentId]
    );
    revokedUserIds = revokedRes.rows.map((r) => r.user_id);
    await tx.query(`DELETE FROM document_blobs WHERE document_id = $1`, [documentId]);

    await appendAuditLogTx(tx, {
      actorId: actor.id,
      actorEmail: actor.email,
      action: 'DELETE',
      documentId,
      details: { title: doc.title },
      createdAt: nowMs
    });
  });

  return { deleted: true, id: documentId, revokedUserIds };
}

export async function getShareTokenDetails(db, { shareToken, requester }) {
  const tokenHash = hashShareToken(shareToken);
  const res = await db.query(
    `SELECT d.*,
            owner.name AS owner_name,
            owner.email AS owner_email,
            s.user_id AS shared_user_id,
            s.permission,
            s.revoked_at,
            s.updated_at AS shared_at
     FROM document_shares s
     JOIN documents d ON d.id = s.document_id
     JOIN users owner ON owner.id = d.owner_id
     WHERE s.share_token_hash = $1`,
    [tokenHash]
  );

  if (res.rowCount === 0 || res.rows[0].revoked_at !== null || res.rows[0].deleted_at !== null) {
    await appendAuditLog(db, {
      actorId: requester.id,
      actorEmail: requester.email,
      action: 'ACCESS_DENIED',
      documentId: res.rows[0]?.id ?? null,
      details: { reason: 'Invalid or revoked share link', mode: 'metadata' }
    });
    throw forbidden('Share link is invalid or has been revoked');
  }

  const row = res.rows[0];
  if (row.shared_user_id !== requester.id) {
    await appendAuditLog(db, {
      actorId: requester.id,
      actorEmail: requester.email,
      action: 'ACCESS_DENIED',
      documentId: row.id,
      details: { reason: 'User attempted to inspect another user’s share token', mode: 'metadata' }
    });
    throw forbidden('This share link was not issued to your account');
  }

  return {
    document: mapDocument(row),
    permission: row.permission,
    sharedAt: Number(row.shared_at)
  };
}
