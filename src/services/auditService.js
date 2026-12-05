import crypto from 'node:crypto';
import { forbidden, notFound } from '../errors.js';

export function computeAuditEntryHash({
  prevHash,
  id,
  actorId,
  actorEmail,
  action,
  documentId,
  targetUserId,
  permission,
  details,
  createdAt
}) {
  const canonical = JSON.stringify([
    prevHash,
    id,
    actorId ?? null,
    actorEmail,
    action,
    documentId ?? null,
    targetUserId ?? null,
    permission ?? null,
    details ?? '{}',
    Number(createdAt)
  ]);
  return crypto.createHash('sha256').update(canonical).digest('hex');
}

function mapAuditRow(row) {
  let parsedDetails = {};
  try {
    parsedDetails = JSON.parse(row.details || '{}');
  } catch {
    parsedDetails = { raw: row.details };
  }

  return {
    seq: Number(row.seq),
    id: row.id,
    actorId: row.actor_id,
    actorEmail: row.actor_email,
    actorName: row.actor_name ?? undefined,
    action: row.action,
    documentId: row.document_id,
    documentTitle: row.document_title ?? undefined,
    targetUserId: row.target_user_id,
    targetEmail: row.target_email ?? undefined,
    permission: row.permission,
    details: parsedDetails,
    createdAt: Number(row.created_at),
    prevHash: row.prev_hash,
    entryHash: row.entry_hash
  };
}

/**
 * Append a tamper-evident, hash-chained entry to `audit_logs` inside an existing transaction.
 */
export async function appendAuditLogTx(
  tx,
  { actorId = null, actorEmail, action, documentId = null, targetUserId = null, permission = null, details = {}, createdAt = Date.now() }
) {
  if (tx.dialect === 'postgres') {
    // Prevent concurrent audit writers from reading the same prev_hash and forking the chain.
    await tx.exec('LOCK TABLE audit_logs IN EXCLUSIVE MODE');
  }

  const lastRes = await tx.query(`SELECT entry_hash FROM audit_logs ORDER BY seq DESC LIMIT 1`);
  const prevHash = lastRes.rowCount > 0 ? lastRes.rows[0].entry_hash : 'GENESIS';

  const id = crypto.randomUUID();
  const detailsJson = typeof details === 'string' ? details : JSON.stringify(details || {});
  const entryHash = computeAuditEntryHash({
    prevHash,
    id,
    actorId,
    actorEmail,
    action,
    documentId,
    targetUserId,
    permission,
    details: detailsJson,
    createdAt
  });

  const inserted = await tx.query(
    `INSERT INTO audit_logs (
       id, actor_id, actor_email, action, document_id, target_user_id, permission, details, created_at, prev_hash, entry_hash
     )
     VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11)
     RETURNING *`,
    [id, actorId, actorEmail, action, documentId, targetUserId, permission, detailsJson, createdAt, prevHash, entryHash]
  );

  return mapAuditRow(inserted.rows[0]);
}

export async function appendAuditLog(db, entry) {
  return db.withTransaction((tx) => appendAuditLogTx(tx, entry));
}

/**
 * Recompute and verify the entire SHA-256 hash chain across `audit_logs`.
 */
export async function verifyAuditChain(db) {
  const { rows } = await db.query(`SELECT * FROM audit_logs ORDER BY seq ASC`);
  let expectedPrevHash = 'GENESIS';

  for (const row of rows) {
    if (row.prev_hash !== expectedPrevHash) {
      return {
        valid: false,
        totalEntries: rows.length,
        brokenAtSeq: Number(row.seq),
        reason: 'prev_hash mismatch'
      };
    }
    const recomputed = computeAuditEntryHash({
      prevHash: row.prev_hash,
      id: row.id,
      actorId: row.actor_id,
      actorEmail: row.actor_email,
      action: row.action,
      documentId: row.document_id,
      targetUserId: row.target_user_id,
      permission: row.permission,
      details: row.details,
      createdAt: Number(row.created_at)
    });
    if (row.entry_hash !== recomputed) {
      return {
        valid: false,
        totalEntries: rows.length,
        brokenAtSeq: Number(row.seq),
        reason: 'entry_hash mismatch'
      };
    }
    expectedPrevHash = row.entry_hash;
  }

  return {
    valid: true,
    totalEntries: rows.length,
    headHash: expectedPrevHash
  };
}

/**
 * Read audit logs for a specific document. Only the document owner or an admin may read it.
 */
export async function getDocumentAuditLogs(db, { documentId, requester }) {
  const docRes = await db.query(`SELECT id, owner_id, title FROM documents WHERE id = $1`, [documentId]);
  if (docRes.rowCount === 0) {
    throw notFound('Document not found');
  }
  const doc = docRes.rows[0];
  if (doc.owner_id !== requester.id && requester.role !== 'admin') {
    await appendAuditLog(db, {
      actorId: requester.id,
      actorEmail: requester.email,
      action: 'ACCESS_DENIED',
      documentId,
      details: { reason: 'Non-owner attempted to read document audit trail' }
    });
    throw forbidden('Only the document owner or an admin can view this audit trail');
  }

  const { rows } = await db.query(
    `SELECT a.*,
            actor.name AS actor_name,
            d.title AS document_title,
            target.email AS target_email
     FROM audit_logs a
     LEFT JOIN users actor ON actor.id = a.actor_id
     LEFT JOIN documents d ON d.id = a.document_id
     LEFT JOIN users target ON target.id = a.target_user_id
     WHERE a.document_id = $1
     ORDER BY a.seq DESC`,
    [documentId]
  );

  const verification = await verifyAuditChain(db);
  return {
    entries: rows.map(mapAuditRow),
    verification
  };
}

/**
 * Read audit logs visible to the requester:
 * - Admin: full global log
 * - Regular user: logs for documents they own + their own auth events
 */
export async function listAuditLogsForUser(db, requester) {
  let rows;
  if (requester.role === 'admin') {
    const res = await db.query(
      `SELECT a.*,
              actor.name AS actor_name,
              d.title AS document_title,
              target.email AS target_email
       FROM audit_logs a
       LEFT JOIN users actor ON actor.id = a.actor_id
       LEFT JOIN documents d ON d.id = a.document_id
       LEFT JOIN users target ON target.id = a.target_user_id
       ORDER BY a.seq DESC
       LIMIT 250`
    );
    rows = res.rows;
  } else {
    const res = await db.query(
      `SELECT a.*,
              actor.name AS actor_name,
              d.title AS document_title,
              target.email AS target_email
       FROM audit_logs a
       LEFT JOIN users actor ON actor.id = a.actor_id
       LEFT JOIN documents d ON d.id = a.document_id
       LEFT JOIN users target ON target.id = a.target_user_id
       WHERE d.owner_id = $1
          OR (a.document_id IS NULL AND a.actor_id = $1)
       ORDER BY a.seq DESC
       LIMIT 250`,
      [requester.id]
    );
    rows = res.rows;
  }

  const verification = await verifyAuditChain(db);
  return {
    entries: rows.map(mapAuditRow),
    verification
  };
}
