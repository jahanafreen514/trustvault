import crypto from 'node:crypto';
import { generateSessionToken, hashPassword, hashSessionToken, verifyPassword } from '../auth.js';
import { isUniqueViolation } from '../db/index.js';
import { badRequest, conflict, unauthorized } from '../errors.js';
import { appendAuditLogTx } from './auditService.js';

function sanitizeUser(row) {
  return {
    id: row.id,
    name: row.name,
    email: row.email,
    role: row.role,
    createdAt: Number(row.created_at)
  };
}

async function createSessionTx(tx, userId, ttlSeconds) {
  const token = generateSessionToken();
  const tokenHash = hashSessionToken(token);
  const nowMs = Date.now();
  const sessionId = crypto.randomUUID();
  const expiresAt = nowMs + ttlSeconds * 1000;

  await tx.query(
    `INSERT INTO sessions (id, token_hash, user_id, expires_at, created_at)
     VALUES ($1, $2, $3, $4, $5)`,
    [sessionId, tokenHash, userId, expiresAt, nowMs]
  );

  return { sessionId, token, expiresAt };
}

export async function signup(db, { name, email, password, sessionTtlSeconds = 7 * 24 * 3600, adminEmails = [] }) {
  const cleanName = typeof name === 'string' ? name.trim() : '';
  const cleanEmail = typeof email === 'string' ? email.trim().toLowerCase() : '';
  const rawPassword = typeof password === 'string' ? password : '';

  if (!cleanName || cleanName.length > 80) {
    throw badRequest('Name is required (1-80 characters)');
  }
  if (!cleanEmail || !/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(cleanEmail)) {
    throw badRequest('A valid email address is required');
  }
  if (rawPassword.length < 6 || rawPassword.length > 128) {
    throw badRequest('Password must be between 6 and 128 characters');
  }

  // Never trust a client-supplied role; admin role comes strictly from server config.
  const role = adminEmails.includes(cleanEmail) ? 'admin' : 'user';
  const userId = crypto.randomUUID();
  const passwordHash = hashPassword(rawPassword);
  const nowMs = Date.now();

  try {
    return await db.withTransaction(async (tx) => {
      const userRes = await tx.query(
        `INSERT INTO users (id, name, email, role, password_hash, created_at)
         VALUES ($1, $2, $3, $4, $5, $6)
         RETURNING id, name, email, role, created_at`,
        [userId, cleanName, cleanEmail, role, passwordHash, nowMs]
      );
      const user = sanitizeUser(userRes.rows[0]);
      const session = await createSessionTx(tx, user.id, sessionTtlSeconds);

      await appendAuditLogTx(tx, {
        actorId: user.id,
        actorEmail: user.email,
        action: 'SIGNUP',
        details: { role: user.role },
        createdAt: nowMs
      });

      return { user, token: session.token, expiresAt: session.expiresAt };
    });
  } catch (err) {
    if (isUniqueViolation(err)) {
      throw conflict('An account with this email already exists', 'EMAIL_EXISTS');
    }
    throw err;
  }
}

export async function login(db, { email, password, sessionTtlSeconds = 7 * 24 * 3600 }) {
  const cleanEmail = typeof email === 'string' ? email.trim().toLowerCase() : '';
  const rawPassword = typeof password === 'string' ? password : '';

  if (!cleanEmail || !rawPassword) {
    throw badRequest('Email and password are required');
  }

  const { rows } = await db.query(`SELECT * FROM users WHERE email = $1`, [cleanEmail]);
  if (rows.length === 0 || !verifyPassword(rawPassword, rows[0].password_hash)) {
    throw unauthorized('Invalid email or password');
  }

  const user = sanitizeUser(rows[0]);
  const nowMs = Date.now();

  return db.withTransaction(async (tx) => {
    const session = await createSessionTx(tx, user.id, sessionTtlSeconds);
    await appendAuditLogTx(tx, {
      actorId: user.id,
      actorEmail: user.email,
      action: 'LOGIN',
      createdAt: nowMs
    });
    return { user, token: session.token, expiresAt: session.expiresAt };
  });
}

export async function logout(db, { sessionId, user }) {
  const nowMs = Date.now();
  await db.withTransaction(async (tx) => {
    await tx.query(`UPDATE sessions SET revoked_at = $1 WHERE id = $2 AND revoked_at IS NULL`, [nowMs, sessionId]);
    await appendAuditLogTx(tx, {
      actorId: user.id,
      actorEmail: user.email,
      action: 'LOGOUT',
      createdAt: nowMs
    });
  });
}

export async function listUserSessions(db, { userId, currentSessionId }) {
  const nowMs = Date.now();
  const { rows } = await db.query(
    `SELECT id, created_at, expires_at
     FROM sessions
     WHERE user_id = $1 AND revoked_at IS NULL AND expires_at > $2
     ORDER BY created_at DESC`,
    [userId, nowMs]
  );

  return rows.map((row) => ({
    id: row.id,
    createdAt: Number(row.created_at),
    expiresAt: Number(row.expires_at),
    isCurrent: row.id === currentSessionId
  }));
}

export async function revokeOtherSessions(db, { userId, currentSessionId, user }) {
  const nowMs = Date.now();
  return db.withTransaction(async (tx) => {
    const res = await tx.query(
      `UPDATE sessions
       SET revoked_at = $1
       WHERE user_id = $2 AND id <> $3 AND revoked_at IS NULL`,
      [nowMs, userId, currentSessionId]
    );
    await appendAuditLogTx(tx, {
      actorId: user.id,
      actorEmail: user.email,
      action: 'LOGOUT',
      details: { scope: 'other_sessions', revokedCount: res.rowCount },
      createdAt: nowMs
    });
    return { revokedCount: res.rowCount };
  });
}
