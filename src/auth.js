import crypto from 'node:crypto';
import { unauthorized } from '../errors.js';

export const SESSION_COOKIE_NAME = 'trustvault_session';

const SCRYPT_N = 16384;
const SCRYPT_R = 8;
const SCRYPT_P = 1;
const KEY_LEN = 64;

export function hashPassword(password) {
  const salt = crypto.randomBytes(16).toString('hex');
  const derived = crypto.scryptSync(password, salt, KEY_LEN, {
    N: SCRYPT_N,
    r: SCRYPT_R,
    p: SCRYPT_P
  });
  return `${salt}:${derived.toString('hex')}`;
}

export function verifyPassword(password, storedHash) {
  if (!storedHash || !storedHash.includes(':')) return false;
  const [salt, expectedHex] = storedHash.split(':');
  const expected = Buffer.from(expectedHex, 'hex');
  const actual = crypto.scryptSync(password, salt, KEY_LEN, {
    N: SCRYPT_N,
    r: SCRYPT_R,
    p: SCRYPT_P
  });
  if (expected.length !== actual.length) return false;
  return crypto.timingSafeEqual(expected, actual);
}

export function generateSessionToken() {
  return crypto.randomBytes(32).toString('base64url');
}

export function hashSessionToken(token) {
  return crypto.createHash('sha256').update(token).digest('hex');
}

export function extractSessionToken(req) {
  const authHeader = req.get('authorization');
  if (authHeader && authHeader.toLowerCase().startsWith('bearer ')) {
    return authHeader.slice(7).trim();
  }
  if (req.cookies && req.cookies[SESSION_COOKIE_NAME]) {
    return req.cookies[SESSION_COOKIE_NAME];
  }
  return null;
}

/**
 * Server-side session verification middleware.
 * Checks the hashed token against the `sessions` table on every request.
 */
export function requireAuth(db) {
  return async (req, _res, next) => {
    try {
      const token = extractSessionToken(req);
      if (!token) {
        return next(unauthorized('Please log in to continue'));
      }

      const tokenHash = hashSessionToken(token);
      const { rows } = await db.query(
        `SELECT s.id AS session_id,
                s.expires_at,
                s.revoked_at,
                u.id AS user_id,
                u.name,
                u.email,
                u.role
         FROM sessions s
         JOIN users u ON u.id = s.user_id
         WHERE s.token_hash = $1`,
        [tokenHash]
      );

      if (rows.length === 0) {
        return next(unauthorized('Invalid or expired session'));
      }

      const row = rows[0];
      if (row.revoked_at !== null || Number(row.expires_at) <= Date.now()) {
        return next(unauthorized('Session has expired or been logged out'));
      }

      req.sessionId = row.session_id;
      req.user = {
        id: row.user_id,
        name: row.name,
        email: row.email,
        role: row.role
      };
      return next();
    } catch (err) {
      return next(err);
    }
  };
}
