import fs from 'node:fs';
import path from 'node:path';
import { DatabaseSync } from 'node:sqlite';
import pg from 'pg';
import { runMigrations } from './migrations/index.js';

const { Pool } = pg;

function normalizeParams(params = []) {
  return params.map((value) => (value === undefined ? null : value));
}

function toPlainRows(rows) {
  return rows.map((row) => ({ ...row }));
}

function toSqliteSql(sql) {
  return sql.replace(/\$(\d+)\b/g, '?$1');
}

function hasReturningOrSelect(sql) {
  const trimmed = sql.trim().toUpperCase();
  return trimmed.startsWith('SELECT') || trimmed.startsWith('WITH') || /\bRETURNING\b/i.test(trimmed);
}

export function isUniqueViolation(err) {
  if (!err) return false;
  if (err.code === '23505') return true;
  if (err.code === 'ERR_SQLITE_ERROR' && /UNIQUE constraint failed/i.test(err.message)) {
    return true;
  }
  return false;
}

export function createDb({ databaseUrl, sqlitePath } = {}) {
  if (databaseUrl) {
    return createPostgresAdapter(databaseUrl);
  }
  return createSqliteAdapter(sqlitePath || path.resolve(process.cwd(), 'data', 'trustvault.db'));
}

function createPostgresAdapter(databaseUrl) {
  const isLocal = /localhost|127\.0\.0\.1/.test(databaseUrl);
  const sslEnabled = process.env.DATABASE_SSL === 'true' || (!isLocal && process.env.DATABASE_SSL !== 'false');

  const pool = new Pool({
    connectionString: databaseUrl,
    ssl: sslEnabled ? { rejectUnauthorized: false } : false,
    max: Number(process.env.PG_POOL_MAX || 20)
  });

  const adapter = {
    dialect: 'postgres',
    async init() {
      await runMigrations(adapter);
    },
    async exec(sql) {
      await pool.query(sql);
    },
    async query(sql, params = []) {
      const res = await pool.query(sql, normalizeParams(params));
      return { rows: res.rows, rowCount: res.rowCount ?? res.rows.length };
    },
    async withTransaction(fn) {
      const client = await pool.connect();
      try {
        await client.query('BEGIN');
        const tx = {
          dialect: 'postgres',
          async exec(sql) {
            await client.query(sql);
          },
          async query(sql, params = []) {
            const res = await client.query(sql, normalizeParams(params));
            return { rows: res.rows, rowCount: res.rowCount ?? res.rows.length };
          }
        };
        const result = await fn(tx);
        await client.query('COMMIT');
        return result;
      } catch (err) {
        try {
          await client.query('ROLLBACK');
        } catch {
          // Ignore rollback failure.
        }
        throw err;
      } finally {
        client.release();
      }
    },
    async close() {
      await pool.end();
    }
  };

  return adapter;
}

function createSqliteAdapter(filePath) {
  if (filePath !== ':memory:') {
    fs.mkdirSync(path.dirname(filePath), { recursive: true });
  }

  const sqlite = new DatabaseSync(filePath);
  sqlite.exec('PRAGMA journal_mode = WAL;');
  sqlite.exec('PRAGMA busy_timeout = 5000;');
  sqlite.exec('PRAGMA foreign_keys = ON;');

  let txQueue = Promise.resolve();

  function execSqlite(sql, params = []) {
    const converted = toSqliteSql(sql);
    const cleanParams = normalizeParams(params);
    const stmt = sqlite.prepare(converted);
    if (hasReturningOrSelect(converted)) {
      const rows = toPlainRows(stmt.all(...cleanParams));
      return { rows, rowCount: rows.length };
    }
    const info = stmt.run(...cleanParams);
    return { rows: [], rowCount: Number(info.changes ?? 0) };
  }

  const adapter = {
    dialect: 'sqlite',
    async init() {
      await runMigrations(adapter);
    },
    async exec(sql) {
      sqlite.exec(sql);
    },
    async query(sql, params = []) {
      return execSqlite(sql, params);
    },
    withTransaction(fn) {
      const run = async () => {
        sqlite.exec('BEGIN IMMEDIATE;');
        try {
          const tx = {
            dialect: 'sqlite',
            async exec(sql) {
              sqlite.exec(sql);
            },
            async query(sql, params = []) {
              return execSqlite(sql, params);
            }
          };
          const result = await fn(tx);
          sqlite.exec('COMMIT;');
          return result;
        } catch (err) {
          try {
            sqlite.exec('ROLLBACK;');
          } catch {
            // Ignore rollback failure.
          }
          throw err;
        }
      };

      const next = txQueue.then(run, run);
      txQueue = next.catch(() => {});
      return next;
    },
    async close() {
      sqlite.close();
    }
  };

  return adapter;
}
