import fs from 'node:fs';
import path from 'node:path';

export function loadDotEnv(cwd = process.cwd()) {
  const envPath = path.resolve(cwd, '.env');
  if (fs.existsSync(envPath) && typeof process.loadEnvFile === 'function') {
    process.loadEnvFile(envPath);
  }
}

export function getConfig() {
  loadDotEnv();
  return {
    port: Number(process.env.PORT || 3000),
    nodeEnv: process.env.NODE_ENV || 'development',
    databaseUrl: process.env.DATABASE_URL || '',
    sqlitePath: process.env.SQLITE_PATH || '',
    sessionTtlSeconds: Number(process.env.SESSION_TTL_SECONDS || 7 * 24 * 3600),
    maxUploadBytes: Number(process.env.MAX_UPLOAD_BYTES || 10 * 1024 * 1024),
    adminEmails: (process.env.ADMIN_EMAILS || '')
      .split(',')
      .map((s) => s.trim().toLowerCase())
      .filter(Boolean)
  };
}
