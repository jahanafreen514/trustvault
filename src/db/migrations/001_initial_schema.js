export const id = '001_initial_schema';

export async function up(tx) {
  const isPg = tx.dialect === 'postgres';
  const blobType = isPg ? 'BYTEA' : 'BLOB';
  const seqCol = isPg ? 'BIGSERIAL PRIMARY KEY' : 'INTEGER PRIMARY KEY AUTOINCREMENT';

  const statements = [
    `CREATE TABLE IF NOT EXISTS users (
      id TEXT PRIMARY KEY,
      name TEXT NOT NULL,
      email TEXT NOT NULL UNIQUE,
      role TEXT NOT NULL DEFAULT 'user' CHECK (role IN ('user', 'admin')),
      password_hash TEXT NOT NULL,
      created_at BIGINT NOT NULL
    )`,
    `CREATE TABLE IF NOT EXISTS sessions (
      id TEXT PRIMARY KEY,
      token_hash TEXT NOT NULL UNIQUE,
      user_id TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
      expires_at BIGINT NOT NULL,
      revoked_at BIGINT,
      created_at BIGINT NOT NULL
    )`,
    `CREATE INDEX IF NOT EXISTS idx_sessions_user ON sessions (user_id)`,
    `CREATE TABLE IF NOT EXISTS documents (
      id TEXT PRIMARY KEY,
      owner_id TEXT NOT NULL REFERENCES users(id),
      title TEXT NOT NULL,
      original_filename TEXT NOT NULL,
      mime_type TEXT NOT NULL,
      size_bytes INTEGER NOT NULL CHECK (size_bytes >= 0),
      sha256 TEXT NOT NULL,
      created_at BIGINT NOT NULL,
      deleted_at BIGINT
    )`,
    `CREATE INDEX IF NOT EXISTS idx_documents_owner ON documents (owner_id, created_at DESC)`,
    `CREATE TABLE IF NOT EXISTS document_blobs (
      document_id TEXT PRIMARY KEY REFERENCES documents(id) ON DELETE CASCADE,
      content ${blobType} NOT NULL
    )`,
    `CREATE TABLE IF NOT EXISTS document_shares (
      id TEXT PRIMARY KEY,
      document_id TEXT NOT NULL REFERENCES documents(id),
      user_id TEXT NOT NULL REFERENCES users(id),
      granted_by TEXT NOT NULL REFERENCES users(id),
      permission TEXT NOT NULL CHECK (permission IN ('view', 'download')),
      share_token_hash TEXT UNIQUE,
      created_at BIGINT NOT NULL,
      updated_at BIGINT NOT NULL,
      revoked_at BIGINT,
      revoked_by TEXT REFERENCES users(id),
      UNIQUE (document_id, user_id)
    )`,
    `CREATE INDEX IF NOT EXISTS idx_shares_user_active ON document_shares (user_id, revoked_at)`,
    `CREATE INDEX IF NOT EXISTS idx_shares_doc_active ON document_shares (document_id, revoked_at)`,
    `CREATE TABLE IF NOT EXISTS audit_logs (
      seq ${seqCol},
      id TEXT NOT NULL UNIQUE,
      actor_id TEXT REFERENCES users(id),
      actor_email TEXT NOT NULL,
      action TEXT NOT NULL CHECK (action IN ('SIGNUP', 'LOGIN', 'LOGOUT', 'UPLOAD', 'SHARE', 'REVOKE', 'VIEW', 'DOWNLOAD', 'DELETE', 'ACCESS_DENIED')),
      document_id TEXT REFERENCES documents(id),
      target_user_id TEXT REFERENCES users(id),
      permission TEXT,
      details TEXT NOT NULL DEFAULT '{}',
      created_at BIGINT NOT NULL,
      prev_hash TEXT NOT NULL,
      entry_hash TEXT NOT NULL
    )`,
    `CREATE INDEX IF NOT EXISTS idx_audit_doc_seq ON audit_logs (document_id, seq DESC)`,
    `CREATE INDEX IF NOT EXISTS idx_audit_actor_seq ON audit_logs (actor_id, seq DESC)`
  ];

  for (const sql of statements) {
    await tx.exec(sql);
  }

  // Enforce append-only immutability on audit_logs at the database trigger level.
  if (isPg) {
    await tx.exec(`
      CREATE OR REPLACE FUNCTION prevent_audit_log_mutation()
      RETURNS TRIGGER AS $$
      BEGIN
        RAISE EXCEPTION 'audit_logs is append-only and cannot be updated or deleted';
      END;
      $$ LANGUAGE plpgsql;

      DROP TRIGGER IF EXISTS trg_audit_no_update_delete ON audit_logs;
      CREATE TRIGGER trg_audit_no_update_delete
      BEFORE UPDATE OR DELETE ON audit_logs
      FOR EACH ROW EXECUTE FUNCTION prevent_audit_log_mutation();
    `);
  } else {
    await tx.exec(`
      CREATE TRIGGER IF NOT EXISTS trg_audit_no_update
      BEFORE UPDATE ON audit_logs
      BEGIN
        SELECT RAISE(ABORT, 'audit_logs is append-only and cannot be updated');
      END;
    `);
    await tx.exec(`
      CREATE TRIGGER IF NOT EXISTS trg_audit_no_delete
      BEFORE DELETE ON audit_logs
      BEGIN
        SELECT RAISE(ABORT, 'audit_logs is append-only and cannot be deleted');
      END;
    `);
  }
}
