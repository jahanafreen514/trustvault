import * as m001 from './001_initial_schema.js';
import * as m002 from './002_contact_messages.js';

const MIGRATIONS = [m001, m002];

export async function runMigrations(db) {
  await db.exec(`
    CREATE TABLE IF NOT EXISTS schema_migrations (
      id TEXT PRIMARY KEY,
      applied_at BIGINT NOT NULL
    )
  `);

  const appliedRes = await db.query(`SELECT id FROM schema_migrations`);
  const applied = new Set(appliedRes.rows.map((r) => r.id));

  for (const migration of MIGRATIONS) {
    if (applied.has(migration.id)) continue;
    await db.withTransaction(async (tx) => {
      await migration.up(tx);
      await tx.query(
        `INSERT INTO schema_migrations (id, applied_at) VALUES ($1, $2)`,
        [migration.id, Date.now()]
      );
    });
  }
}
