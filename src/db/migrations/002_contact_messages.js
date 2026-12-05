export const id = '002_contact_messages';

export async function up(tx) {
  await tx.exec(`
    CREATE TABLE IF NOT EXISTS contact_messages (
      id TEXT PRIMARY KEY,
      name TEXT NOT NULL,
      email TEXT NOT NULL,
      subject TEXT NOT NULL,
      message TEXT NOT NULL,
      user_id TEXT REFERENCES users(id),
      created_at BIGINT NOT NULL
    )
  `);

  await tx.exec(
    `CREATE INDEX IF NOT EXISTS idx_contact_created ON contact_messages (created_at DESC)`
  );
}
