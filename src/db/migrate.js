import { getConfig } from '../config.js';
import { createDb } from './index.js';

async function main() {
  const cfg = getConfig();
  const db = createDb({
    databaseUrl: cfg.databaseUrl || undefined,
    sqlitePath: cfg.sqlitePath || undefined
  });
  await db.init();
  console.log(`[trustvault] Migrations complete (dialect=${db.dialect})`);
  await db.close();
}

main().catch((err) => {
  console.error('[trustvault] Migration failed:', err);
  process.exit(1);
});
