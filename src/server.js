import { createApp } from './app.js';
import { getConfig } from './config.js';
import { createDb } from './db/index.js';

async function main() {
  const config = getConfig();
  const db = createDb({
    databaseUrl: config.databaseUrl || undefined,
    sqlitePath: config.sqlitePath || undefined
  });

  await db.init();
  const app = createApp({ db, config });

  const server = app.listen(config.port, () => {
    console.log(`[trustvault] Listening on http://localhost:${config.port} (db=${db.dialect})`);
  });

  const shutdown = async () => {
    app.locals.realtime?.closeAll();
    server.close(async () => {
      await db.close();
      process.exit(0);
    });
  };

  process.on('SIGINT', shutdown);
  process.on('SIGTERM', shutdown);
}

main().catch((err) => {
  console.error('[trustvault] Fatal startup error:', err);
  process.exit(1);
});
