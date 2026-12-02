import { sql } from 'kysely';
import { createApp } from './app.js';
import { config } from './config/env.js';
import { db } from './db/client.js';
import { housekeeping } from './housekeeping.js';
import { logger } from './lib/logger.js';

async function main() {
  await sql`SELECT 1`.execute(db); // fail fast if the DB is unreachable
  const app = createApp();
  const server = app.listen(config.PORT, () => {
    logger.info(`BLACK VEIL API listening on http://localhost:${config.PORT} (origin ${config.APP_ORIGIN})`);
  });
  const timer = setInterval(() => housekeeping().catch((err) => logger.error({ err }, 'housekeeping failed')), 10 * 60_000);

  const shutdown = () => {
    clearInterval(timer);
    server.close(() => db.destroy().then(() => process.exit(0)));
  };
  process.on('SIGINT', shutdown);
  process.on('SIGTERM', shutdown);
}

main().catch((err) => {
  logger.fatal({ err }, 'failed to start');
  process.exit(1);
});
