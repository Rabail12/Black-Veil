/**
 * Zero-install development database: downloads nothing beyond the npm package,
 * runs a real PostgreSQL 17 locally on port 5433, data persisted in ../.devdb.
 * Keep this terminal open while developing. Not for production.
 */
import EmbeddedPostgres from 'embedded-postgres';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { existsSync } from 'node:fs';

const adminUrl = process.env.DATABASE_ADMIN_URL;
if (!adminUrl) throw new Error('DATABASE_ADMIN_URL missing from .env');
const u = new URL(adminUrl);
const dataDir = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '../../.devdb');
const fresh = !existsSync(path.join(dataDir, 'PG_VERSION'));

const pg = new EmbeddedPostgres({
  databaseDir: dataDir,
  user: decodeURIComponent(u.username),
  password: decodeURIComponent(u.password),
  port: Number(u.port || 5432),
  persistent: true,
  initdbFlags: ['--encoding=UTF8', '--locale=C'],
});

if (fresh) await pg.initialise();
await pg.start();
const dbName = u.pathname.slice(1);
if (fresh) await pg.createDatabase(dbName);
console.log(`Dev PostgreSQL running on port ${u.port}, database "${dbName}". Press Ctrl+C to stop.`);

const stop = async () => { await pg.stop(); process.exit(0); };
process.on('SIGINT', stop);
process.on('SIGTERM', stop);
