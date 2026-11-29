import { readdir, readFile } from 'node:fs/promises';
import { fileURLToPath } from 'node:url';
import path from 'node:path';
import pg from 'pg';
import { config } from '../config/env.js';

/**
 * Applies SQL migrations as the privileged (owner) role and ensures the
 * low-privilege application role exists with the password from DATABASE_URL.
 */
export async function migrate(log: (m: string) => void = console.log): Promise<void> {
  if (!config.DATABASE_ADMIN_URL) throw new Error('DATABASE_ADMIN_URL is required to run migrations');
  const appUrl = new URL(config.DATABASE_URL);
  const appRole = decodeURIComponent(appUrl.username);
  const appPassword = decodeURIComponent(appUrl.password);
  if (!appRole || !appPassword) throw new Error('DATABASE_URL must include the app role username and password');
  if (appRole === decodeURIComponent(new URL(config.DATABASE_ADMIN_URL).username)) {
    throw new Error('DATABASE_URL must use a different role from DATABASE_ADMIN_URL (least privilege)');
  }

  const client = new pg.Client({ connectionString: config.DATABASE_ADMIN_URL });
  await client.connect();
  try {
    const enc = await client.query(`SELECT pg_encoding_to_char(encoding) AS e FROM pg_database WHERE datname = current_database()`);
    if (enc.rows[0]?.e !== 'UTF8') {
      throw new Error(`database encoding is ${enc.rows[0]?.e}; recreate it with: CREATE DATABASE <name> ENCODING 'UTF8' TEMPLATE template0;`);
    }
    const roleIdent = client.escapeIdentifier(appRole);
    const exists = await client.query('SELECT 1 FROM pg_roles WHERE rolname = $1', [appRole]);
    const pw = client.escapeLiteral(appPassword);
    await client.query(exists.rowCount
      ? `ALTER ROLE ${roleIdent} WITH LOGIN PASSWORD ${pw} NOSUPERUSER NOCREATEDB NOCREATEROLE NOBYPASSRLS`
      : `CREATE ROLE ${roleIdent} WITH LOGIN PASSWORD ${pw} NOSUPERUSER NOCREATEDB NOCREATEROLE NOBYPASSRLS`);
    const dbName = client.escapeIdentifier(new URL(config.DATABASE_ADMIN_URL).pathname.slice(1));
    await client.query(`GRANT CONNECT ON DATABASE ${dbName} TO ${roleIdent}`);

    await client.query(`CREATE TABLE IF NOT EXISTS schema_migrations (
      name text PRIMARY KEY, applied_at timestamptz NOT NULL DEFAULT now())`);
    await client.query('REVOKE ALL ON schema_migrations FROM PUBLIC');

    const dir = path.join(path.dirname(fileURLToPath(import.meta.url)), 'migrations');
    const files = (await readdir(dir)).filter((f) => f.endsWith('.sql')).sort();
    const applied = new Set((await client.query('SELECT name FROM schema_migrations')).rows.map((r) => r.name));

    for (const file of files) {
      if (applied.has(file)) continue;
      const sqlText = (await readFile(path.join(dir, file), 'utf8')).replaceAll('{{APP_ROLE}}', roleIdent);
      await client.query('BEGIN');
      try {
        await client.query(sqlText);
        await client.query('INSERT INTO schema_migrations (name) VALUES ($1)', [file]);
        await client.query('COMMIT');
        log(`applied ${file}`);
      } catch (e) {
        await client.query('ROLLBACK');
        throw e;
      }
    }
    log('migrations up to date');
  } finally {
    await client.end();
  }
}

const isMain = process.argv[1] && fileURLToPath(import.meta.url) === path.resolve(process.argv[1]);
if (isMain) {
  migrate().then(() => process.exit(0)).catch((e) => {
    console.error('migration failed:', e.message);
    process.exit(1);
  });
}
