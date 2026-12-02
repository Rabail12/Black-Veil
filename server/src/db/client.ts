import pg from 'pg';
import { Kysely, PostgresDialect, sql, type Transaction } from 'kysely';
import { config } from '../config/env.js';
import type { DB, Role } from './types.js';

/**
 * All queries go through Kysely, which always sends values as bind parameters.
 * String-concatenated SQL is never used, which rules out SQL injection.
 * The connection uses the low-privilege app role (no DDL, no BYPASSRLS, not table owner).
 */
// Serverless (Vercel) runs many small instances: keep each one's pool tiny.
export const pool = new pg.Pool({ connectionString: config.DATABASE_URL, max: process.env.VERCEL ? 3 : 10 });

// An idle connection dropping (e.g. the database restarting) must not crash the API.
// The pool discards the broken client and opens a new one on the next query.
pool.on('error', (err) => {
  // eslint-disable-next-line no-console
  console.error('database connection lost (will reconnect on next request):', err.message);
});

export const db = new Kysely<DB>({ dialect: new PostgresDialect({ pool }) });

export type Tx = Transaction<DB>;

/**
 * Run fn inside a transaction whose Row-Level Security context is the caller.
 * set_config(..., true) is transaction-local, so the context can never leak to
 * another request that later reuses the same pooled connection.
 */
export function withRls<T>(actor: { userId: string; role: Role }, fn: (trx: Tx) => Promise<T>): Promise<T> {
  return db.transaction().execute(async (trx) => {
    await sql`SELECT set_config('app.user_id', ${actor.userId}, true), set_config('app.role', ${actor.role}, true)`
      .execute(trx);
    return fn(trx);
  });
}

export const nowPlus = (interval: string) => sql<Date>`now() + ${interval}::interval`;
