import { sql } from 'kysely';
import { db } from './db/client.js';

/** Delete expired short-lived rows. Safe to run any time, from any instance. */
export async function housekeeping(): Promise<void> {
  await db.deleteFrom('login_challenges').where('expires_at', '<', sql<Date>`now()`).execute();
  await db.deleteFrom('enrollment_sessions').where('expires_at', '<', sql<Date>`now()`).execute();
  await db.deleteFrom('rate_limits').where('window_start', '<', sql<Date>`now() - interval '1 day'`).execute();
}
