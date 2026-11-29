import type { Request, Response } from 'express';
import { sql } from 'kysely';
import { config } from '../../config/env.js';
import { db, type Tx } from '../../db/client.js';
import { randomToken, sha256 } from '../../crypto/tokens.js';
import { setCookie } from '../../lib/cookies.js';

/** Create a brand-new session (fresh token → no session fixation) and set its cookie. */
export async function createSession(req: Request, res: Response, userId: string): Promise<{ csrfToken: string; expiresAt: Date }> {
  const token = randomToken();
  const csrfToken = randomToken(24);
  const row = await db.insertInto('sessions').values({
    token_hash: sha256(token),
    user_id: userId,
    csrf_token: csrfToken,
    ip: req.ip ?? '0.0.0.0',
    user_agent: req.get('user-agent')?.slice(0, 512) ?? null,
    idle_expires_at: sql<Date>`now() + make_interval(mins => ${config.SESSION_IDLE_MINUTES}::int)` as unknown as Date,
    abs_expires_at: sql<Date>`now() + make_interval(hours => ${config.SESSION_ABSOLUTE_HOURS}::int)` as unknown as Date,
  }).returning(['abs_expires_at']).executeTakeFirstOrThrow();
  setCookie(res, config.cookies.session, token, config.SESSION_ABSOLUTE_HOURS * 3600_000);
  return { csrfToken, expiresAt: row.abs_expires_at };
}

/** Revoke every live session of a user. Pass a transaction to make it atomic with a status change. */
export async function revokeAllSessions(userId: string, reason: string, trx: Tx | typeof db = db, exceptSessionId?: string) {
  let q = trx.updateTable('sessions')
    .set({ revoked_at: new Date(), revoked_reason: reason })
    .where('user_id', '=', userId).where('revoked_at', 'is', null);
  if (exceptSessionId) q = q.where('id', '!=', exceptSessionId);
  const r = await q.executeTakeFirst();
  // Also kill any half-finished logins and enrollments.
  await trx.deleteFrom('login_challenges').where('user_id', '=', userId).execute();
  return Number(r.numUpdatedRows);
}
