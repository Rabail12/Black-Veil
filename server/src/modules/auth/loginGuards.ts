import type { Request } from 'express';
import { sql } from 'kysely';
import { db } from '../../db/client.js';

import { raiseAlert } from '../audit/audit.js';

export const MAX_FAILED_BEFORE_LOCK = 5;

export async function recordLoginEvent(req: Request, e: {
  userId: string | null; identifierHash?: Buffer | null; stage: string; outcome: string;
  riskScore?: number; riskReasons?: string[];
}): Promise<void> {
  await db.insertInto('login_events').values({
    user_id: e.userId,
    identifier_hash: e.identifierHash ?? null,
    stage: e.stage,
    outcome: e.outcome,
    ip: req.ip ?? '0.0.0.0',
    user_agent: req.get('user-agent')?.slice(0, 512) ?? null,
    risk_score: e.riskScore ?? null,
    risk_reasons: e.riskReasons ?? null,
  }).execute();
}

/** Lock state is evaluated by the DATABASE clock — the same clock that set locked_until. */
export const lockedNow = sql<boolean>`coalesce(locked_until > now(), false)`.as('is_locked');
export const isLocked = (u: { is_locked: boolean }) => u.is_locked;

/**
 * Any failed factor (password, TOTP or passkey) counts toward a temporary,
 * exponentially growing lock: 5 failures → 1 min, then 2, 4, … capped at 60 min.
 * Temporary rather than permanent so attackers can't permanently lock out staff.
 */
export async function registerFailure(userId: string): Promise<void> {
  const row = await db.updateTable('users')
    .set({
      failed_login_count: sql<number>`failed_login_count + 1`,
      locked_until: sql<Date>`CASE WHEN failed_login_count + 1 >= ${MAX_FAILED_BEFORE_LOCK}
        THEN now() + make_interval(mins => LEAST(60, power(2, failed_login_count + 1 - ${MAX_FAILED_BEFORE_LOCK})::int))
        ELSE locked_until END`,
    })
    .where('id', '=', userId)
    .returning(['failed_login_count'])
    .executeTakeFirst();
  const n = row?.failed_login_count ?? 0;
  if (n === MAX_FAILED_BEFORE_LOCK) await raiseAlert(userId, 'BRUTE_FORCE_LOCKOUT', 'MEDIUM', { failures: n });
  if (n === MAX_FAILED_BEFORE_LOCK * 2) await raiseAlert(userId, 'BRUTE_FORCE_LOCKOUT', 'HIGH', { failures: n });
}

export async function resetFailures(userId: string): Promise<void> {
  await db.updateTable('users').set({ failed_login_count: 0, locked_until: null }).where('id', '=', userId).execute();
}

/** Detect password spraying: one IP failing against many different identifiers. */
export async function checkSpraying(req: Request): Promise<void> {
  const r = await sql<{ n: string }>`
    SELECT count(DISTINCT identifier_hash)::text AS n FROM login_events
    WHERE ip = ${req.ip ?? '0.0.0.0'}::inet AND stage = 'PASSWORD' AND outcome = 'FAIL'
      AND created_at > now() - interval '10 minutes'`.execute(db);
  if (Number(r.rows[0]?.n ?? 0) === 10) {
    await raiseAlert(null, 'PASSWORD_SPRAYING', 'HIGH', { ip: req.ip });
  }
}
