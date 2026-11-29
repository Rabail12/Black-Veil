import { sql } from 'kysely';
import { config } from '../config/env.js';
import { db } from '../db/client.js';
import { hmac } from '../crypto/tokens.js';

/**
 * Rule-based suspicious-login scoring, evaluated after all three factors succeed.
 *   >= 30 → MEDIUM alert + email to the user
 *   >= 60 → HIGH alert for the Security Admin
 * Hard signals (TOTP replay, passkey counter regression) are handled where they're detected.
 */

export interface RiskResult { score: number; reasons: string[]; deviceHash: Buffer }

/** Coarse browser+OS family: stable across version updates, distinct across devices. */
export function deviceFamily(userAgent: string | undefined): string {
  const ua = userAgent ?? '';
  const browser = /Edg\//.test(ua) ? 'Edge' : /Firefox\//.test(ua) ? 'Firefox' : /Chrome\//.test(ua) ? 'Chrome'
    : /Safari\//.test(ua) ? 'Safari' : 'Other';
  const os = /Windows/.test(ua) ? 'Windows' : /Android/.test(ua) ? 'Android' : /iPhone|iPad/.test(ua) ? 'iOS'
    : /Mac OS X/.test(ua) ? 'macOS' : /Linux/.test(ua) ? 'Linux' : 'Other';
  return `${browser}/${os}`;
}

export async function assessLogin(input: {
  userId: string; ip: string; userAgent: string | undefined; credentialId: string | null;
}): Promise<RiskResult> {
  const reasons: string[] = [];
  let score = 0;
  const deviceHash = hmac(`${deviceFamily(input.userAgent)}|${input.credentialId ?? 'recovery'}`);

  const prior = await db.selectFrom('login_events').select('id')
    .where('user_id', '=', input.userId).where('stage', '=', 'COMPLETE').where('outcome', '=', 'SUCCESS')
    .limit(1).executeTakeFirst();

  if (prior) {
    const known = await db.selectFrom('known_devices').select('user_id')
      .where('user_id', '=', input.userId).where('device_hash', '=', deviceHash).executeTakeFirst();
    if (!known) { score += 30; reasons.push('NEW_DEVICE'); }

    const sameNetwork = await sql<{ x: number }>`
      SELECT 1 AS x FROM login_events
      WHERE user_id = ${input.userId} AND stage = 'COMPLETE' AND outcome = 'SUCCESS'
        AND network(set_masklen(ip, CASE WHEN family(ip) = 4 THEN 24 ELSE 48 END))
          = network(set_masklen(${input.ip}::inet, CASE WHEN family(${input.ip}::inet) = 4 THEN 24 ELSE 48 END))
      LIMIT 1`.execute(db);
    if (sameNetwork.rows.length === 0) { score += 20; reasons.push('NEW_NETWORK'); }
  } else {
    reasons.push('FIRST_LOGIN');
  }

  const failures = await db.selectFrom('login_events')
    .select((eb) => eb.fn.countAll<string>().as('n'))
    .where('user_id', '=', input.userId).where('outcome', '=', 'FAIL')
    .where('created_at', '>', sql<Date>`now() - interval '15 minutes'`)
    .executeTakeFirstOrThrow();
  if (Number(failures.n) >= 3) { score += 20; reasons.push('RECENT_FAILURES'); }

  const hour = new Date().getHours();
  if (hour < config.WORK_HOURS_START || hour >= config.WORK_HOURS_END) { score += 10; reasons.push('OUTSIDE_WORK_HOURS'); }

  if (input.credentialId === null) { score += 20; reasons.push('RECOVERY_CODE_USED'); }

  return { score, reasons, deviceHash };
}

export async function rememberDevice(userId: string, deviceHash: Buffer): Promise<void> {
  await db.insertInto('known_devices').values({ user_id: userId, device_hash: deviceHash })
    .onConflict((oc) => oc.columns(['user_id', 'device_hash']).doUpdateSet({ last_seen_at: new Date() }))
    .execute();
}
