import { db, type Tx } from '../../db/client.js';
import { hmac, normalizeRecoveryCode, recoveryCode } from '../../crypto/tokens.js';

/**
 * One-time recovery codes (10 per user). Stored as HMAC-SHA256 under a server key:
 * the codes carry ~50 bits of entropy, so a keyed hash makes a DB leak useless
 * while still allowing a constant-time single-row lookup.
 */
export async function issueRecoveryCodes(userId: string, trx: Tx | typeof db = db): Promise<string[]> {
  const codes = Array.from({ length: 10 }, recoveryCode);
  await trx.deleteFrom('recovery_codes').where('user_id', '=', userId).execute();
  await trx.insertInto('recovery_codes')
    .values(codes.map((c) => ({ user_id: userId, code_hash: hmac(normalizeRecoveryCode(c)) })))
    .execute();
  return codes;
}

/** Atomically consume a code (the WHERE used_at IS NULL makes double-spend impossible). */
export async function consumeRecoveryCode(userId: string, code: string): Promise<boolean> {
  const r = await db.updateTable('recovery_codes').set({ used_at: new Date() })
    .where('user_id', '=', userId)
    .where('code_hash', '=', hmac(normalizeRecoveryCode(code)))
    .where('used_at', 'is', null)
    .executeTakeFirst();
  return Number(r.numUpdatedRows) === 1;
}

export async function remainingRecoveryCodes(userId: string): Promise<number> {
  const r = await db.selectFrom('recovery_codes').select((eb) => eb.fn.countAll<string>().as('n'))
    .where('user_id', '=', userId).where('used_at', 'is', null).executeTakeFirstOrThrow();
  return Number(r.n);
}
