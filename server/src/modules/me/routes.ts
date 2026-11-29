import { Router } from 'express';
import { sql } from 'kysely';
import { z } from 'zod';
import { db } from '../../db/client.js';
import { aad, decrypt } from '../../crypto/encryption.js';
import { hashPassword, verifyPassword } from '../../crypto/password.js';
import { assertPasswordAcceptable } from '../../crypto/passwordPolicy.js';
import { AppError, badRequest, notFound, parse, parseId } from '../../lib/errors.js';
import { sendMailInBackground } from '../../lib/mailer.js';
import { requireRecentReauth } from '../../middleware/session.js';
import { audit } from '../audit/audit.js';
import { issueRecoveryCodes, remainingRecoveryCodes } from '../auth/recoveryCodes.js';
import { revokeAllSessions } from '../auth/sessions.js';
import {
  authenticationOptions, registrationOptions, verifyAndStoreRegistration, verifyAssertion, webauthnResponseSchema,
} from '../auth/webauthn.js';

/** Self-service for any authenticated role. Every query is scoped to req.auth.userId. */
export const meRouter = Router();

/** Read and clear the session's pending WebAuthn challenge (single use, compare-and-clear). */
async function takeSessionChallenge(sessionId: string): Promise<string | null> {
  const s = await db.selectFrom('sessions').select('webauthn_challenge').where('id', '=', sessionId).executeTakeFirst();
  if (!s?.webauthn_challenge) return null;
  const r = await db.updateTable('sessions').set({ webauthn_challenge: null })
    .where('id', '=', sessionId).where('webauthn_challenge', '=', s.webauthn_challenge).executeTakeFirst();
  return Number(r.numUpdatedRows) === 1 ? s.webauthn_challenge : null;
}

meRouter.get('/', async (req, res) => {
  const u = await db.selectFrom('users')
    .select(['id', 'employee_code', 'email', 'full_name_enc', 'role', 'status', 'password_changed_at', 'created_at'])
    .where('id', '=', req.auth!.userId).executeTakeFirstOrThrow();
  res.json({
    id: u.id, employeeCode: u.employee_code, email: u.email, role: u.role, status: u.status,
    fullName: decrypt(u.full_name_enc, aad('users', 'full_name', u.id)),
    passwordChangedAt: u.password_changed_at, createdAt: u.created_at,
    recoveryCodesRemaining: await remainingRecoveryCodes(u.id),
  });
});

// ───── Step-up re-authentication (passkey) for sensitive actions ─────

meRouter.post('/reauth/options', async (req, res) => {
  const options = await authenticationOptions(req.auth!.userId);
  await db.updateTable('sessions').set({ webauthn_challenge: options.challenge }).where('id', '=', req.auth!.sessionId).execute();
  res.json({ options });
});

meRouter.post('/reauth/verify', async (req, res) => {
  const { response } = parse(z.object({ response: webauthnResponseSchema }).strict(), req.body);
  const challenge = await takeSessionChallenge(req.auth!.sessionId);
  if (!challenge) throw badRequest('Request re-authentication options first.');
  const result = await verifyAssertion(req.auth!.userId, challenge, response);
  if (!result.ok) {
    await audit(req, { action: 'REAUTH_FAILED', outcome: 'DENIED' });
    throw new AppError(401, 'REAUTH_FAILED', 'Passkey verification failed.');
  }
  await db.updateTable('sessions').set({ reauth_at: new Date() }).where('id', '=', req.auth!.sessionId).execute();
  res.json({ ok: true, validForSeconds: 300 });
});

// ───── Password ─────

meRouter.post('/password', requireRecentReauth, async (req, res) => {
  const { currentPassword, newPassword } = parse(z.object({
    currentPassword: z.string().min(1).max(128), newPassword: z.string().min(1).max(128),
  }).strict(), req.body);
  const u = await db.selectFrom('users').select(['password_hash', 'email', 'employee_code'])
    .where('id', '=', req.auth!.userId).executeTakeFirstOrThrow();
  if (!(await verifyPassword(u.password_hash, currentPassword))) {
    await audit(req, { action: 'PASSWORD_CHANGE_FAILED', outcome: 'DENIED' });
    throw badRequest('Current password is incorrect.');
  }
  if (currentPassword === newPassword) throw badRequest('New password must differ from the current one.');
  assertPasswordAcceptable(newPassword, [u.email, u.employee_code]);
  await db.updateTable('users').set({ password_hash: await hashPassword(newPassword), password_changed_at: new Date(), updated_at: new Date() })
    .where('id', '=', req.auth!.userId).execute();
  const revoked = await revokeAllSessions(req.auth!.userId, 'PASSWORD_CHANGED', db, req.auth!.sessionId);
  await audit(req, { action: 'PASSWORD_CHANGED', metadata: { otherSessionsRevoked: revoked } });
  sendMailInBackground({ to: u.email, subject: 'BLACK VEIL: password changed',
    text: 'Your password was changed and your other sessions were signed out. If this wasn\'t you, contact Security.' });
  res.json({ ok: true, otherSessionsRevoked: revoked });
});

// ───── Passkeys ─────

meRouter.get('/passkeys', async (req, res) => {
  const rows = await db.selectFrom('webauthn_credentials')
    .select(['id', 'nickname', 'created_at', 'last_used_at', 'backed_up', 'transports'])
    .where('user_id', '=', req.auth!.userId).orderBy('created_at').execute();
  res.json(rows.map((r) => ({ id: r.id, nickname: r.nickname, createdAt: r.created_at, lastUsedAt: r.last_used_at,
    synced: r.backed_up, transports: r.transports })));
});

meRouter.post('/passkeys/options', requireRecentReauth, async (req, res) => {
  const options = await registrationOptions({ id: req.auth!.userId, employee_code: req.auth!.employeeCode });
  await db.updateTable('sessions').set({ webauthn_challenge: options.challenge }).where('id', '=', req.auth!.sessionId).execute();
  res.json({ options });
});

meRouter.post('/passkeys/verify', requireRecentReauth, async (req, res) => {
  const { response, nickname } = parse(z.object({
    response: webauthnResponseSchema, nickname: z.string().trim().min(1).max(64),
  }).strict(), req.body);
  const challenge = await takeSessionChallenge(req.auth!.sessionId);
  if (!challenge) throw badRequest('Request passkey options first.');
  const id = await verifyAndStoreRegistration(req.auth!.userId, challenge, response, nickname);
  if (!id) throw badRequest('Passkey registration could not be verified.');
  await audit(req, { action: 'PASSKEY_ADDED', targetType: 'webauthn_credential', targetId: id });
  sendMailInBackground({ to: req.auth!.email, subject: 'BLACK VEIL: new passkey added',
    text: `A passkey named "${nickname}" was added to your account. If this wasn't you, contact Security.` });
  res.status(201).json({ id });
});

meRouter.delete('/passkeys/:id', requireRecentReauth, async (req, res) => {
  const id = parseId(req.params.id);
  const result = await db.transaction().execute(async (trx) => {
    const count = await trx.selectFrom('webauthn_credentials').select((eb) => eb.fn.countAll<string>().as('n'))
      .where('user_id', '=', req.auth!.userId).executeTakeFirstOrThrow();
    const owned = await trx.selectFrom('webauthn_credentials').select('id')
      .where('id', '=', id).where('user_id', '=', req.auth!.userId).executeTakeFirst();
    if (!owned) throw notFound();
    if (Number(count.n) <= 1) throw badRequest('You cannot remove your only passkey.');
    return trx.deleteFrom('webauthn_credentials').where('id', '=', id).where('user_id', '=', req.auth!.userId).executeTakeFirst();
  });
  if (Number(result.numDeletedRows) !== 1) throw notFound();
  await audit(req, { action: 'PASSKEY_REMOVED', targetType: 'webauthn_credential', targetId: id });
  res.status(204).end();
});

meRouter.post('/recovery-codes', requireRecentReauth, async (req, res) => {
  const codes = await issueRecoveryCodes(req.auth!.userId);
  await audit(req, { action: 'RECOVERY_CODES_REGENERATED' });
  res.json({ recoveryCodes: codes });
});

// ───── Sessions ─────

meRouter.get('/sessions', async (req, res) => {
  const rows = await db.selectFrom('sessions')
    .select(['id', 'ip', 'user_agent', 'created_at', 'last_seen_at', 'abs_expires_at'])
    .where('user_id', '=', req.auth!.userId).where('revoked_at', 'is', null)
    .where('abs_expires_at', '>', sql<Date>`now()`).where('idle_expires_at', '>', sql<Date>`now()`)
    .orderBy('created_at', 'desc').execute();
  res.json(rows.map((r) => ({ id: r.id, ip: r.ip, userAgent: r.user_agent, createdAt: r.created_at,
    lastSeenAt: r.last_seen_at, expiresAt: r.abs_expires_at, current: r.id === req.auth!.sessionId })));
});

meRouter.delete('/sessions/:id', async (req, res) => {
  const id = parseId(req.params.id);
  const r = await db.updateTable('sessions').set({ revoked_at: new Date(), revoked_reason: 'USER_REVOKED' })
    .where('id', '=', id).where('user_id', '=', req.auth!.userId).where('revoked_at', 'is', null).executeTakeFirst();
  if (Number(r.numUpdatedRows) !== 1) throw notFound();
  await audit(req, { action: 'SESSION_REVOKED', targetType: 'session', targetId: id });
  res.status(204).end();
});
