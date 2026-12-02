import { Router, type Request, type Response } from 'express';
import { sql } from 'kysely';
import QRCode from 'qrcode';
import { z } from 'zod';
import { config } from '../../config/env.js';
import { db } from '../../db/client.js';
import type { EnrollmentSession, User } from '../../db/types.js';
import { aad, decryptBytes, encryptBytes } from '../../crypto/encryption.js';
import { hashPassword } from '../../crypto/password.js';
import { assertPasswordAcceptable } from '../../crypto/passwordPolicy.js';
import { randomToken, sha256 } from '../../crypto/tokens.js';
import { clearCookie, setCookie } from '../../lib/cookies.js';
import { AppError, badRequest, conflict, parse } from '../../lib/errors.js';
import { rateLimit } from '../../middleware/rateLimit.js';
import { audit } from '../audit/audit.js';
import { issueRecoveryCodes } from '../auth/recoveryCodes.js';
import { base32Encode, generateTotpSecret, otpauthUri, verifyTotp } from '../auth/totp.js';
import { registrationOptions, verifyAndStoreRegistration, webauthnResponseSchema } from '../auth/webauthn.js';

/**
 * Enrollment: an invited employee (or one whose MFA was reset by Security)
 * proves possession of the emailed single-use link, then registers each factor.
 * Completing enrollment does NOT grant access — HR must still approve.
 */
export const enrollmentRouter = Router();

const ENROLL_TTL_MS = 30 * 60_000;
const MAX_ATTEMPTS = 10;
const invalidLink = () => new AppError(400, 'INVALID_TOKEN', 'This enrollment link is invalid, expired or already used.');
const expired = () => new AppError(401, 'ENROLLMENT_EXPIRED', 'Your enrollment session expired. Ask HR for a new invitation.');

enrollmentRouter.use(rateLimit({ name: 'enroll-ip', limit: 60, windowSec: 600 }));

enrollmentRouter.post('/start', rateLimit({ name: 'enroll-start-ip', limit: 10, windowSec: 900 }), async (req, res) => {
  const { token } = parse(z.object({ token: z.string().min(20).max(100) }).strict(), req.body);

  const result = await db.transaction().execute(async (trx) => {
    const t = await trx.updateTable('one_time_tokens').set({ used_at: new Date() })
      .where('token_hash', '=', sha256(token)).where('purpose', 'in', ['ENROLLMENT', 'MFA_RESET'])
      .where('used_at', 'is', null).where('expires_at', '>', sql<Date>`now()`)
      .returning(['user_id', 'purpose']).executeTakeFirst();
    if (!t) throw invalidLink();
    const user = await trx.selectFrom('users').selectAll().where('id', '=', t.user_id).executeTakeFirstOrThrow();
    const allowed = t.purpose === 'ENROLLMENT'
      ? user.status === 'INVITED'
      : user.status === 'ACTIVE' || user.status === 'PENDING_APPROVAL';
    if (!allowed) throw invalidLink();

    if (t.purpose === 'ENROLLMENT') {
      // Start from a clean slate: no leftover factors from an abandoned attempt.
      await trx.deleteFrom('totp_credentials').where('user_id', '=', user.id).execute();
      await trx.deleteFrom('webauthn_credentials').where('user_id', '=', user.id).execute();
    }
    await trx.deleteFrom('enrollment_sessions').where('user_id', '=', user.id).execute();
    const sessionToken = randomToken();
    await trx.insertInto('enrollment_sessions').values({
      token_hash: sha256(sessionToken), user_id: user.id, purpose: t.purpose as 'ENROLLMENT' | 'MFA_RESET',
      password_set: t.purpose === 'MFA_RESET',
      expires_at: sql<Date>`now() + interval '30 minutes'` as unknown as Date,
    }).execute();
    return { user, purpose: t.purpose, sessionToken };
  });

  setCookie(res, config.cookies.enrollment, result.sessionToken, ENROLL_TTL_MS);
  await audit(req, { action: 'ENROLLMENT_STARTED', actorId: result.user.id, actorRole: result.user.role,
    metadata: { purpose: result.purpose } });
  res.json({
    purpose: result.purpose,
    needsPassword: result.purpose === 'ENROLLMENT',
    employeeCode: result.user.employee_code,
    email: result.user.email,
  });
});

async function loadEnrollment(req: Request, res: Response): Promise<{ es: EnrollmentSession; user: User }> {
  const token = req.cookies?.[config.cookies.enrollment];
  if (typeof token !== 'string' || token.length > 100) throw expired();
  const es = await db.selectFrom('enrollment_sessions').selectAll()
    .where('token_hash', '=', sha256(token)).where('expires_at', '>', sql<Date>`now()`).executeTakeFirst();
  if (!es) { clearCookie(res, config.cookies.enrollment); throw expired(); }
  const user = await db.selectFrom('users').selectAll().where('id', '=', es.user_id).executeTakeFirstOrThrow();
  if (user.status === 'SUSPENDED' || user.status === 'DEACTIVATED') {
    await db.deleteFrom('enrollment_sessions').where('id', '=', es.id).execute();
    throw expired();
  }
  return { es, user };
}

async function countAttempt(es: EnrollmentSession, res: Response): Promise<void> {
  const r = await db.updateTable('enrollment_sessions').set({ attempts: sql<number>`attempts + 1` })
    .where('id', '=', es.id).returning('attempts').executeTakeFirst();
  if (!r || r.attempts >= MAX_ATTEMPTS) {
    await db.deleteFrom('enrollment_sessions').where('id', '=', es.id).execute();
    clearCookie(res, config.cookies.enrollment);
    throw expired();
  }
}

enrollmentRouter.get('/status', async (req, res) => {
  const { es } = await loadEnrollment(req, res);
  res.json({ purpose: es.purpose, passwordSet: es.password_set, totpConfirmed: es.totp_confirmed, passkeyRegistered: es.passkey_registered });
});

enrollmentRouter.post('/password', async (req, res) => {
  const { es, user } = await loadEnrollment(req, res);
  if (es.purpose !== 'ENROLLMENT') throw badRequest('Password is not part of this flow.');
  if (es.password_set) throw conflict('Password already set.');
  const { password } = parse(z.object({ password: z.string().min(1).max(128) }).strict(), req.body);
  assertPasswordAcceptable(password, [user.email, user.employee_code]);
  await db.updateTable('users').set({ password_hash: await hashPassword(password), password_changed_at: new Date(), updated_at: new Date() })
    .where('id', '=', user.id).execute();
  await db.updateTable('enrollment_sessions').set({ password_set: true }).where('id', '=', es.id).execute();
  res.json({ ok: true });
});

enrollmentRouter.post('/totp/setup', async (req, res) => {
  const { es, user } = await loadEnrollment(req, res);
  if (!es.password_set) throw badRequest('Set your password first.');
  if (es.totp_confirmed) throw conflict('Authenticator already confirmed.');
  const secret = generateTotpSecret();
  const secretEnc = encryptBytes(secret, aad('totp_credentials', 'secret', user.id));
  await db.insertInto('totp_credentials').values({ user_id: user.id, secret_enc: secretEnc, confirmed_at: null, last_used_step: null })
    .onConflict((oc) => oc.column('user_id').doUpdateSet({ secret_enc: secretEnc, confirmed_at: null, last_used_step: null }))
    .execute();
  const uri = otpauthUri(secret, config.RP_NAME, user.employee_code);
  res.json({ otpauthUri: uri, qrDataUrl: await QRCode.toDataURL(uri), manualKey: base32Encode(secret) });
});

enrollmentRouter.post('/totp/confirm', async (req, res) => {
  const { es, user } = await loadEnrollment(req, res);
  if (es.totp_confirmed) throw conflict('Authenticator already confirmed.');
  const { code } = parse(z.object({ code: z.string().regex(/^\d{6}$/) }).strict(), req.body);
  const cred = await db.selectFrom('totp_credentials').selectAll().where('user_id', '=', user.id).executeTakeFirst();
  if (!cred) throw badRequest('Start authenticator setup first.');
  const result = verifyTotp(decryptBytes(cred.secret_enc, aad('totp_credentials', 'secret', user.id)), code, null);
  if (!result.ok) {
    await countAttempt(es, res);
    throw badRequest('That code is not valid. Check your device clock and try the next code.');
  }
  await db.updateTable('totp_credentials').set({ confirmed_at: new Date(), last_used_step: result.step })
    .where('user_id', '=', user.id).execute();
  await db.updateTable('enrollment_sessions').set({ totp_confirmed: true }).where('id', '=', es.id).execute();
  res.json({ ok: true });
});

enrollmentRouter.post('/webauthn/options', async (req, res) => {
  const { es, user } = await loadEnrollment(req, res);
  if (!es.totp_confirmed) throw badRequest('Confirm your authenticator app first.');
  const options = await registrationOptions(user);
  await db.updateTable('enrollment_sessions').set({ webauthn_challenge: options.challenge }).where('id', '=', es.id).execute();
  res.json({ options });
});

enrollmentRouter.post('/webauthn/verify', async (req, res) => {
  const { es, user } = await loadEnrollment(req, res);
  const { response, nickname } = parse(z.object({
    response: webauthnResponseSchema, nickname: z.string().trim().max(64).optional(),
  }).strict(), req.body);
  if (!es.webauthn_challenge) throw badRequest('Request passkey options first.');
  await db.updateTable('enrollment_sessions').set({ webauthn_challenge: null }).where('id', '=', es.id).execute();
  const id = await verifyAndStoreRegistration(user.id, es.webauthn_challenge, response, nickname || 'Primary passkey');
  if (!id) {
    await countAttempt(es, res);
    throw badRequest('Passkey registration could not be verified.');
  }
  await db.updateTable('enrollment_sessions').set({ passkey_registered: true }).where('id', '=', es.id).execute();
  res.json({ ok: true });
});

enrollmentRouter.post('/complete', async (req, res) => {
  const { es, user } = await loadEnrollment(req, res);
  if (!es.password_set || !es.totp_confirmed || !es.passkey_registered) {
    throw badRequest('All three factors must be set up before completing enrollment.');
  }
  const codes = await db.transaction().execute(async (trx) => {
    const c = await issueRecoveryCodes(user.id, trx);
    if (es.purpose === 'ENROLLMENT') {
      // Everyone waits for approval except the owner: there is nobody above them, and
      // their invitation could only have reached the OWNER_EMAIL inbox.
      await trx.updateTable('users').set({
        status: user.role === 'OWNER' ? 'ACTIVE' : 'PENDING_APPROVAL', status_changed_at: new Date(), updated_at: new Date(),
      }).where('id', '=', user.id).where('status', '=', 'INVITED').execute();
    }
    await trx.deleteFrom('enrollment_sessions').where('id', '=', es.id).execute();
    return c;
  });
  clearCookie(res, config.cookies.enrollment);
  await audit(req, { action: es.purpose === 'ENROLLMENT' ? 'ENROLLMENT_COMPLETED' : 'MFA_REENROLLED',
    actorId: user.id, actorRole: user.role });
  res.json({
    recoveryCodes: codes,
    message: es.purpose !== 'ENROLLMENT'
      ? 'Your factors have been re-registered. You can now sign in.'
      : user.role === 'OWNER'
        ? 'Owner setup complete. You can now sign in.'
        : 'Enrollment complete. Your account is awaiting approval.',
  });
});
