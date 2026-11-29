import { Router, type Request, type Response } from 'express';
import { sql } from 'kysely';
import { z } from 'zod';
import { config } from '../../config/env.js';
import { db } from '../../db/client.js';
import type { LoginChallenge, User } from '../../db/types.js';
import { decryptBytes, aad } from '../../crypto/encryption.js';
import { hashPassword, needsRehash, verifyPassword } from '../../crypto/password.js';
import { assertPasswordAcceptable } from '../../crypto/passwordPolicy.js';
import { hmac, randomToken, sha256 } from '../../crypto/tokens.js';
import { clearCookie, setCookie } from '../../lib/cookies.js';
import { AppError, parse } from '../../lib/errors.js';
import { sendMailInBackground } from '../../lib/mailer.js';
import { rateLimit } from '../../middleware/rateLimit.js';
import { requireAuth } from '../../middleware/session.js';
import { assessLogin, rememberDevice } from '../../risk/risk.js';
import { audit, raiseAlert } from '../audit/audit.js';
import { checkSpraying, isLocked, lockedNow, recordLoginEvent, registerFailure, resetFailures } from './loginGuards.js';
import { consumeRecoveryCode, remainingRecoveryCodes } from './recoveryCodes.js';
import { createSession, revokeAllSessions } from './sessions.js';
import { verifyTotp } from './totp.js';
import { authenticationOptions, verifyAssertion, webauthnResponseSchema } from './webauthn.js';

export const authRouter = Router();

const GENERIC_FAIL = 'Authentication failed.';
const CHALLENGE_TTL_MS = 5 * 60_000;
const MAX_STAGE_ATTEMPTS = 5;

const fail = () => new AppError(401, 'AUTH_FAILED', GENERIC_FAIL);
const restart = () => new AppError(401, 'LOGIN_RESTART', 'Your login attempt expired or is invalid. Please start again.');

const identifierKey = (req: Request) => {
  const id = typeof req.body?.identifier === 'string' ? req.body.identifier.trim().toLowerCase() : '';
  return id ? hmac(id).toString('hex') : null;
};

// ─────────────────────────────── Stage 1: password ───────────────────────────────

const LoginSchema = z.object({
  identifier: z.string().trim().min(1).max(254),
  password: z.string().min(1).max(128),
}).strict();

authRouter.post('/login',
  rateLimit(
    { name: 'login-ip-min', limit: 10, windowSec: 60 },
    { name: 'login-ip-hour', limit: 100, windowSec: 3600 },
    { name: 'login-id-hour', limit: 20, windowSec: 3600, key: identifierKey },
  ),
  async (req, res) => {
    const { identifier, password } = parse(LoginSchema, req.body);
    const idNorm = identifier.toLowerCase();
    const identifierHash = hmac(idNorm);

    const user = await db.selectFrom('users').selectAll().select(lockedNow)
      .where((eb) => eb.or([eb('email', '=', idNorm), eb('employee_code', '=', identifier.toUpperCase())]))
      .executeTakeFirst();

    // Always run Argon2 (dummy hash for unknown users) → uniform timing.
    const passwordOk = await verifyPassword(user?.password_hash, password);

    if (!user || !passwordOk || isLocked(user)) {
      const outcome = user && isLocked(user) ? 'LOCKED' : 'FAIL';
      if (user && !isLocked(user)) await registerFailure(user.id);
      await recordLoginEvent(req, { userId: user?.id ?? null, identifierHash, stage: 'PASSWORD', outcome });
      await checkSpraying(req);
      throw fail(); // identical response for unknown user, wrong password, locked account
    }

    if (needsRehash(user.password_hash!)) {
      await db.updateTable('users').set({ password_hash: await hashPassword(password) }).where('id', '=', user.id).execute();
    }

    const token = randomToken();
    await db.insertInto('login_challenges').values({
      token_hash: sha256(token), user_id: user.id, stage: 'AWAIT_TOTP',
      ip: req.ip ?? '0.0.0.0', user_agent: req.get('user-agent')?.slice(0, 512) ?? null,
      expires_at: sql<Date>`now() + interval '5 minutes'` as unknown as Date,
    }).execute();
    await recordLoginEvent(req, { userId: user.id, identifierHash, stage: 'PASSWORD', outcome: 'SUCCESS' });
    setCookie(res, config.cookies.challenge, token, CHALLENGE_TTL_MS);
    res.json({ next: 'TOTP' });
  });

// ─────────────────────────────── challenge helpers ───────────────────────────────

async function loadChallenge(req: Request, res: Response, stage: LoginChallenge['stage']): Promise<{ ch: LoginChallenge; user: User }> {
  const token = req.cookies?.[config.cookies.challenge];
  if (typeof token !== 'string' || token.length > 100) throw restart();
  const ch = await db.selectFrom('login_challenges').selectAll()
    .where('token_hash', '=', sha256(token)).where('expires_at', '>', sql<Date>`now()`).executeTakeFirst();
  if (!ch) { clearCookie(res, config.cookies.challenge); throw restart(); }
  if (ch.stage !== stage) {
    // Out-of-order call (e.g. jumping straight to the passkey step): destroy the attempt.
    await db.deleteFrom('login_challenges').where('id', '=', ch.id).execute();
    await audit(req, { action: 'LOGIN_STAGE_VIOLATION', outcome: 'DENIED', actorId: ch.user_id,
      metadata: { expected: stage, actual: ch.stage } });
    clearCookie(res, config.cookies.challenge);
    throw restart();
  }
  const user = await db.selectFrom('users').selectAll().select(lockedNow).where('id', '=', ch.user_id).executeTakeFirstOrThrow();
  if (isLocked(user)) {
    await db.deleteFrom('login_challenges').where('id', '=', ch.id).execute();
    clearCookie(res, config.cookies.challenge);
    throw fail();
  }
  return { ch, user };
}

async function failStage(req: Request, res: Response, ch: LoginChallenge, stage: string): Promise<never> {
  await registerFailure(ch.user_id);
  await recordLoginEvent(req, { userId: ch.user_id, stage, outcome: 'FAIL' });
  const upd = await db.updateTable('login_challenges').set({ attempts: sql<number>`attempts + 1` })
    .where('id', '=', ch.id).returning('attempts').executeTakeFirst();
  if (!upd || upd.attempts >= MAX_STAGE_ATTEMPTS) {
    await db.deleteFrom('login_challenges').where('id', '=', ch.id).execute();
    clearCookie(res, config.cookies.challenge);
    throw restart();
  }
  throw fail();
}

/** Each successful stage issues a new challenge token, so a leaked earlier token is worthless. */
async function advance(res: Response, ch: LoginChallenge, patch: { used_recovery?: boolean }): Promise<void> {
  const token = randomToken();
  await db.updateTable('login_challenges').set({
    token_hash: sha256(token), stage: 'AWAIT_WEBAUTHN', attempts: 0, webauthn_challenge: null, ...patch,
  }).where('id', '=', ch.id).execute();
  setCookie(res, config.cookies.challenge, token, CHALLENGE_TTL_MS);
}

// ─────────────────────────────── Stage 2: TOTP ───────────────────────────────

const TotpSchema = z.union([
  z.object({ code: z.string().regex(/^\d{6}$/) }).strict(),
  z.object({ recoveryCode: z.string().min(10).max(16) }).strict(),
]);

authRouter.post('/login/totp', rateLimit({ name: 'totp-ip', limit: 20, windowSec: 60 }), async (req, res) => {
  const { ch, user } = await loadChallenge(req, res, 'AWAIT_TOTP');
  const body = parse(TotpSchema, req.body);

  if ('recoveryCode' in body) {
    if (!(await consumeRecoveryCode(user.id, body.recoveryCode))) return failStage(req, res, ch, 'TOTP');
    await onRecoveryCodeUsed(req, user, 'TOTP');
    await recordLoginEvent(req, { userId: user.id, stage: 'TOTP', outcome: 'SUCCESS_RECOVERY' });
    await advance(res, ch, { used_recovery: true });
    return res.json({ next: 'WEBAUTHN' });
  }

  const cred = await db.selectFrom('totp_credentials').selectAll()
    .where('user_id', '=', user.id).where('confirmed_at', 'is not', null).executeTakeFirst();
  if (!cred) return failStage(req, res, ch, 'TOTP');

  const secret = decryptBytes(cred.secret_enc, aad('totp_credentials', 'secret', user.id));
  const result = verifyTotp(secret, body.code, cred.last_used_step === null ? null : Number(cred.last_used_step));
  if (!result.ok) {
    if (result.replay) {
      await raiseAlert(user.id, 'TOTP_REPLAY', 'HIGH', { ip: req.ip });
      await audit(req, { action: 'TOTP_REPLAY_BLOCKED', outcome: 'DENIED', actorId: user.id, actorRole: user.role });
    }
    return failStage(req, res, ch, 'TOTP');
  }
  // Conditional update closes the race where two requests race with the same code.
  const claimed = await db.updateTable('totp_credentials').set({ last_used_step: result.step })
    .where('user_id', '=', user.id)
    .where((eb) => eb.or([eb('last_used_step', 'is', null), eb('last_used_step', '<', String(result.step))]))
    .executeTakeFirst();
  if (Number(claimed.numUpdatedRows) !== 1) return failStage(req, res, ch, 'TOTP');

  await recordLoginEvent(req, { userId: user.id, stage: 'TOTP', outcome: 'SUCCESS' });
  await advance(res, ch, {});
  res.json({ next: 'WEBAUTHN' });
});

// ─────────────────────────────── Stage 3: WebAuthn ───────────────────────────────

authRouter.post('/login/webauthn/options', rateLimit({ name: 'wa-ip', limit: 30, windowSec: 60 }), async (req, res) => {
  const { ch, user } = await loadChallenge(req, res, 'AWAIT_WEBAUTHN');
  const options = await authenticationOptions(user.id);
  await db.updateTable('login_challenges').set({ webauthn_challenge: options.challenge }).where('id', '=', ch.id).execute();
  res.json({ options, recoveryAllowed: !ch.used_recovery });
});

authRouter.post('/login/webauthn/verify', rateLimit({ name: 'wa-ip', limit: 30, windowSec: 60 }), async (req, res) => {
  const { ch, user } = await loadChallenge(req, res, 'AWAIT_WEBAUTHN');
  const { response } = parse(z.object({ response: webauthnResponseSchema }).strict(), req.body);
  if (!ch.webauthn_challenge) return failStage(req, res, ch, 'WEBAUTHN');
  // Single-use: burn the challenge before verifying.
  await db.updateTable('login_challenges').set({ webauthn_challenge: null }).where('id', '=', ch.id).execute();

  const result = await verifyAssertion(user.id, ch.webauthn_challenge, response);
  if (!result.ok) {
    if (result.counterRegression) {
      await raiseAlert(user.id, 'PASSKEY_COUNTER_REGRESSION', 'HIGH', { credential: response.id.slice(0, 16) });
    }
    return failStage(req, res, ch, 'WEBAUTHN');
  }
  await recordLoginEvent(req, { userId: user.id, stage: 'WEBAUTHN', outcome: 'SUCCESS' });
  await completeLogin(req, res, ch, result.credentialId);
});

/** Recovery code in place of the passkey — only if it wasn't already used in place of TOTP. */
authRouter.post('/login/recovery', rateLimit({ name: 'wa-ip', limit: 30, windowSec: 60 }), async (req, res) => {
  const { ch, user } = await loadChallenge(req, res, 'AWAIT_WEBAUTHN');
  const { recoveryCode } = parse(z.object({ recoveryCode: z.string().min(10).max(16) }).strict(), req.body);
  if (ch.used_recovery) return failStage(req, res, ch, 'WEBAUTHN');
  if (!(await consumeRecoveryCode(user.id, recoveryCode))) return failStage(req, res, ch, 'WEBAUTHN');
  await onRecoveryCodeUsed(req, user, 'WEBAUTHN');
  await recordLoginEvent(req, { userId: user.id, stage: 'WEBAUTHN', outcome: 'SUCCESS_RECOVERY' });
  await completeLogin(req, res, ch, null);
});

async function onRecoveryCodeUsed(req: Request, user: User, stage: string) {
  const left = await remainingRecoveryCodes(user.id);
  await raiseAlert(user.id, 'RECOVERY_CODE_USED', left <= 2 ? 'HIGH' : 'MEDIUM', { stage, remaining: left });
  await audit(req, { action: 'RECOVERY_CODE_USED', actorId: user.id, actorRole: user.role, metadata: { stage, remaining: left } });
  sendMailInBackground({ to: user.email, subject: 'BLACK VEIL: a recovery code was used',
    text: `A one-time recovery code was used to sign in to your account. ${left} codes remain.\nIf this wasn't you, contact Security immediately.` });
}

/**
 * All three factors passed → the user is AUTHENTICATED.
 * Now the separate AUTHORIZATION gate: is the account currently approved by HR?
 */
async function completeLogin(req: Request, res: Response, ch: LoginChallenge, credentialId: string | null) {
  await db.deleteFrom('login_challenges').where('id', '=', ch.id).execute();
  clearCookie(res, config.cookies.challenge);

  const user = await db.selectFrom('users').selectAll().where('id', '=', ch.user_id).executeTakeFirstOrThrow();

  if (user.status !== 'ACTIVE') {
    await recordLoginEvent(req, { userId: user.id, stage: 'ACTIVATION_GATE', outcome: 'DENIED_STATUS' });
    await audit(req, { action: 'LOGIN_DENIED_NOT_ACTIVE', outcome: 'DENIED', actorId: user.id, actorRole: user.role,
      metadata: { status: user.status } });
    throw new AppError(403, 'ACCOUNT_NOT_ACTIVE',
      user.status === 'PENDING_APPROVAL'
        ? 'Identity verified. Your account is awaiting HR approval.'
        : 'Identity verified, but your account is not active. Contact HR.');
  }

  const risk = await assessLogin({ userId: user.id, ip: req.ip ?? '0.0.0.0', userAgent: req.get('user-agent'), credentialId });
  if (risk.score >= 60) {
    await raiseAlert(user.id, 'SUSPICIOUS_LOGIN', 'HIGH', { score: risk.score, reasons: risk.reasons, ip: req.ip });
  } else if (risk.score >= 30) {
    await raiseAlert(user.id, 'SUSPICIOUS_LOGIN', 'MEDIUM', { score: risk.score, reasons: risk.reasons, ip: req.ip });
  }
  if (risk.score >= 30) {
    sendMailInBackground({ to: user.email, subject: 'BLACK VEIL: new sign-in to your account',
      text: `Your account was signed in from a new device or network (IP ${req.ip}).\nIf this wasn't you, contact Security immediately.` });
  }

  await resetFailures(user.id);
  await rememberDevice(user.id, risk.deviceHash);
  const session = await createSession(req, res, user.id);
  await recordLoginEvent(req, { userId: user.id, stage: 'COMPLETE', outcome: 'SUCCESS', riskScore: risk.score, riskReasons: risk.reasons });
  await audit(req, { action: 'LOGIN_SUCCESS', actorId: user.id, actorRole: user.role,
    metadata: { riskScore: risk.score, reasons: risk.reasons, viaRecoveryCode: credentialId === null || ch.used_recovery } });

  res.json({
    user: { id: user.id, role: user.role, employeeCode: user.employee_code, email: user.email },
    csrfToken: session.csrfToken,
    expiresAt: session.expiresAt,
  });
}

// ─────────────────────────────── Session ───────────────────────────────

authRouter.get('/session', requireAuth, (req, res) => {
  const a = req.auth!;
  res.json({
    user: { id: a.userId, role: a.role, employeeCode: a.employeeCode, email: a.email },
    csrfToken: a.csrfToken,
    expiresAt: a.absExpiresAt,
  });
});

authRouter.post('/logout', requireAuth, async (req, res) => {
  await db.updateTable('sessions').set({ revoked_at: new Date(), revoked_reason: 'LOGOUT' })
    .where('id', '=', req.auth!.sessionId).execute();
  clearCookie(res, config.cookies.session);
  await audit(req, { action: 'LOGOUT' });
  res.status(204).end();
});

// ─────────────────────────────── Password recovery ───────────────────────────────

authRouter.post('/password/forgot',
  rateLimit(
    { name: 'forgot-ip', limit: 5, windowSec: 3600 },
    { name: 'forgot-email', limit: 3, windowSec: 3600,
      key: (r) => typeof r.body?.email === 'string' ? hmac(r.body.email.trim().toLowerCase()).toString('hex') : null },
  ),
  async (req, res) => {
    const { email } = parse(z.object({ email: z.string().trim().email().max(254) }).strict(), req.body);
    const user = await db.selectFrom('users').select(['id', 'email', 'status', 'role'])
      .where('email', '=', email.toLowerCase()).executeTakeFirst();

    if (user && (user.status === 'ACTIVE' || user.status === 'PENDING_APPROVAL')) {
      const token = randomToken();
      await db.updateTable('one_time_tokens').set({ used_at: new Date() })
        .where('user_id', '=', user.id).where('purpose', '=', 'PASSWORD_RESET').where('used_at', 'is', null).execute();
      await db.insertInto('one_time_tokens').values({
        user_id: user.id, purpose: 'PASSWORD_RESET', token_hash: sha256(token),
        expires_at: sql<Date>`now() + interval '15 minutes'` as unknown as Date,
      }).execute();
      await audit(req, { action: 'PASSWORD_RESET_REQUESTED', actorId: user.id, actorRole: user.role });
      sendMailInBackground({ to: user.email, subject: 'BLACK VEIL: password reset',
        text: `Reset your password within 15 minutes:\n${config.APP_ORIGIN}/reset-password#token=${token}\n\n` +
          `Resetting your password does not bypass your authenticator or passkey.\nIf you didn't request this, ignore this email.` });
    }
    // Same answer whether or not the account exists.
    res.status(202).json({ message: 'If an account exists for that address, a reset link has been sent.' });
  });

authRouter.post('/password/reset', rateLimit({ name: 'reset-ip', limit: 10, windowSec: 3600 }), async (req, res) => {
  const { token, newPassword } = parse(z.object({
    token: z.string().min(20).max(100), newPassword: z.string().min(1).max(128),
  }).strict(), req.body);

  const row = await db.selectFrom('one_time_tokens as t').innerJoin('users as u', 'u.id', 't.user_id')
    .select(['t.id', 't.user_id', 'u.email', 'u.employee_code', 'u.role'])
    .where('t.token_hash', '=', sha256(token)).where('t.purpose', '=', 'PASSWORD_RESET')
    .where('t.used_at', 'is', null).where('t.expires_at', '>', sql<Date>`now()`)
    .executeTakeFirst();
  if (!row) throw new AppError(400, 'INVALID_TOKEN', 'This reset link is invalid or has expired.');

  assertPasswordAcceptable(newPassword, [row.email, row.employee_code]);
  const hash = await hashPassword(newPassword);

  await db.transaction().execute(async (trx) => {
    const claimed = await trx.updateTable('one_time_tokens').set({ used_at: new Date() })
      .where('id', '=', row.id).where('used_at', 'is', null).executeTakeFirst();
    if (Number(claimed.numUpdatedRows) !== 1) throw new AppError(400, 'INVALID_TOKEN', 'This reset link is invalid or has expired.');
    await trx.updateTable('users').set({
      password_hash: hash, password_changed_at: new Date(), failed_login_count: 0, locked_until: null, updated_at: new Date(),
    }).where('id', '=', row.user_id).execute();
    await trx.updateTable('one_time_tokens').set({ used_at: new Date() })
      .where('user_id', '=', row.user_id).where('purpose', '=', 'PASSWORD_RESET').where('used_at', 'is', null).execute();
    await revokeAllSessions(row.user_id, 'PASSWORD_RESET', trx);
  });

  await audit(req, { action: 'PASSWORD_RESET_COMPLETED', actorId: row.user_id, actorRole: row.role });
  sendMailInBackground({ to: row.email, subject: 'BLACK VEIL: your password was changed',
    text: 'Your password was reset and all sessions were signed out. If this wasn\'t you, contact Security immediately.' });
  // Deliberately NOT logged in: the user must still pass TOTP and passkey.
  res.json({ message: 'Password updated. Sign in with your new password, authenticator code and passkey.' });
});

