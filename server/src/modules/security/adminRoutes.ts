import { Router, type Request } from 'express';
import { sql } from 'kysely';
import { z } from 'zod';
import { db } from '../../db/client.js';
import { badRequest, conflict, forbidden, notFound, parse, parseId } from '../../lib/errors.js';
import { sendMail } from '../../lib/mailer.js';
import { audit, raiseAlert } from '../audit/audit.js';
import { revokeAllSessions } from '../auth/sessions.js';
import { issueEnrollmentLink } from '../employees/service.js';

/**
 * Security Administrator: monitoring and credential-level incident response.
 * Deliberately has NO access to mission content (no RLS policy) and cannot
 * activate accounts (HR's job) — separation of duties.
 */
export const adminRouter = Router();

/** Only the owner may take action against the owner account (and never via these routes). */
async function notOwner(req: Request, id: string) {
  const t = await db.selectFrom('users').select('role').where('id', '=', id).executeTakeFirst();
  if (t?.role === 'OWNER') {
    await audit(req, { action: 'ACTION_ON_OWNER_DENIED', outcome: 'DENIED', targetType: 'user', targetId: id,
      metadata: { path: req.originalUrl.slice(0, 200) } });
    throw forbidden('The owner account cannot be changed from here.');
  }
}

const notSelf = (req: Request, id: string) => {
  if (id === req.auth!.userId) throw forbidden('You cannot perform this action on your own account.');
};

adminRouter.get('/users', async (req, res) => {
  const q = parse(z.object({
    role: z.enum(['EMPLOYEE', 'HR', 'SECURITY_ADMIN']).optional(),
    status: z.enum(['INVITED', 'PENDING_APPROVAL', 'ACTIVE', 'SUSPENDED', 'DEACTIVATED']).optional(),
  }).strict(), req.query);
  let query = db.selectFrom('users')
    .select(['id', 'employee_code', 'email', 'role', 'status', 'failed_login_count', 'locked_until', 'created_at']);
  if (q.role) query = query.where('role', '=', q.role);
  if (q.status) query = query.where('status', '=', q.status);
  const rows = await query.orderBy('created_at', 'desc').limit(500).execute();
  res.json(rows.map((u) => ({ id: u.id, employeeCode: u.employee_code, email: u.email, role: u.role, status: u.status,
    failedLoginCount: u.failed_login_count, lockedUntil: u.locked_until, createdAt: u.created_at })));
});

// ───── Audit log ─────

adminRouter.get('/audit-log', async (req, res) => {
  const q = parse(z.object({
    actorId: z.string().uuid().optional(),
    targetId: z.string().uuid().optional(),
    action: z.string().regex(/^[A-Z_]{1,64}$/).optional(),
    outcome: z.enum(['SUCCESS', 'DENIED', 'FAILURE']).optional(),
    before: z.coerce.number().int().positive().optional(),
    limit: z.coerce.number().int().min(1).max(200).default(100),
  }).strict(), req.query);
  let query = db.selectFrom('audit_log')
    .select(['id', 'occurred_at', 'request_id', 'actor_id', 'actor_role', 'action', 'target_type', 'target_id', 'outcome', 'ip', 'metadata']);
  if (q.actorId) query = query.where('actor_id', '=', q.actorId);
  if (q.targetId) query = query.where('target_id', '=', q.targetId);
  if (q.action) query = query.where('action', '=', q.action);
  if (q.outcome) query = query.where('outcome', '=', q.outcome);
  if (q.before) query = query.where(sql<boolean>`id < ${q.before}`);
  const rows = await query.orderBy('id', 'desc').limit(q.limit).execute();
  await audit(req, { action: 'AUDIT_LOG_VIEWED' });
  res.json(rows);
});

adminRouter.get('/audit-log/verify', async (req, res) => {
  const r = await sql<{ checked: string; first_broken_id: string | null }>`SELECT * FROM audit_verify_chain()`.execute(db);
  const row = r.rows[0]!;
  const intact = row.first_broken_id === null;
  if (!intact) await raiseAlert(null, 'AUDIT_CHAIN_BROKEN', 'HIGH', { firstBrokenId: row.first_broken_id });
  await audit(req, { action: 'AUDIT_CHAIN_VERIFIED', outcome: intact ? 'SUCCESS' : 'FAILURE', metadata: { checked: row.checked } });
  res.json({ intact, entriesChecked: Number(row.checked), firstBrokenId: row.first_broken_id });
});

// ───── Telemetry & alerts ─────

adminRouter.get('/login-events', async (req, res) => {
  const q = parse(z.object({
    userId: z.string().uuid().optional(),
    outcome: z.string().regex(/^[A-Z_]{1,32}$/).optional(),
    limit: z.coerce.number().int().min(1).max(500).default(100),
  }).strict(), req.query);
  let query = db.selectFrom('login_events as e').leftJoin('users as u', 'u.id', 'e.user_id')
    .select(['e.id', 'e.user_id', 'u.employee_code', 'e.stage', 'e.outcome', 'e.ip', 'e.user_agent', 'e.risk_score', 'e.risk_reasons', 'e.created_at']);
  if (q.userId) query = query.where('e.user_id', '=', q.userId);
  if (q.outcome) query = query.where('e.outcome', '=', q.outcome);
  res.json(await query.orderBy('e.id', 'desc').limit(q.limit).execute());
});

adminRouter.get('/alerts', async (req, res) => {
  const q = parse(z.object({ open: z.enum(['true', 'false']).optional() }).strict(), req.query);
  let query = db.selectFrom('security_alerts as a').leftJoin('users as u', 'u.id', 'a.user_id')
    .select(['a.id', 'a.user_id', 'u.employee_code', 'a.type', 'a.severity', 'a.details', 'a.created_at', 'a.acknowledged_at', 'a.acknowledged_by']);
  if (q.open === 'true') query = query.where('a.acknowledged_at', 'is', null);
  res.json(await query.orderBy('a.created_at', 'desc').limit(200).execute());
});

adminRouter.post('/alerts/:id/ack', async (req, res) => {
  const id = parseId(req.params.id);
  const r = await db.updateTable('security_alerts').set({ acknowledged_at: new Date(), acknowledged_by: req.auth!.userId })
    .where('id', '=', id).where('acknowledged_at', 'is', null).executeTakeFirst();
  if (Number(r.numUpdatedRows) !== 1) throw notFound();
  await audit(req, { action: 'ALERT_ACKNOWLEDGED', targetType: 'security_alert', targetId: id });
  res.json({ ok: true });
});

// ───── Incident response ─────

adminRouter.get('/users/:id/sessions', async (req, res) => {
  const id = parseId(req.params.id);
  const rows = await db.selectFrom('sessions')
    .select(['id', 'ip', 'user_agent', 'created_at', 'last_seen_at', 'abs_expires_at'])
    .where('user_id', '=', id).where('revoked_at', 'is', null)
    .where('abs_expires_at', '>', sql<Date>`now()`).where('idle_expires_at', '>', sql<Date>`now()`)
    .orderBy('created_at', 'desc').execute();
  res.json(rows);
});

adminRouter.delete('/users/:id/sessions', async (req, res) => {
  const id = parseId(req.params.id);
  await notOwner(req, id);
  const { reason } = parse(z.object({ reason: z.string().trim().min(3).max(500) }).strict(), req.body);
  const n = await revokeAllSessions(id, 'ADMIN_FORCE_LOGOUT');
  await audit(req, { action: 'FORCE_LOGOUT', targetType: 'user', targetId: id, metadata: { reason, sessionsRevoked: n } });
  res.json({ sessionsRevoked: n });
});

adminRouter.post('/users/:id/unlock', async (req, res) => {
  const id = parseId(req.params.id);
  const r = await db.updateTable('users').set({ failed_login_count: 0, locked_until: null }).where('id', '=', id).executeTakeFirst();
  if (Number(r.numUpdatedRows) !== 1) throw notFound();
  await audit(req, { action: 'ACCOUNT_UNLOCKED', targetType: 'user', targetId: id });
  res.json({ ok: true });
});

adminRouter.post('/users/:id/lock', async (req, res) => {
  const id = parseId(req.params.id);
  notSelf(req, id);
  await notOwner(req, id);
  const { reason, minutes } = parse(z.object({
    reason: z.string().trim().min(3).max(500), minutes: z.number().int().min(1).max(7 * 24 * 60),
  }).strict(), req.body);
  const r = await db.updateTable('users').set({ locked_until: sql<Date>`now() + make_interval(mins => ${minutes}::int)` }).where('id', '=', id).executeTakeFirst();
  if (Number(r.numUpdatedRows) !== 1) throw notFound();
  const n = await revokeAllSessions(id, 'ADMIN_LOCK');
  await audit(req, { action: 'ACCOUNT_LOCKED', targetType: 'user', targetId: id, metadata: { reason, minutes, sessionsRevoked: n } });
  res.json({ ok: true, sessionsRevoked: n });
});

/**
 * Assisted MFA recovery (lost phone/passkey). The admin must have verified the
 * person's identity out-of-band; the reason is recorded. All factors are wiped,
 * all sessions revoked, and a 30-minute single-use re-enrollment link is emailed.
 * The password is NOT reset, so the email link alone still isn't enough to log in.
 */
adminRouter.post('/users/:id/mfa-reset', async (req, res) => {
  const id = parseId(req.params.id);
  notSelf(req, id);
  await notOwner(req, id);
  const { reason } = parse(z.object({ reason: z.string().trim().min(10).max(500) }).strict(), req.body);
  const u = await db.selectFrom('users').select(['id', 'email', 'status']).where('id', '=', id).executeTakeFirst();
  if (!u) throw notFound();
  if (u.status !== 'ACTIVE' && u.status !== 'PENDING_APPROVAL') throw conflict(`Cannot reset MFA for a ${u.status} account.`);

  await db.transaction().execute(async (trx) => {
    await trx.deleteFrom('totp_credentials').where('user_id', '=', id).execute();
    await trx.deleteFrom('webauthn_credentials').where('user_id', '=', id).execute();
    await trx.deleteFrom('recovery_codes').where('user_id', '=', id).execute();
    await trx.deleteFrom('known_devices').where('user_id', '=', id).execute();
    await revokeAllSessions(id, 'MFA_RESET', trx);
  });
  const link = await issueEnrollmentLink(id, req.auth!.userId, 'MFA_RESET');
  await sendMail({ to: u.email, subject: 'BLACK VEIL: re-register your security factors',
    text: `Security has reset your authenticator and passkeys. Re-register within 30 minutes (single use):\n${link}\n\nIf you did not request this, contact Security immediately.` });
  await audit(req, { action: 'MFA_RESET', targetType: 'user', targetId: id, metadata: { reason } });
  await raiseAlert(id, 'MFA_RESET_PERFORMED', 'HIGH', { by: req.auth!.userId });
  res.json({ ok: true });
});

adminRouter.patch('/users/:id/role', async (req, res) => {
  const id = parseId(req.params.id);
  notSelf(req, id);
  await notOwner(req, id);
  const { role, reason } = parse(z.object({
    role: z.enum(['EMPLOYEE', 'HR', 'SECURITY_ADMIN']), reason: z.string().trim().min(3).max(500),
  }).strict(), req.body);
  const u = await db.selectFrom('users').select(['role']).where('id', '=', id).executeTakeFirst();
  if (!u) throw notFound();
  if (u.role === role) throw badRequest('User already has that role.');
  await db.transaction().execute(async (trx) => {
    await trx.updateTable('users').set({ role, updated_at: new Date() }).where('id', '=', id).execute();
    await revokeAllSessions(id, 'ROLE_CHANGED', trx); // new privileges require a fresh login
  });
  await audit(req, { action: 'ROLE_CHANGED', targetType: 'user', targetId: id, metadata: { from: u.role, to: role, reason } });
  await raiseAlert(id, 'ROLE_CHANGED', 'MEDIUM', { from: u.role, to: role, by: req.auth!.userId });
  res.json({ id, role });
});
