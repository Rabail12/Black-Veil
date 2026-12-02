import { Router, type Request } from 'express';
import { z } from 'zod';
import { db } from '../../db/client.js';
import type { UserStatus } from '../../db/types.js';
import { aad, decrypt } from '../../crypto/encryption.js';
import { conflict, forbidden, notFound, parse, parseId } from '../../lib/errors.js';
import { sendMail } from '../../lib/mailer.js';
import { audit, raiseAlert } from '../audit/audit.js';
import { revokeAllSessions } from '../auth/sessions.js';
import { createInvitedUser, issueEnrollmentLink } from '../employees/service.js';

/**
 * OWNER-only: manage staff (HR / Security Admin) and hand over ownership.
 * Employees are managed through the HR routes, which the owner can also use.
 */
export const ownerRouter = Router();

const STAFF = ['HR', 'SECURITY_ADMIN'] as const;

ownerRouter.get('/staff', async (_req, res) => {
  const rows = await db.selectFrom('users')
    .select(['id', 'employee_code', 'email', 'full_name_enc', 'role', 'status', 'created_at', 'status_reason'])
    .where('role', 'in', ['HR', 'SECURITY_ADMIN', 'OWNER']).orderBy('created_at').execute();
  res.json(rows.map((u) => ({
    id: u.id, employeeCode: u.employee_code, email: u.email, role: u.role, status: u.status,
    fullName: decrypt(u.full_name_enc, aad('users', 'full_name', u.id)), createdAt: u.created_at, statusReason: u.status_reason,
  })));
});

ownerRouter.post('/staff', async (req, res) => {
  const b = parse(z.object({
    email: z.string().trim().email().max(254),
    fullName: z.string().trim().min(2).max(120),
    role: z.enum(STAFF),
  }).strict(), req.body);
  const u = await createInvitedUser({ ...b, createdBy: req.auth!.userId });
  await audit(req, { action: 'STAFF_CREATED', targetType: 'user', targetId: u.id, metadata: { role: b.role } });
  res.status(201).json({ id: u.id, employeeCode: u.employeeCode });
});

async function loadStaff(id: string) {
  const u = await db.selectFrom('users').select(['id', 'email', 'employee_code', 'role', 'status'])
    .where('id', '=', id).where('role', 'in', [...STAFF]).executeTakeFirst();
  if (!u) throw notFound();
  return u;
}

async function staffTransition(req: Request, from: UserStatus[], to: UserStatus, action: string, reason: string | null) {
  const u = await loadStaff(parseId(req.params.id));
  if (!from.includes(u.status)) throw conflict(`Cannot change status from ${u.status} to ${to}.`);
  const revoked = await db.transaction().execute(async (trx) => {
    await trx.updateTable('users').set({
      status: to, status_changed_at: new Date(), status_changed_by: req.auth!.userId, status_reason: reason, updated_at: new Date(),
    }).where('id', '=', u.id).execute();
    return to === 'ACTIVE' ? 0 : revokeAllSessions(u.id, to, trx);
  });
  await audit(req, { action, targetType: 'user', targetId: u.id, metadata: { from: u.status, to, reason, sessionsRevoked: revoked } });
  return u;
}

const Reason = z.object({ reason: z.string().trim().min(3).max(500) }).strict();

ownerRouter.post('/staff/:id/approve', async (req, res) => {
  const u = await staffTransition(req, ['PENDING_APPROVAL'], 'ACTIVE', 'STAFF_APPROVED', null);
  await sendMail({ to: u.email, subject: 'BLACK VEIL: account activated', text: 'Your account has been approved. You can now sign in.' });
  res.json({ ok: true });
});
ownerRouter.post('/staff/:id/suspend', async (req, res) => {
  const { reason } = parse(Reason, req.body);
  await staffTransition(req, ['ACTIVE', 'PENDING_APPROVAL'], 'SUSPENDED', 'STAFF_SUSPENDED', reason);
  res.json({ ok: true });
});
ownerRouter.post('/staff/:id/reactivate', async (req, res) => {
  await staffTransition(req, ['SUSPENDED'], 'ACTIVE', 'STAFF_REACTIVATED', null);
  res.json({ ok: true });
});
ownerRouter.post('/staff/:id/reinvite', async (req, res) => {
  const u = await loadStaff(parseId(req.params.id));
  if (u.status !== 'INVITED') throw conflict('Only staff who have not completed enrollment can be re-invited.');
  const link = await issueEnrollmentLink(u.id, req.auth!.userId, 'ENROLLMENT');
  await sendMail({ to: u.email, subject: 'BLACK VEIL: your enrollment invitation',
    text: `Employee code: ${u.employee_code}\nComplete enrollment within 72 hours (single use):\n${link}` });
  await audit(req, { action: 'STAFF_REINVITED', targetType: 'user', targetId: u.id });
  res.json({ ok: true });
});

/**
 * Hand ownership to another ACTIVE user. The current owner is demoted first, then the
 * target promoted, in one transaction (the single-owner index forbids two owners).
 * Both users must sign in again so their sessions pick up the new roles.
 */
ownerRouter.post('/transfer', async (req, res) => {
  const b = parse(z.object({
    targetUserId: z.string().uuid(),
    myNewRole: z.enum(['HR', 'SECURITY_ADMIN', 'EMPLOYEE']).default('HR'),
    reason: z.string().trim().min(3).max(500),
  }).strict(), req.body);
  if (b.targetUserId === req.auth!.userId) throw forbidden('You already own the system.');
  const target = await db.selectFrom('users').select(['id', 'email', 'status', 'role'])
    .where('id', '=', b.targetUserId).executeTakeFirst();
  if (!target) throw notFound();
  if (target.status !== 'ACTIVE') throw conflict('Ownership can only go to an ACTIVE account.');

  await db.transaction().execute(async (trx) => {
    await trx.updateTable('users').set({ role: b.myNewRole, updated_at: new Date() }).where('id', '=', req.auth!.userId).execute();
    await trx.updateTable('users').set({ role: 'OWNER', updated_at: new Date() }).where('id', '=', target.id).execute();
    await revokeAllSessions(req.auth!.userId, 'OWNERSHIP_TRANSFERRED', trx);
    await revokeAllSessions(target.id, 'OWNERSHIP_TRANSFERRED', trx);
  });
  await audit(req, { action: 'OWNERSHIP_TRANSFERRED', targetType: 'user', targetId: target.id,
    metadata: { fromRole: target.role, previousOwnerNewRole: b.myNewRole, reason: b.reason } });
  await raiseAlert(target.id, 'OWNERSHIP_TRANSFERRED', 'HIGH', { from: req.auth!.userId });
  await sendMail({ to: target.email, subject: 'BLACK VEIL: you are now the system owner',
    text: 'Ownership of BLACK VEIL has been transferred to you. Sign in again to use owner controls.' });
  res.json({ ok: true, message: 'Ownership transferred. You have been signed out.' });
});
