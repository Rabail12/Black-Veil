import { Router, type Request } from 'express';
import { randomUUID } from 'node:crypto';
import { z } from 'zod';
import { db, withRls } from '../../db/client.js';
import type { UserStatus } from '../../db/types.js';
import { aad, decrypt, decryptNullable, encrypt, encryptNullable } from '../../crypto/encryption.js';
import { badRequest, conflict, notFound, parse, parseId } from '../../lib/errors.js';
import { audit } from '../audit/audit.js';
import { revokeAllSessions } from '../auth/sessions.js';
import { createInvitedUser, issueEnrollmentLink } from './service.js';
import { sendMail } from '../../lib/mailer.js';

/**
 * HR Personnel: employee lifecycle, missions and schedules.
 * HR manages EMPLOYEE accounts only; staff accounts (HR / Security Admin) are
 * created and approved via the server-side CLI (separation of duties).
 * HR never sees or touches credentials.
 */
export const hrRouter = Router();

const actor = (req: Request) => ({ userId: req.auth!.userId, role: req.auth!.role });

// ─────────────────────────────── Employees ───────────────────────────────

const StatusEnum = z.enum(['INVITED', 'PENDING_APPROVAL', 'ACTIVE', 'SUSPENDED', 'DEACTIVATED']);

hrRouter.get('/employees', async (req, res) => {
  const q = parse(z.object({ status: StatusEnum.optional(), page: z.coerce.number().int().min(1).max(1000).default(1) }).strict(), req.query);
  let query = db.selectFrom('users')
    .select(['id', 'employee_code', 'email', 'full_name_enc', 'status', 'created_at', 'status_changed_at', 'status_reason'])
    .where('role', '=', 'EMPLOYEE');
  if (q.status) query = query.where('status', '=', q.status);
  const rows = await query.orderBy('created_at', 'desc').limit(50).offset((q.page - 1) * 50).execute();
  res.json(rows.map((u) => ({
    id: u.id, employeeCode: u.employee_code, email: u.email, status: u.status,
    fullName: decrypt(u.full_name_enc, aad('users', 'full_name', u.id)),
    createdAt: u.created_at, statusChangedAt: u.status_changed_at, statusReason: u.status_reason,
  })));
});

hrRouter.post('/employees', async (req, res) => {
  const body = parse(z.object({
    email: z.string().trim().email().max(254),
    fullName: z.string().trim().min(2).max(120),
  }).strict(), req.body);
  const created = await createInvitedUser({ ...body, role: 'EMPLOYEE', createdBy: req.auth!.userId });
  await audit(req, { action: 'EMPLOYEE_CREATED', targetType: 'user', targetId: created.id,
    metadata: { employeeCode: created.employeeCode } });
  res.status(201).json({ id: created.id, employeeCode: created.employeeCode, status: 'INVITED' });
});

async function loadEmployee(id: string) {
  const u = await db.selectFrom('users').selectAll().where('id', '=', id).where('role', '=', 'EMPLOYEE').executeTakeFirst();
  if (!u) throw notFound();
  return u;
}

hrRouter.get('/employees/:id', async (req, res) => {
  const u = await loadEmployee(parseId(req.params.id));
  const missions = await withRls(actor(req), (trx) => trx.selectFrom('missions')
    .select((eb) => eb.fn.countAll<string>().as('n')).where('assignee_id', '=', u.id).executeTakeFirstOrThrow());
  res.json({
    id: u.id, employeeCode: u.employee_code, email: u.email, status: u.status,
    fullName: decrypt(u.full_name_enc, aad('users', 'full_name', u.id)),
    createdAt: u.created_at, statusChangedAt: u.status_changed_at, statusReason: u.status_reason,
    missionCount: Number(missions.n),
  });
});

/** Single guarded status transition: atomic, audited, and revokes sessions when access is removed. */
async function transition(req: Request, from: UserStatus[], to: UserStatus, action: string, reason: string | null) {
  const id = parseId(req.params.id);
  const u = await loadEmployee(id);
  if (!from.includes(u.status)) throw conflict(`Cannot change status from ${u.status} to ${to}.`);
  const revoked = await db.transaction().execute(async (trx) => {
    const r = await trx.updateTable('users').set({
      status: to, status_changed_at: new Date(), status_changed_by: req.auth!.userId, status_reason: reason, updated_at: new Date(),
    }).where('id', '=', id).where('role', '=', 'EMPLOYEE').where('status', 'in', from).executeTakeFirst();
    if (Number(r.numUpdatedRows) !== 1) throw conflict('Status changed concurrently; reload and retry.');
    if (to === 'SUSPENDED' || to === 'DEACTIVATED') {
      // Same transaction as the status change: there is no window where the old sessions still work.
      await trx.deleteFrom('enrollment_sessions').where('user_id', '=', id).execute();
      return revokeAllSessions(id, to, trx);
    }
    return 0;
  });
  await audit(req, { action, targetType: 'user', targetId: id, metadata: { from: u.status, to, reason, sessionsRevoked: revoked } });
  return { id, status: to, sessionsRevoked: revoked, email: u.email };
}

const Reason = z.object({ reason: z.string().trim().min(3).max(500) }).strict();
const OptionalReason = z.object({ reason: z.string().trim().max(500).optional() }).strict();

hrRouter.post('/employees/:id/approve', async (req, res) => {
  parse(OptionalReason, req.body ?? {});
  const r = await transition(req, ['PENDING_APPROVAL'], 'ACTIVE', 'EMPLOYEE_APPROVED', null);
  await sendMail({ to: r.email, subject: 'BLACK VEIL: account activated', text: 'HR has approved your account. You can now sign in.' });
  res.json({ id: r.id, status: r.status });
});

hrRouter.post('/employees/:id/suspend', async (req, res) => {
  const { reason } = parse(Reason, req.body);
  const r = await transition(req, ['ACTIVE', 'PENDING_APPROVAL'], 'SUSPENDED', 'EMPLOYEE_SUSPENDED', reason);
  res.json({ id: r.id, status: r.status, sessionsRevoked: r.sessionsRevoked });
});

hrRouter.post('/employees/:id/reactivate', async (req, res) => {
  const { reason } = parse(OptionalReason, req.body ?? {});
  const r = await transition(req, ['SUSPENDED'], 'ACTIVE', 'EMPLOYEE_REACTIVATED', reason ?? null);
  res.json({ id: r.id, status: r.status });
});

hrRouter.post('/employees/:id/deactivate', async (req, res) => {
  const { reason } = parse(Reason, req.body);
  const r = await transition(req, ['INVITED', 'PENDING_APPROVAL', 'ACTIVE', 'SUSPENDED'], 'DEACTIVATED', 'EMPLOYEE_DEACTIVATED', reason);
  res.json({ id: r.id, status: r.status, sessionsRevoked: r.sessionsRevoked });
});

hrRouter.post('/employees/:id/reinvite', async (req, res) => {
  const u = await loadEmployee(parseId(req.params.id));
  if (u.status !== 'INVITED') throw conflict('Only employees who have not completed enrollment can be re-invited.');
  const link = await issueEnrollmentLink(u.id, req.auth!.userId, 'ENROLLMENT');
  await sendMail({ to: u.email, subject: 'BLACK VEIL: your enrollment invitation',
    text: `Employee code: ${u.employee_code}\nComplete enrollment within 72 hours (single use):\n${link}` });
  await audit(req, { action: 'EMPLOYEE_REINVITED', targetType: 'user', targetId: u.id });
  res.json({ ok: true });
});

// ─────────────────────────────── Missions ───────────────────────────────

const iso = z.coerce.date();
const ClassificationEnum = z.enum(['CONFIDENTIAL', 'SECRET', 'TOP_SECRET']);

async function assertAssignable(employeeId: string) {
  const u = await db.selectFrom('users').select(['role', 'status']).where('id', '=', employeeId).executeTakeFirst();
  if (!u || u.role !== 'EMPLOYEE' || u.status === 'DEACTIVATED') throw badRequest('Assignee must be a non-deactivated employee.');
}

hrRouter.get('/missions', async (req, res) => {
  const q = parse(z.object({
    assigneeId: z.string().uuid().optional(),
    status: z.enum(['ASSIGNED', 'ACKNOWLEDGED', 'IN_PROGRESS', 'COMPLETED', 'CANCELLED']).optional(),
  }).strict(), req.query);
  const rows = await withRls(actor(req), (trx) => {
    let query = trx.selectFrom('missions as m').innerJoin('users as u', 'u.id', 'm.assignee_id')
      .select(['m.id', 'm.codename', 'm.classification', 'm.status', 'm.starts_at', 'm.due_at', 'm.assignee_id', 'u.employee_code', 'm.updated_at']);
    if (q.assigneeId) query = query.where('m.assignee_id', '=', q.assigneeId);
    if (q.status) query = query.where('m.status', '=', q.status);
    return query.orderBy('m.created_at', 'desc').limit(200).execute();
  });
  res.json(rows.map((m) => ({ id: m.id, codename: m.codename, classification: m.classification, status: m.status,
    startsAt: m.starts_at, dueAt: m.due_at, assigneeId: m.assignee_id, assigneeCode: m.employee_code, updatedAt: m.updated_at })));
});

const MissionCreate = z.object({
  assigneeId: z.string().uuid(),
  codename: z.string().trim().min(1).max(80),
  briefing: z.string().trim().min(1).max(20_000),
  classification: ClassificationEnum,
  startsAt: iso.optional(),
  dueAt: iso.optional(),
}).strict();

hrRouter.post('/missions', async (req, res) => {
  const b = parse(MissionCreate, req.body);
  if (b.startsAt && b.dueAt && b.dueAt < b.startsAt) throw badRequest('dueAt must be after startsAt.');
  await assertAssignable(b.assigneeId);
  const id = randomUUID();
  await withRls(actor(req), (trx) => trx.insertInto('missions').values({
    id, assignee_id: b.assigneeId, codename: b.codename, classification: b.classification,
    briefing_enc: encrypt(b.briefing, aad('missions', 'briefing', id)),
    starts_at: b.startsAt ?? null, due_at: b.dueAt ?? null, created_by: req.auth!.userId,
  }).execute());
  await audit(req, { action: 'MISSION_CREATED', targetType: 'mission', targetId: id,
    metadata: { assigneeId: b.assigneeId, classification: b.classification } });
  res.status(201).json({ id });
});

hrRouter.get('/missions/:id', async (req, res) => {
  const id = parseId(req.params.id);
  const m = await withRls(actor(req), (trx) => trx.selectFrom('missions').selectAll().where('id', '=', id).executeTakeFirst());
  if (!m) throw notFound();
  await audit(req, { action: 'MISSION_VIEWED', targetType: 'mission', targetId: id });
  res.json({ id: m.id, assigneeId: m.assignee_id, codename: m.codename, classification: m.classification, status: m.status,
    briefing: decrypt(m.briefing_enc, aad('missions', 'briefing', m.id)),
    startsAt: m.starts_at, dueAt: m.due_at, createdAt: m.created_at, updatedAt: m.updated_at });
});

hrRouter.patch('/missions/:id', async (req, res) => {
  const id = parseId(req.params.id);
  const b = parse(MissionCreate.partial().extend({ status: z.enum(['ASSIGNED', 'CANCELLED']).optional() }).strict(), req.body);
  if (Object.keys(b).length === 0) throw badRequest('Nothing to update.');
  if (b.assigneeId) await assertAssignable(b.assigneeId);
  const updated = await withRls(actor(req), async (trx) => {
    const r = await trx.updateTable('missions').set({
      ...(b.assigneeId ? { assignee_id: b.assigneeId } : {}),
      ...(b.codename ? { codename: b.codename } : {}),
      ...(b.briefing ? { briefing_enc: encrypt(b.briefing, aad('missions', 'briefing', id)) } : {}),
      ...(b.classification ? { classification: b.classification } : {}),
      ...(b.startsAt !== undefined ? { starts_at: b.startsAt } : {}),
      ...(b.dueAt !== undefined ? { due_at: b.dueAt } : {}),
      ...(b.status ? { status: b.status } : {}),
      updated_at: new Date(),
    }).where('id', '=', id).executeTakeFirst();
    if (b.assigneeId) {
      // Schedule entries tied to this mission must follow (or be detached from) the old assignee.
      await trx.updateTable('schedule_entries').set({ mission_id: null })
        .where('mission_id', '=', id).where('employee_id', '!=', b.assigneeId).execute();
    }
    return Number(r.numUpdatedRows);
  });
  if (updated !== 1) throw notFound();
  await audit(req, { action: 'MISSION_UPDATED', targetType: 'mission', targetId: id,
    metadata: { fields: Object.keys(b).filter((k) => k !== 'briefing').concat(b.briefing ? ['briefing'] : []) } });
  res.json({ id });
});

hrRouter.delete('/missions/:id', async (req, res) => {
  const id = parseId(req.params.id);
  const n = await withRls(actor(req), async (trx) => Number((await trx.updateTable('missions')
    .set({ status: 'CANCELLED', updated_at: new Date() }).where('id', '=', id).executeTakeFirst()).numUpdatedRows));
  if (n !== 1) throw notFound();
  await audit(req, { action: 'MISSION_CANCELLED', targetType: 'mission', targetId: id });
  res.status(204).end();
});

// ─────────────────────────────── Schedule ───────────────────────────────

const ScheduleCreate = z.object({
  employeeId: z.string().uuid(),
  missionId: z.string().uuid().nullable().optional(),
  startsAt: iso,
  endsAt: iso,
  title: z.string().trim().min(1).max(200),
  location: z.string().trim().max(200).optional(),
  notes: z.string().trim().max(2000).optional(),
}).strict();

hrRouter.get('/schedule', async (req, res) => {
  const q = parse(z.object({ employeeId: z.string().uuid(), from: iso.optional(), to: iso.optional() }).strict(), req.query);
  const from = q.from ?? new Date(Date.now() - 86400_000);
  const to = q.to ?? new Date(from.getTime() + 31 * 86400_000);
  const rows = await withRls(actor(req), (trx) => trx.selectFrom('schedule_entries').selectAll()
    .where('employee_id', '=', q.employeeId).where('ends_at', '>', from).where('starts_at', '<', to)
    .orderBy('starts_at').limit(500).execute());
  res.json(rows.map((s) => ({
    id: s.id, employeeId: s.employee_id, missionId: s.mission_id, startsAt: s.starts_at, endsAt: s.ends_at,
    title: decrypt(s.title_enc, aad('schedule_entries', 'title', s.id)),
    location: decryptNullable(s.location_enc, aad('schedule_entries', 'location', s.id)),
    notes: decryptNullable(s.notes_enc, aad('schedule_entries', 'notes', s.id)),
  })));
});

hrRouter.post('/schedule', async (req, res) => {
  const b = parse(ScheduleCreate, req.body);
  if (b.endsAt <= b.startsAt) throw badRequest('endsAt must be after startsAt.');
  await assertAssignable(b.employeeId);
  const id = randomUUID();
  try {
    await withRls(actor(req), (trx) => trx.insertInto('schedule_entries').values({
      id, employee_id: b.employeeId, mission_id: b.missionId ?? null, starts_at: b.startsAt, ends_at: b.endsAt,
      title_enc: encrypt(b.title, aad('schedule_entries', 'title', id)),
      location_enc: encryptNullable(b.location, aad('schedule_entries', 'location', id)),
      notes_enc: encryptNullable(b.notes, aad('schedule_entries', 'notes', id)),
      created_by: req.auth!.userId,
    }).execute());
  } catch (e) {
    if ((e as { code?: string }).code === '23514') throw badRequest('The linked mission must be assigned to the same employee.');
    throw e;
  }
  await audit(req, { action: 'SCHEDULE_CREATED', targetType: 'schedule_entry', targetId: id, metadata: { employeeId: b.employeeId } });
  res.status(201).json({ id });
});

hrRouter.delete('/schedule/:id', async (req, res) => {
  const id = parseId(req.params.id);
  const n = await withRls(actor(req), async (trx) =>
    Number((await trx.deleteFrom('schedule_entries').where('id', '=', id).executeTakeFirst()).numDeletedRows));
  if (n !== 1) throw notFound();
  await audit(req, { action: 'SCHEDULE_DELETED', targetType: 'schedule_entry', targetId: id });
  res.status(204).end();
});
