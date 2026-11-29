import { Router } from 'express';
import { z } from 'zod';
import { withRls } from '../../db/client.js';
import type { MissionStatus } from '../../db/types.js';
import { aad, decrypt, decryptNullable } from '../../crypto/encryption.js';
import { badRequest, conflict, notFound, parse, parseId } from '../../lib/errors.js';
import { audit } from '../audit/audit.js';

/**
 * Employee views. Isolation is enforced twice:
 *  1. every query filters on assignee_id = session user (never a client-supplied id)
 *  2. Postgres RLS (withRls) refuses other employees' rows even if (1) had a bug
 * A mission that exists but belongs to someone else returns 404, exactly like a missing one.
 */
export const employeeMissionsRouter = Router();   // mounted at /me/missions
export const employeeScheduleRouter = Router();   // mounted at /me/schedule

const actor = (req: Express.Request) => ({ userId: req.auth!.userId, role: req.auth!.role });

employeeMissionsRouter.get('/', async (req, res) => {
  const rows = await withRls(actor(req), (trx) => trx.selectFrom('missions')
    .select(['id', 'codename', 'classification', 'status', 'starts_at', 'due_at', 'updated_at'])
    .where('assignee_id', '=', req.auth!.userId)
    .where('status', '!=', 'CANCELLED')
    .orderBy('due_at', 'asc')
    .execute());
  res.json(rows.map((m) => ({ id: m.id, codename: m.codename, classification: m.classification, status: m.status,
    startsAt: m.starts_at, dueAt: m.due_at, updatedAt: m.updated_at })));
});

employeeMissionsRouter.get('/:id', async (req, res) => {
  const id = parseId(req.params.id);
  const m = await withRls(actor(req), (trx) => trx.selectFrom('missions').selectAll()
    .where('id', '=', id).where('assignee_id', '=', req.auth!.userId).executeTakeFirst());
  if (!m || m.status === 'CANCELLED') {
    // Possible IDOR probing — recorded for Security review.
    await audit(req, { action: 'MISSION_ACCESS_DENIED', outcome: 'DENIED', targetType: 'mission', targetId: id });
    throw notFound();
  }
  await audit(req, { action: 'MISSION_VIEWED', targetType: 'mission', targetId: id });
  res.json({
    id: m.id, codename: m.codename, classification: m.classification, status: m.status,
    briefing: decrypt(m.briefing_enc, aad('missions', 'briefing', m.id)),
    startsAt: m.starts_at, dueAt: m.due_at, createdAt: m.created_at, updatedAt: m.updated_at,
  });
});

/** Employees may only move a mission forward along this path. */
const TRANSITIONS: Record<string, MissionStatus> = {
  ACKNOWLEDGED: 'ASSIGNED',
  IN_PROGRESS: 'ACKNOWLEDGED',
  COMPLETED: 'IN_PROGRESS',
};

employeeMissionsRouter.patch('/:id/status', async (req, res) => {
  const id = parseId(req.params.id);
  const { status } = parse(z.object({ status: z.enum(['ACKNOWLEDGED', 'IN_PROGRESS', 'COMPLETED']) }).strict(), req.body);
  const from = TRANSITIONS[status]!;
  const result = await withRls(actor(req), async (trx) => {
    const current = await trx.selectFrom('missions').select('status')
      .where('id', '=', id).where('assignee_id', '=', req.auth!.userId).executeTakeFirst();
    if (!current || current.status === 'CANCELLED') return 'NOT_FOUND' as const;
    const r = await trx.updateTable('missions').set({ status, updated_at: new Date() })
      .where('id', '=', id).where('assignee_id', '=', req.auth!.userId).where('status', '=', from)
      .executeTakeFirst();
    return Number(r.numUpdatedRows) === 1 ? 'OK' as const : current.status;
  });
  if (result === 'NOT_FOUND') {
    await audit(req, { action: 'MISSION_ACCESS_DENIED', outcome: 'DENIED', targetType: 'mission', targetId: id });
    throw notFound();
  }
  if (result !== 'OK') throw conflict(`Cannot move a mission from ${result} to ${status}.`);
  await audit(req, { action: 'MISSION_STATUS_CHANGED', targetType: 'mission', targetId: id, metadata: { from, to: status } });
  res.json({ id, status });
});

const ScheduleQuery = z.object({
  from: z.coerce.date().optional(),
  to: z.coerce.date().optional(),
}).strict();

employeeScheduleRouter.get('/', async (req, res) => {
  const q = parse(ScheduleQuery, req.query);
  const from = q.from ?? startOfToday();
  const to = q.to ?? new Date(from.getTime() + 7 * 86400_000);
  if (to <= from) throw badRequest('"to" must be after "from".');
  if (to.getTime() - from.getTime() > 31 * 86400_000) throw badRequest('Range may not exceed 31 days.');

  const rows = await withRls(actor(req), (trx) => trx.selectFrom('schedule_entries as s')
    .leftJoin('missions as m', 'm.id', 's.mission_id')
    .select(['s.id', 's.starts_at', 's.ends_at', 's.title_enc', 's.location_enc', 's.notes_enc', 's.mission_id', 'm.codename'])
    .where('s.employee_id', '=', req.auth!.userId)
    .where('s.ends_at', '>', from).where('s.starts_at', '<', to)
    .orderBy('s.starts_at').execute());

  res.json(rows.map((s) => ({
    id: s.id, startsAt: s.starts_at, endsAt: s.ends_at,
    title: decrypt(s.title_enc, aad('schedule_entries', 'title', s.id)),
    location: decryptNullable(s.location_enc, aad('schedule_entries', 'location', s.id)),
    notes: decryptNullable(s.notes_enc, aad('schedule_entries', 'notes', s.id)),
    missionId: s.mission_id, missionCodename: s.codename,
  })));
});

function startOfToday(): Date {
  const d = new Date();
  d.setHours(0, 0, 0, 0);
  return d;
}
