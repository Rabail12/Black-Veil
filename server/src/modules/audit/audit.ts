import type { Request } from 'express';
import { db } from '../../db/client.js';
import type { Role } from '../../db/types.js';
import { logger } from '../../lib/logger.js';

export interface AuditEntry {
  action: string;
  outcome?: 'SUCCESS' | 'DENIED' | 'FAILURE';
  targetType?: string;
  targetId?: string | null;
  /** Never put secrets, tokens, passwords or decrypted mission content here. */
  metadata?: Record<string, unknown>;
  actorId?: string | null;
  actorRole?: Role | null;
}

/**
 * Append to the tamper-evident audit log. Written on its own connection (not the
 * caller's transaction) so DENIED events survive a rolled-back request.
 * Hash chaining and immutability are enforced by database triggers.
 */
export async function audit(req: Request | null, entry: AuditEntry): Promise<void> {
  try {
    await db.insertInto('audit_log').values({
      request_id: req?.requestId ?? null,
      actor_id: entry.actorId !== undefined ? entry.actorId : req?.auth?.userId ?? null,
      actor_role: entry.actorRole !== undefined ? entry.actorRole : req?.auth?.role ?? null,
      action: entry.action,
      target_type: entry.targetType ?? null,
      target_id: entry.targetId ?? null,
      outcome: entry.outcome ?? 'SUCCESS',
      ip: req?.ip ?? null,
      metadata: entry.metadata ? JSON.stringify(entry.metadata) : null,
    }).execute();
  } catch (err) {
    // An audit failure must be loud; it's an operational incident.
    logger.error({ err, action: entry.action }, 'AUDIT WRITE FAILED');
    throw err;
  }
}

export async function raiseAlert(
  userId: string | null,
  type: string,
  severity: 'LOW' | 'MEDIUM' | 'HIGH',
  details: Record<string, unknown> = {},
): Promise<void> {
  await db.insertInto('security_alerts').values({
    user_id: userId, type, severity, details: JSON.stringify(details),
  }).execute();
  logger.warn({ userId, type, severity }, 'security alert raised');
}
