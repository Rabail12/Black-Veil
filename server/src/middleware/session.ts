import type { NextFunction, Request, Response } from 'express';
import { sql } from 'kysely';
import { config } from '../config/env.js';
import { db } from '../db/client.js';
import type { Role } from '../db/types.js';
import { sha256 } from '../crypto/tokens.js';
import { clearCookie } from '../lib/cookies.js';
import { forbidden, unauthorized } from '../lib/errors.js';
import { audit } from '../modules/audit/audit.js';
import { revokeAllSessions } from '../modules/auth/sessions.js';

/**
 * Resolve the session cookie on EVERY request, straight from Postgres (no cache):
 *  - session must exist, not be revoked, and be within idle + absolute lifetime
 *  - the user's CURRENT status must be ACTIVE (so suspension bites on the next request)
 *  - role comes from the users table, never from the client
 */
export async function loadSession(req: Request, res: Response, next: NextFunction) {
  const token = req.cookies?.[config.cookies.session];
  if (typeof token !== 'string' || token.length < 20 || token.length > 100) return next();

  const row = await db.selectFrom('sessions as s')
    .innerJoin('users as u', 'u.id', 's.user_id')
    .select(['s.id', 's.user_id', 's.csrf_token', 's.reauth_at', 's.abs_expires_at', 's.last_seen_at',
      'u.role', 'u.status', 'u.employee_code', 'u.email'])
    .where('s.token_hash', '=', sha256(token))
    .where('s.revoked_at', 'is', null)
    .where('s.idle_expires_at', '>', sql<Date>`now()`)
    .where('s.abs_expires_at', '>', sql<Date>`now()`)
    .executeTakeFirst();

  if (!row) {
    clearCookie(res, config.cookies.session);
    return next();
  }

  if (row.status !== 'ACTIVE') {
    await revokeAllSessions(row.user_id, `STATUS_${row.status}`);
    clearCookie(res, config.cookies.session);
    await audit(req, { action: 'SESSION_REJECTED_INACTIVE', outcome: 'DENIED', actorId: row.user_id,
      actorRole: row.role, metadata: { status: row.status } });
    return next(unauthorized('Your session has ended.'));
  }

  // Slide the idle timeout (throttled to one write per minute per session).
  if (Date.now() - row.last_seen_at.getTime() > 60_000) {
    await db.updateTable('sessions').set({
      last_seen_at: sql<Date>`now()` as unknown as Date,
      idle_expires_at: sql<Date>`LEAST(abs_expires_at, now() + make_interval(mins => ${config.SESSION_IDLE_MINUTES}::int))` as unknown as Date,
    }).where('id', '=', row.id).execute();
  }

  req.auth = {
    sessionId: row.id, userId: row.user_id, role: row.role, employeeCode: row.employee_code,
    email: row.email, csrfToken: row.csrf_token, reauthAt: row.reauth_at, absExpiresAt: row.abs_expires_at,
  };
  next();
}

export function requireAuth(req: Request, _res: Response, next: NextFunction) {
  if (!req.auth) return next(unauthorized());
  next();
}

/**
 * Deny-by-default role guard. Denials are audited (useful for spotting probing).
 * The OWNER inherits HR and SECURITY_ADMIN powers, but not EMPLOYEE routes
 * (the owner has no missions of their own).
 */
export function requireRole(...roles: Role[]) {
  return async (req: Request, _res: Response, next: NextFunction) => {
    if (!req.auth) return next(unauthorized());
    const ownerInherits = req.auth.role === 'OWNER' && roles.some((r) => r === 'HR' || r === 'SECURITY_ADMIN');
    if (!roles.includes(req.auth.role) && !ownerInherits) {
      await audit(req, { action: 'ACCESS_DENIED_ROLE', outcome: 'DENIED',
        metadata: { path: req.originalUrl.slice(0, 200), method: req.method, required: roles } });
      return next(forbidden());
    }
    next();
  };
}

/** Sensitive self-service actions need a passkey verification within the last 5 minutes. */
export function requireRecentReauth(req: Request, _res: Response, next: NextFunction) {
  const at = req.auth?.reauthAt;
  if (!at || Date.now() - at.getTime() > 5 * 60_000) {
    return next(forbidden('Please confirm with your passkey to continue.'));
  }
  next();
}
