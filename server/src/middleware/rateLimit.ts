import type { NextFunction, Request, Response } from 'express';
import { sql } from 'kysely';
import { db } from '../db/client.js';
import { AppError } from '../lib/errors.js';
import { logger } from '../lib/logger.js';

/**
 * Fixed-window rate limiter stored in Postgres (atomic upsert), so limits hold
 * across multiple API instances and no extra infrastructure is needed.
 * Fails CLOSED: if the limiter can't be checked, the request is refused.
 */
export async function hit(key: string, limit: number, windowSec: number): Promise<{ allowed: boolean; retryAfter: number }> {
  const res = await sql<{ count: number; retry: number }>`
    INSERT INTO rate_limits (key, count, window_start) VALUES (${key}, 1, now())
    ON CONFLICT (key) DO UPDATE SET
      count = CASE WHEN rate_limits.window_start < now() - make_interval(secs => ${windowSec}::int)
                   THEN 1 ELSE rate_limits.count + 1 END,
      window_start = CASE WHEN rate_limits.window_start < now() - make_interval(secs => ${windowSec}::int)
                   THEN now() ELSE rate_limits.window_start END
    RETURNING count,
      GREATEST(1, ceil(extract(epoch FROM (window_start + make_interval(secs => ${windowSec}::int) - now()))))::int AS retry
  `.execute(db);
  const row = res.rows[0]!;
  return { allowed: row.count <= limit, retryAfter: row.retry };
}

export interface LimitRule {
  name: string;
  limit: number;
  windowSec: number;
  /** Defaults to client IP. Return null to skip this rule for the request. */
  key?: (req: Request) => string | null;
}

export function rateLimit(...rules: LimitRule[]) {
  return async (req: Request, res: Response, next: NextFunction) => {
    try {
      for (const rule of rules) {
        const k = rule.key ? rule.key(req) : `ip:${req.ip}`;
        if (k === null) continue;
        const r = await hit(`${rule.name}:${k}`, rule.limit, rule.windowSec);
        if (!r.allowed) {
          res.setHeader('Retry-After', String(r.retryAfter));
          return next(new AppError(429, 'RATE_LIMITED', 'Too many requests. Try again later.'));
        }
      }
      next();
    } catch (err) {
      logger.error({ err }, 'rate limiter unavailable — failing closed');
      next(new AppError(503, 'UNAVAILABLE', 'Service temporarily unavailable.'));
    }
  };
}
