import type { NextFunction, Request, Response } from 'express';
import { config } from '../config/env.js';
import { safeEqual } from '../crypto/tokens.js';
import { forbidden } from '../lib/errors.js';

const SAFE = new Set(['GET', 'HEAD', 'OPTIONS']);

/**
 * CSRF defence in three layers:
 *  1. SameSite=Strict cookies (set in lib/cookies.ts)
 *  2. Origin must equal APP_ORIGIN on every state-changing request
 *  3. With a session: X-CSRF-Token header must equal that session's token
 * GET handlers never change state.
 */
export function csrfProtection(req: Request, _res: Response, next: NextFunction) {
  if (SAFE.has(req.method)) return next();

  const origin = req.get('origin');
  if (origin !== config.APP_ORIGIN) return next(forbidden('Cross-origin request blocked.'));
  const fetchSite = req.get('sec-fetch-site');
  if (fetchSite && fetchSite !== 'same-origin') return next(forbidden('Cross-site request blocked.'));

  if (req.auth) {
    const header = req.get('x-csrf-token');
    if (!header || !safeEqual(header, req.auth.csrfToken)) return next(forbidden('Invalid CSRF token.'));
  }
  next();
}
