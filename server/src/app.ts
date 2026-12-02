import express, { Router } from 'express';
import cookieParser from 'cookie-parser';
import { existsSync } from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { config } from './config/env.js';
import { csrfProtection } from './middleware/csrf.js';
import { errorHandler, noStore, notFoundHandler, requestContext, securityHeaders } from './middleware/common.js';
import { rateLimit } from './middleware/rateLimit.js';
import { loadSession, requireAuth, requireRole } from './middleware/session.js';
import { authRouter } from './modules/auth/routes.js';
import { enrollmentRouter } from './modules/enrollment/routes.js';
import { hrRouter } from './modules/employees/hrRoutes.js';
import { meRouter } from './modules/me/routes.js';
import { employeeMissionsRouter, employeeScheduleRouter } from './modules/missions/employeeRoutes.js';
import { adminRouter } from './modules/security/adminRoutes.js';
import { ownerRouter } from './modules/owner/routes.js';
import { setupRouter } from './modules/setup/routes.js';

export function createApp() {
  const app = express();
  app.disable('x-powered-by');
  app.set('trust proxy', config.TRUST_PROXY ? 1 : false);

  app.use(requestContext);
  app.use(securityHeaders);

  const api = Router();
  api.use(noStore);
  api.use(express.json({ limit: '64kb', strict: true }));
  api.use(cookieParser());
  api.use(loadSession);       // resolves session + re-checks user status on every request
  api.use(csrfProtection);    // Origin check always; token check when a session exists
  api.use(rateLimit({ name: 'api-session', limit: 300, windowSec: 60, key: (r) => r.auth?.sessionId ?? null }));

  api.get('/health', (_req, res) => { res.json({ ok: true }); });
  api.use('/auth', authRouter);
  api.use('/enrollment', enrollmentRouter);
  api.use('/setup', setupRouter);

  // Deny-by-default: every router below has an explicit role guard at mount time.
  api.use('/me/missions', requireAuth, requireRole('EMPLOYEE'), employeeMissionsRouter);
  api.use('/me/schedule', requireAuth, requireRole('EMPLOYEE'), employeeScheduleRouter);
  api.use('/me', requireAuth, meRouter);   // profile, passkeys, sessions — any role
  api.use('/hr', requireAuth, requireRole('HR'), hrRouter);                      // OWNER inherits
  api.use('/admin', requireAuth, requireRole('SECURITY_ADMIN'), adminRouter);   // OWNER inherits
  api.use('/owner', requireAuth, requireRole('OWNER'), ownerRouter);
  api.use(notFoundHandler);

  app.use('/api/v1', api);

  // Production: serve the built SPA from the same origin (no CORS needed at all).
  const webDist = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '../../web/dist');
  if (existsSync(webDist)) {
    app.use(express.static(webDist, { index: false, maxAge: '1h' }));
    app.get(/^\/(?!api\/).*/, (_req, res) => res.sendFile(path.join(webDist, 'index.html')));
  }

  app.use(notFoundHandler);
  app.use(errorHandler);
  return app;
}
