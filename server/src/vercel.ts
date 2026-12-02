import type { IncomingMessage, ServerResponse } from 'node:http';
import { waitUntil } from '@vercel/functions';
import { createApp } from './app.js';
import { housekeeping } from './housekeeping.js';
import { logger } from './lib/logger.js';

/**
 * Vercel serverless entry point. The same Express app as server.ts; instead of a
 * timer (serverless has none), ~2% of requests trigger cleanup after responding.
 */
const app = createApp();

export default function handler(req: IncomingMessage, res: ServerResponse) {
  if (Math.random() < 0.02) {
    waitUntil(housekeeping().catch((err) => logger.error({ err }, 'housekeeping failed')));
  }
  return app(req as never, res as never);
}
