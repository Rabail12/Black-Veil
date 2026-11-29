import pino from 'pino';
import { config } from '../config/env.js';

/** Structured logger. Anything that could be a secret is redacted at the source. */
export const logger = pino({
  level: config.isTest ? 'silent' : config.LOG_LEVEL,
  redact: {
    paths: [
      'password', '*.password', '*.newPassword', '*.currentPassword',
      '*.code', '*.recoveryCode', '*.token', '*.secret',
      'req.headers.cookie', 'req.headers.authorization', 'req.headers["x-csrf-token"]',
      'res.headers["set-cookie"]',
    ],
    censor: '[REDACTED]',
  },
});
