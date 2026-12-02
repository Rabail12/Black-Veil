import { z } from 'zod';

/**
 * All configuration is read once, validated, and frozen. The process refuses to
 * start with missing or weak secrets (fail fast rather than run insecurely).
 */

const base64Key32 = (name: string) =>
  z.string().refine((v) => Buffer.from(v, 'base64').length === 32, {
    message: `${name} must be 32 random bytes, base64-encoded`,
  });

const schema = z.object({
  NODE_ENV: z.enum(['development', 'production', 'test']).default('development'),
  PORT: z.coerce.number().int().positive().default(4000),
  LOG_LEVEL: z.enum(['fatal', 'error', 'warn', 'info', 'debug', 'trace']).default('info'),

  DATABASE_URL: z.string().url(),
  DATABASE_ADMIN_URL: z.string().url().optional(),

  APP_ORIGIN: z.string().url(),
  RP_ID: z.string().min(1),
  RP_NAME: z.string().default('BLACK VEIL'),
  COOKIE_SECURE: z.enum(['true', 'false']).default('true').transform((v) => v === 'true'),
  TRUST_PROXY: z.enum(['true', 'false']).default('false').transform((v) => v === 'true'),

  ENCRYPTION_KEYS: z.string().min(1),
  ENCRYPTION_CURRENT_KEY_VERSION: z.coerce.number().int().min(1).max(255),
  PASSWORD_PEPPER: base64Key32('PASSWORD_PEPPER'),
  HMAC_KEY: base64Key32('HMAC_KEY'),

  ARGON2_MEMORY_KIB: z.coerce.number().int().min(1024).default(65536),
  ARGON2_TIME_COST: z.coerce.number().int().min(1).default(3),

  SESSION_IDLE_MINUTES: z.coerce.number().int().positive().default(15),
  SESSION_ABSOLUTE_HOURS: z.coerce.number().int().positive().default(8),

  WORK_HOURS_START: z.coerce.number().int().min(0).max(23).default(7),
  WORK_HOURS_END: z.coerce.number().int().min(1).max(24).default(20),

  SMTP_HOST: z.string().optional(),
  SMTP_PORT: z.coerce.number().int().positive().default(587),
  SMTP_USER: z.string().optional(),
  SMTP_PASS: z.string().optional(),
  SMTP_SECURE: z.enum(['true', 'false']).default('false').transform((v) => v === 'true'),
  MAIL_FROM: z.string().default('BLACK VEIL <no-reply@blackveil.local>'),

  // The system owner. On first run, the setup link is emailed ONLY to this address,
  // so whoever controls this inbox becomes the owner, not whoever visits the site first.
  OWNER_EMAIL: z.preprocess((v) => (v === '' ? undefined : v), z.string().email().optional()),
  OWNER_NAME: z.string().min(2).max(120).default('System Owner'),
});

function parseKeyRing(spec: string): Map<number, Buffer> {
  const ring = new Map<number, Buffer>();
  for (const part of spec.split(',')) {
    const [v, k] = part.trim().split(':');
    const version = Number(v);
    const key = Buffer.from(k ?? '', 'base64');
    if (!Number.isInteger(version) || version < 1 || version > 255 || key.length !== 32) {
      throw new Error('ENCRYPTION_KEYS must look like "1:<base64 32 bytes>,2:<base64 32 bytes>"');
    }
    ring.set(version, key);
  }
  return ring;
}

const parsed = schema.safeParse(process.env);
if (!parsed.success) {
  // Print which variables are wrong, never their values.
  const issues = parsed.error.issues.map((i) => `  - ${i.path.join('.')}: ${i.message}`).join('\n');
  // eslint-disable-next-line no-console
  console.error(`Invalid configuration:\n${issues}\nSee .env.example`);
  process.exit(1);
}

const env = parsed.data;
const keyRing = parseKeyRing(env.ENCRYPTION_KEYS);
if (!keyRing.has(env.ENCRYPTION_CURRENT_KEY_VERSION)) {
  throw new Error('ENCRYPTION_CURRENT_KEY_VERSION does not exist in ENCRYPTION_KEYS');
}
if (env.NODE_ENV === 'production') {
  if (!env.COOKIE_SECURE) throw new Error('COOKIE_SECURE must be true in production');
  if (!env.SMTP_HOST) throw new Error('SMTP_HOST is required in production');
}

export const config = Object.freeze({
  ...env,
  isProd: env.NODE_ENV === 'production',
  isTest: env.NODE_ENV === 'test',
  keyRing,
  pepper: Buffer.from(env.PASSWORD_PEPPER, 'base64'),
  hmacKey: Buffer.from(env.HMAC_KEY, 'base64'),
  cookies: {
    // __Host- prefix forces Secure, Path=/ and no Domain — only usable over HTTPS.
    session: env.COOKIE_SECURE ? '__Host-bv_session' : 'bv_session',
    challenge: env.COOKIE_SECURE ? '__Host-bv_login' : 'bv_login',
    enrollment: env.COOKIE_SECURE ? '__Host-bv_enroll' : 'bv_enroll',
  },
});
