import { randomBytes } from 'node:crypto';

const k = () => randomBytes(32).toString('base64');
export const TEST_PG_PORT = 54330;

export const testEnv: Record<string, string> = {
  NODE_ENV: 'test',
  DATABASE_URL: `postgres://bv_app_test:app_pw_test@localhost:${TEST_PG_PORT}/blackveil_test`,
  DATABASE_ADMIN_URL: `postgres://postgres:admin_pw_test@localhost:${TEST_PG_PORT}/blackveil_test`,
  APP_ORIGIN: 'http://localhost:5173',
  RP_ID: 'localhost',
  COOKIE_SECURE: 'false',
  ENCRYPTION_KEYS: `1:${k()}`,
  ENCRYPTION_CURRENT_KEY_VERSION: '1',
  PASSWORD_PEPPER: k(),
  HMAC_KEY: k(),
  ARGON2_MEMORY_KIB: '4096',
  ARGON2_TIME_COST: '1',
  WORK_HOURS_START: '0',
  WORK_HOURS_END: '24',
  OWNER_EMAIL: 'owner@blackveil.test',
};
