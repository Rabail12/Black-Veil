// Generates .env with strong random secrets. Safe to re-run: never overwrites an existing .env.
import { randomBytes } from 'node:crypto';
import { existsSync, readFileSync, writeFileSync } from 'node:fs';

if (existsSync('.env')) {
  console.log('.env already exists. Leaving it unchanged (delete it to regenerate).');
  process.exit(0);
}
const key = () => randomBytes(32).toString('base64');
const pw = () => randomBytes(18).toString('base64url');

const adminPw = pw();
const out = readFileSync('.env.example', 'utf8')
  .replaceAll('__ADMIN_DB_PASSWORD__', adminPw)
  .replace('__APP_DB_PASSWORD__', pw())
  .replace('__ENCRYPTION_KEY__', key())
  .replace('__PASSWORD_PEPPER__', key())
  .replace('__HMAC_KEY__', key());

writeFileSync('.env', out, { mode: 0o600 });
console.log('Created .env with fresh random secrets. Keep it private; it is git-ignored.');
