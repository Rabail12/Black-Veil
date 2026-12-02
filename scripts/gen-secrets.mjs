// Prints fresh secrets to paste into Vercel → Project → Settings → Environment Variables.
// Nothing is written to disk. Run: npm run secrets
import { randomBytes } from 'node:crypto';

const key = () => randomBytes(32).toString('base64');
console.log(`
Paste each of these into Vercel (Production environment). Keep a private backup:
losing ENCRYPTION_KEYS makes encrypted data unrecoverable.

ENCRYPTION_KEYS=1:${key()}
ENCRYPTION_CURRENT_KEY_VERSION=1
PASSWORD_PEPPER=${key()}
HMAC_KEY=${key()}
APP_DB_PASSWORD (use in DATABASE_URL)=${randomBytes(18).toString('base64url')}
`);
