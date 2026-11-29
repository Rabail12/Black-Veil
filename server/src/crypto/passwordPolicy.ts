import { badRequest } from '../lib/errors.js';

/**
 * NIST SP 800-63B style policy: length over complexity, block common passwords
 * and passwords derived from the user's identifiers. No forced composition rules.
 */

const COMMON = new Set([
  'password', 'password1', 'password12', 'password123', 'password1234', 'passw0rd', 'p@ssw0rd', 'p@ssword',
  '123456789012', '1234567890', '12345678910', 'qwertyuiop', 'qwerty123456', 'qwertyuiop123', 'asdfghjkl',
  '1q2w3e4r5t6y', 'iloveyou123', 'welcome123', 'welcome1234', 'letmein123', 'admin123456', 'administrator',
  'changeme123', 'trustno1234', 'football1234', 'baseball1234', 'superman123', 'princess123', 'sunshine123',
  'monkey123456', 'dragon123456', 'master123456', 'abc123456789', 'aaaaaaaaaaaa', '111111111111',
  '000000000000', 'blackveil123', 'blackveil2026', 'blackveil', 'classified', 'topsecret123', 'secret123456',
  'mission12345', 'employee1234', 'qazwsxedcrfv', 'zaq12wsxcde3', 'correcthorse', 'starwars1234',
]);

export const PASSWORD_MIN = 12;
export const PASSWORD_MAX = 128;

export function assertPasswordAcceptable(password: string, identifiers: string[]): void {
  if (password.length < PASSWORD_MIN) throw badRequest(`Password must be at least ${PASSWORD_MIN} characters.`);
  if (password.length > PASSWORD_MAX) throw badRequest(`Password must be at most ${PASSWORD_MAX} characters.`);
  const lower = password.toLowerCase();
  if (COMMON.has(lower)) throw badRequest('This password is too common. Choose another.');
  if (/^(.)\1+$/.test(password)) throw badRequest('Password cannot be a single repeated character.');
  for (const id of identifiers) {
    const part = id.toLowerCase().split('@')[0] ?? '';
    if (part.length >= 4 && lower.includes(part)) {
      throw badRequest('Password must not contain your employee code or email address.');
    }
  }
}
