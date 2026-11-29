import { randomInt, randomUUID } from 'node:crypto';
import { sql } from 'kysely';
import { config } from '../../config/env.js';
import { db } from '../../db/client.js';
import type { Role } from '../../db/types.js';
import { aad, encrypt } from '../../crypto/encryption.js';
import { randomToken, sha256 } from '../../crypto/tokens.js';
import { conflict } from '../../lib/errors.js';
import { sendMail } from '../../lib/mailer.js';

/** Create an INVITED user and email a single-use 72-hour enrollment link. */
export async function createInvitedUser(input: {
  email: string; fullName: string; role: Role; createdBy: string | null;
}): Promise<{ id: string; employeeCode: string; inviteLink: string }> {
  const email = input.email.trim().toLowerCase();
  const taken = await db.selectFrom('users').select('id').where('email', '=', email).executeTakeFirst();
  if (taken) throw conflict('An account with that email already exists.');

  const id = randomUUID();
  let employeeCode = '';
  for (let i = 0; i < 10 && !employeeCode; i++) {
    const candidate = `BV-${randomInt(0, 1_000_000).toString().padStart(6, '0')}`;
    const clash = await db.selectFrom('users').select('id').where('employee_code', '=', candidate).executeTakeFirst();
    if (!clash) employeeCode = candidate;
  }
  if (!employeeCode) throw new Error('could not allocate an employee code');

  await db.insertInto('users').values({
    id, employee_code: employeeCode, email,
    full_name_enc: encrypt(input.fullName.trim(), aad('users', 'full_name', id)),
    role: input.role, status: 'INVITED', created_by: input.createdBy,
  }).execute();

  const inviteLink = await issueEnrollmentLink(id, input.createdBy, 'ENROLLMENT');
  await sendMail({ to: email, subject: 'BLACK VEIL: your enrollment invitation',
    text: `You have been invited to BLACK VEIL.\nEmployee code: ${employeeCode}\n\n` +
      `Complete enrollment within 72 hours (single use):\n${inviteLink}\n\n` +
      `You will need an authenticator app (e.g. Google Authenticator, Microsoft Authenticator, 1Password) ` +
      `and a device that supports passkeys.` });
  return { id, employeeCode, inviteLink };
}

export async function issueEnrollmentLink(userId: string, createdBy: string | null, purpose: 'ENROLLMENT' | 'MFA_RESET'): Promise<string> {
  await db.updateTable('one_time_tokens').set({ used_at: new Date() })
    .where('user_id', '=', userId).where('purpose', '=', purpose).where('used_at', 'is', null).execute();
  const token = randomToken();
  await db.insertInto('one_time_tokens').values({
    user_id: userId, purpose, token_hash: sha256(token), created_by: createdBy,
    expires_at: (purpose === 'ENROLLMENT'
      ? sql<Date>`now() + interval '72 hours'`
      : sql<Date>`now() + interval '30 minutes'`) as unknown as Date,
  }).execute();
  return `${config.APP_ORIGIN}/enroll#token=${token}`;
}
