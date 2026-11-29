/**
 * Operator CLI — run on the server, not exposed over HTTP.
 * Bootstraps staff accounts (HR / Security Admin), which HR cannot create or approve.
 *
 *   npm run cli -- create-staff --role HR --email hr@example.com --name "Hana Ross"
 *   npm run cli -- approve-staff --email hr@example.com
 *   npm run cli -- verify-audit
 *   npm run cli -- rotate-keys
 */
import { parseArgs } from 'node:util';
import { sql } from 'kysely';
import { db } from './db/client.js';
import { aad, decrypt, encrypt, keyVersionOf } from './crypto/encryption.js';
import { config } from './config/env.js';
import { audit } from './modules/audit/audit.js';
import { createInvitedUser, issueEnrollmentLink } from './modules/employees/service.js';

const [command, ...rest] = process.argv.slice(2);
const { values } = parseArgs({
  args: rest,
  options: { role: { type: 'string' }, email: { type: 'string' }, name: { type: 'string' } },
});

async function run() {
  switch (command) {
    case 'create-staff': {
      const role = values.role;
      if (role !== 'HR' && role !== 'SECURITY_ADMIN') throw new Error('--role must be HR or SECURITY_ADMIN');
      if (!values.email || !values.name) throw new Error('--email and --name are required');
      const u = await createInvitedUser({ email: values.email, fullName: values.name, role, createdBy: null });
      await audit(null, { action: 'STAFF_CREATED_CLI', targetType: 'user', targetId: u.id, metadata: { role } });
      console.log(`\nCreated ${role} ${u.employeeCode} (${values.email}).\nEnrollment link (72h, single use):\n  ${u.inviteLink}\n`);
      break;
    }
    case 'approve-staff': {
      if (!values.email) throw new Error('--email is required');
      const r = await db.updateTable('users').set({ status: 'ACTIVE', status_changed_at: new Date(), updated_at: new Date() })
        .where('email', '=', values.email.toLowerCase()).where('role', 'in', ['HR', 'SECURITY_ADMIN'])
        .where('status', '=', 'PENDING_APPROVAL').returning(['id', 'employee_code']).executeTakeFirst();
      if (!r) throw new Error('No staff account in PENDING_APPROVAL with that email (has enrollment been completed?)');
      await audit(null, { action: 'STAFF_APPROVED_CLI', targetType: 'user', targetId: r.id });
      console.log(`Approved ${r.employee_code}.`);
      break;
    }
    case 'new-link': {
      // Lost or expired enrollment link: issue a fresh one (old links stop working).
      if (!values.email) throw new Error('--email is required');
      const u = await db.selectFrom('users').select(['id', 'employee_code', 'status'])
        .where('email', '=', values.email.toLowerCase()).executeTakeFirst();
      if (!u) throw new Error('No account with that email');
      if (u.status !== 'INVITED') throw new Error(`Account is ${u.status}; only INVITED accounts need an enrollment link`);
      const link = await issueEnrollmentLink(u.id, null, 'ENROLLMENT');
      await audit(null, { action: 'ENROLLMENT_LINK_REISSUED_CLI', targetType: 'user', targetId: u.id });
      console.log(`\nNew enrollment link for ${u.employee_code} (72h, single use):\n  ${link}\n`);
      break;
    }
    case 'verify-audit': {
      const r = await sql<{ checked: string; first_broken_id: string | null }>`SELECT * FROM audit_verify_chain()`.execute(db);
      const row = r.rows[0]!;
      console.log(row.first_broken_id === null
        ? `Audit chain intact (${row.checked} entries).`
        : `AUDIT CHAIN BROKEN at entry ${row.first_broken_id}.`);
      break;
    }
    case 'rotate-keys': {
      // Re-encrypt every field still under an older key version with the current key.
      const target = config.ENCRYPTION_CURRENT_KEY_VERSION;
      let n = 0;
      for (const u of await db.selectFrom('users').select(['id', 'full_name_enc']).execute()) {
        if (keyVersionOf(u.full_name_enc) === target) continue;
        const ctx = aad('users', 'full_name', u.id);
        await db.updateTable('users').set({ full_name_enc: encrypt(decrypt(u.full_name_enc, ctx), ctx) }).where('id', '=', u.id).execute();
        n++;
      }
      for (const t of await db.selectFrom('totp_credentials').select(['user_id', 'secret_enc']).execute()) {
        if (keyVersionOf(t.secret_enc) === target) continue;
        const ctx = aad('totp_credentials', 'secret', t.user_id);
        await db.updateTable('totp_credentials').set({ secret_enc: encrypt(decrypt(t.secret_enc, ctx), ctx) }).where('user_id', '=', t.user_id).execute();
        n++;
      }
      // Missions and schedules are RLS-protected; rotate them inside an HR-context transaction.
      await db.transaction().execute(async (trx) => {
        await sql`SELECT set_config('app.role', 'HR', true)`.execute(trx);
        for (const m of await trx.selectFrom('missions').select(['id', 'briefing_enc']).execute()) {
          if (keyVersionOf(m.briefing_enc) === target) continue;
          const ctx = aad('missions', 'briefing', m.id);
          await trx.updateTable('missions').set({ briefing_enc: encrypt(decrypt(m.briefing_enc, ctx), ctx) }).where('id', '=', m.id).execute();
          n++;
        }
        for (const s of await trx.selectFrom('schedule_entries').selectAll().execute()) {
          const patch: Record<string, Buffer> = {};
          for (const col of ['title', 'location', 'notes'] as const) {
            const blob = s[`${col}_enc`];
            if (blob && keyVersionOf(blob) !== target) {
              const ctx = aad('schedule_entries', col, s.id);
              patch[`${col}_enc`] = encrypt(decrypt(blob, ctx), ctx);
            }
          }
          if (Object.keys(patch).length) {
            await trx.updateTable('schedule_entries').set(patch).where('id', '=', s.id).execute();
            n++;
          }
        }
      });
      await audit(null, { action: 'ENCRYPTION_KEYS_ROTATED', metadata: { rowsReencrypted: n, keyVersion: target } });
      console.log(`Re-encrypted ${n} rows to key version ${target}.`);
      break;
    }
    default:
      console.log('Commands: create-staff | approve-staff | new-link | verify-audit | rotate-keys');
  }
}

run().then(() => db.destroy()).catch(async (e) => {
  console.error('Error:', (e as Error).message);
  await db.destroy();
  process.exit(1);
});
