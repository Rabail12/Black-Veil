import { afterAll, beforeAll, beforeEach, describe, expect, it, vi } from 'vitest';
import { sql } from 'kysely';
import request from 'supertest';
import { createApp } from '../src/app.js';
import { db } from '../src/db/client.js';
import { createInvitedUser } from '../src/modules/employees/service.js';
import { hotp, currentStep } from '../src/modules/auth/totp.js';
import { Client, enroll, lastLinkFor, login, nextTotp, ORIGIN, type Factors } from './helpers/client.js';

const app = createApp();
const PW = 'correct-horse-battery-staple-42';

let hr: Client; let admin: Client;
let alice: { id: string; code: string; f: Factors; c: Client };
let bob: { id: string; code: string; f: Factors; c: Client };
let hrFactors: Factors;
let aliceMissionId: string;

async function bootstrapStaff(role: 'HR' | 'SECURITY_ADMIN', email: string) {
  await createInvitedUser({ email, fullName: `${role} Officer`, role, createdBy: null });
  const f = await enroll(app, lastLinkFor(email), PW);
  await db.updateTable('users').set({ status: 'ACTIVE' }).where('email', '=', email).execute(); // = CLI approve-staff
  const { c, res } = await login(app, email, f);
  expect(res.status).toBe(200);
  return { c, f };
}

async function createEmployee(email: string, approve = true) {
  const r = await hr.post('/hr/employees', { email, fullName: 'Field Agent' }).expect(201);
  const f = await enroll(app, lastLinkFor(email), PW);
  if (approve) await hr.post(`/hr/employees/${r.body.id}/approve`).expect(200);
  return { id: r.body.id as string, code: r.body.employeeCode as string, f };
}

beforeAll(async () => {
  vi.useFakeTimers({ toFake: ['Date'], shouldAdvanceTime: true });
  const h = await bootstrapStaff('HR', 'hr@blackveil.test');
  hr = h.c; hrFactors = h.f;
  admin = (await bootstrapStaff('SECURITY_ADMIN', 'sec@blackveil.test')).c;

  const a = await createEmployee('alice@blackveil.test');
  alice = { ...a, c: (await login(app, a.code, a.f)).c };
  const b = await createEmployee('bob@blackveil.test');
  bob = { ...b, c: (await login(app, b.code, b.f)).c };

  const m = await hr.post('/hr/missions', {
    assigneeId: alice.id, codename: 'NIGHTJAR', briefing: 'Retrieve package at dock 7.', classification: 'SECRET',
  }).expect(201);
  aliceMissionId = m.body.id;
});

// Each test starts with a clean limiter (all test traffic shares one IP).
beforeEach(async () => { await db.deleteFrom('rate_limits').execute(); });

afterAll(async () => { vi.useRealTimers(); await db.destroy(); });

describe('multi-stage authentication', () => {
  it('password alone never yields a session', async () => {
    const c = new Client(app);
    await c.post('/auth/login', { identifier: alice.code, password: PW }).expect(200);
    await c.get('/auth/session').expect(401);
    await c.get('/me/missions').expect(401);
  });

  it('cannot skip the TOTP stage and jump to the passkey', async () => {
    const c = new Client(app);
    await c.post('/auth/login', { identifier: alice.code, password: PW }).expect(200);
    const r = await c.post('/auth/login/webauthn/options');
    expect(r.status).toBe(401);
    expect(r.body.error).toBe('LOGIN_RESTART');
    // The attempt is destroyed: even a correct TOTP now fails.
    await c.post('/auth/login/totp', { code: nextTotp(alice.f.totpSecret) }).expect(401);
  });

  it('rejects a replayed TOTP code', async () => {
    const c1 = new Client(app);
    await c1.post('/auth/login', { identifier: alice.code, password: PW }).expect(200);
    const code = nextTotp(alice.f.totpSecret);
    await c1.post('/auth/login/totp', { code }).expect(200);
    const c2 = new Client(app);
    await c2.post('/auth/login', { identifier: alice.code, password: PW }).expect(200);
    await c2.post('/auth/login/totp', { code }).expect(401);
    const alert = await db.selectFrom('security_alerts').select('type').where('user_id', '=', alice.id)
      .where('type', '=', 'TOTP_REPLAY').executeTakeFirst();
    expect(alert).toBeTruthy();
  });

  it('rejects a passkey assertion made for a different origin (phishing)', async () => {
    const c = new Client(app);
    await c.post('/auth/login', { identifier: alice.code, password: PW }).expect(200);
    await c.post('/auth/login/totp', { code: nextTotp(alice.f.totpSecret) }).expect(200);
    const opts = await c.post('/auth/login/webauthn/options').expect(200);
    const forged = alice.f.authenticator.assert(opts.body.options, { origin: 'https://blackveil-login.evil' });
    await c.post('/auth/login/webauthn/verify', { response: forged }).expect(401);
  });

  it('uses identical responses for unknown users and wrong passwords (no enumeration)', async () => {
    const a = await new Client(app).post('/auth/login', { identifier: 'nobody@blackveil.test', password: 'x'.repeat(14) });
    const b = await new Client(app).post('/auth/login', { identifier: bob.code, password: 'wrong-password-123' });
    expect(a.status).toBe(401); expect(b.status).toBe(401);
    expect(a.body.message).toBe(b.body.message);
    expect(a.body.error).toBe(b.body.error);
  });

  it('treats SQL injection payloads as plain data', async () => {
    for (const identifier of ["' OR '1'='1' --", "admin'--", "x'; DROP TABLE users; --"]) {
      const r = await new Client(app).post('/auth/login', { identifier, password: "' OR '1'='1" });
      expect(r.status).toBe(401);
    }
    const n = await db.selectFrom('users').select((eb) => eb.fn.countAll<string>().as('n')).executeTakeFirstOrThrow();
    expect(Number(n.n)).toBeGreaterThan(0);
  });

  it('blocks an authenticated-but-unapproved employee at the HR activation gate', async () => {
    const pending = await createEmployee('pending@blackveil.test', false);
    const { c, res } = await login(app, pending.code, pending.f);
    expect(res.status).toBe(403);
    expect(res.body.error).toBe('ACCOUNT_NOT_ACTIVE');
    expect(res.headers['set-cookie']?.join(';') ?? '').not.toMatch(/bv_session=[^;]{20,}/);
    await c.get('/auth/session').expect(401);
  });

  it('accepts a one-time recovery code in place of TOTP, but only once', async () => {
    const code = alice.f.recoveryCodes[0]!;
    const c = new Client(app);
    await c.post('/auth/login', { identifier: alice.code, password: PW }).expect(200);
    await c.post('/auth/login/totp', { recoveryCode: code }).expect(200);
    const c2 = new Client(app);
    await c2.post('/auth/login', { identifier: alice.code, password: PW }).expect(200);
    await c2.post('/auth/login/totp', { recoveryCode: code }).expect(401);
  });
});

describe('authorization & data isolation', () => {
  it('lets the assignee read her mission', async () => {
    const r = await alice.c.get(`/me/missions/${aliceMissionId}`).expect(200);
    expect(r.body.briefing).toBe('Retrieve package at dock 7.');
  });

  it('IDOR: another employee gets 404 (not 403) for someone else\'s mission', async () => {
    await bob.c.get(`/me/missions/${aliceMissionId}`).expect(404);
    await bob.c.patch(`/me/missions/${aliceMissionId}/status`, { status: 'ACKNOWLEDGED' }).expect(404);
    const list = await bob.c.get('/me/missions').expect(200);
    expect(list.body).toHaveLength(0);
  });

  it('RLS: the database itself returns no missions without a caller context', async () => {
    const rows = await db.selectFrom('missions').selectAll().execute();
    expect(rows).toHaveLength(0);
    const visible = await db.transaction().execute(async (trx) => {
      await sql`SELECT set_config('app.user_id', ${bob.id}, true), set_config('app.role', 'EMPLOYEE', true)`.execute(trx);
      return trx.selectFrom('missions').selectAll().execute();
    });
    expect(visible).toHaveLength(0);
  });

  it('RBAC: employees cannot reach HR or admin endpoints; HR cannot reach admin', async () => {
    await alice.c.get('/hr/employees').expect(403);
    await alice.c.get('/admin/audit-log').expect(403);
    await hr.get('/admin/audit-log').expect(403);
    await admin.get('/hr/missions').expect(403);
    await hr.get('/me/missions').expect(403);
  });

  it('rejects mass-assignment of fields not in the schema', async () => {
    const r = await hr.post('/hr/employees', { email: 'x@blackveil.test', fullName: 'X', role: 'SECURITY_ADMIN' });
    expect(r.status).toBe(400);
  });

  it('stores mission briefings encrypted at rest', async () => {
    // Read as the owner role (bypasses RLS) to inspect the raw stored bytes.
    const pg = await import('pg');
    const owner = new pg.default.Client({ connectionString: process.env.DATABASE_ADMIN_URL });
    await owner.connect();
    const r = await owner.query('SELECT briefing_enc FROM missions WHERE id = $1', [aliceMissionId]);
    await owner.end();
    expect(Buffer.from(r.rows[0].briefing_enc).toString('utf8')).not.toContain('dock 7');
  });
});

describe('CSRF', () => {
  it('rejects a state-changing request without the CSRF token', async () => {
    // Same cookies (agent), correct Origin, but no X-CSRF-Token header.
    const r = await alice.c.agent.patch(`/api/v1/me/missions/${aliceMissionId}/status`)
      .set('Origin', ORIGIN).send({ status: 'ACKNOWLEDGED' });
    expect(r.status).toBe(403);
    const wrong = await alice.c.agent.patch(`/api/v1/me/missions/${aliceMissionId}/status`)
      .set('Origin', ORIGIN).set('X-CSRF-Token', 'forged-token-value').send({ status: 'ACKNOWLEDGED' });
    expect(wrong.status).toBe(403);
  });

  it('rejects state-changing requests with no Origin header (non-browser forgery)', async () => {
    const r = await request(app).post('/api/v1/auth/login').send({ identifier: 'a', password: 'b' });
    expect(r.status).toBe(403);
  });

  it('rejects a cross-origin request even with a valid token', async () => {
    const r = await alice.c.agent.patch(`/api/v1/me/missions/${aliceMissionId}/status`)
      .set('Origin', 'https://evil.example').set('X-CSRF-Token', alice.c.csrf!).send({ status: 'ACKNOWLEDGED' });
    expect(r.status).toBe(403);
  });
});

describe('suspension & session revocation', () => {
  it('revokes a live session immediately when HR suspends the employee', async () => {
    await bob.c.get('/me/missions').expect(200);
    const r = await hr.post(`/hr/employees/${bob.id}/suspend`, { reason: 'Security investigation' }).expect(200);
    expect(r.body.sessionsRevoked).toBeGreaterThanOrEqual(1);
    await bob.c.get('/me/missions').expect(401);
  });

  it('a suspended employee who passes all three factors is still denied', async () => {
    const { res } = await login(app, bob.code, bob.f);
    expect(res.status).toBe(403);
    expect(res.body.error).toBe('ACCOUNT_NOT_ACTIVE');
  });

  it('reactivation restores access only after a fresh login', async () => {
    await hr.post(`/hr/employees/${bob.id}/reactivate`).expect(200);
    await bob.c.get('/me/missions').expect(401);
    const { res } = await login(app, bob.code, bob.f);
    expect(res.status).toBe(200);
  });
});

describe('password recovery', () => {
  it('reset revokes sessions and does NOT log the user in', async () => {
    const { c } = await login(app, 'alice@blackveil.test', alice.f);
    await c.get('/me').expect(200);
    await new Client(app).post('/auth/password/forgot', { email: 'alice@blackveil.test' }).expect(202);
    const token = lastLinkFor('alice@blackveil.test');
    const newPw = 'a-brand-new-long-passphrase-9';
    const r = await new Client(app).post('/auth/password/reset', { token, newPassword: newPw }).expect(200);
    expect(r.headers['set-cookie']?.join(';') ?? '').not.toMatch(/bv_session=[^;]{20,}/);
    await c.get('/me').expect(401);
    // Token is single-use.
    await new Client(app).post('/auth/password/reset', { token, newPassword: 'another-long-passphrase-7' }).expect(400);
    alice.f.password = newPw;
    expect((await login(app, alice.code, alice.f)).res.status).toBe(200);
  });

  it('forgot-password answers identically for unknown addresses', async () => {
    const r = await new Client(app).post('/auth/password/forgot', { email: 'ghost@blackveil.test' });
    expect(r.status).toBe(202);
  });
});

describe('brute-force protection', () => {
  it('locks the account temporarily after repeated failures', async () => {
    for (let i = 0; i < 5; i++) {
      await new Client(app).post('/auth/login', { identifier: 'hr@blackveil.test', password: `wrong-guess-${i}-xxxx` });
    }
    // Correct password is now refused with the same generic error.
    const r = await new Client(app).post('/auth/login', { identifier: 'hr@blackveil.test', password: PW });
    expect(r.status).toBe(401);
    await admin.post(`/admin/users/${(await db.selectFrom('users').select('id').where('email', '=', 'hr@blackveil.test').executeTakeFirstOrThrow()).id}/unlock`).expect(200);
    expect((await login(app, 'hr@blackveil.test', hrFactors)).res.status).toBe(200);
  });
});

describe('audit log', () => {
  it('is hash-chained and verifies as intact', async () => {
    const r = await admin.get('/admin/audit-log/verify').expect(200);
    expect(r.body.intact).toBe(true);
    expect(r.body.entriesChecked).toBeGreaterThan(10);
  });

  it('cannot be modified or deleted by the application role', async () => {
    await expect(sql`UPDATE audit_log SET action = 'X'`.execute(db)).rejects.toThrow();
    await expect(sql`DELETE FROM audit_log`.execute(db)).rejects.toThrow();
  });

  it('detects tampering even by the database owner', async () => {
    const pg = await import('pg');
    const owner = new pg.default.Client({ connectionString: process.env.DATABASE_ADMIN_URL });
    await owner.connect();
    await owner.query('ALTER TABLE audit_log DISABLE TRIGGER audit_no_update');
    await owner.query("UPDATE audit_log SET action = 'TAMPERED' WHERE id = (SELECT min(id) + 3 FROM audit_log)");
    await owner.query('ALTER TABLE audit_log ENABLE TRIGGER audit_no_update');
    await owner.end();
    const r = await admin.get('/admin/audit-log/verify').expect(200);
    expect(r.body.intact).toBe(false);
  });
});

it('TOTP implementation matches the RFC 6238 test vector', () => {
  // RFC 6238 Appendix B, SHA-1, T = 59 s → 94287082 (8 digits); our 6-digit truncation → 287082
  expect(hotp(Buffer.from('12345678901234567890'), Math.floor(59 / 30))).toBe('287082');
  expect(typeof currentStep()).toBe('number');
});

describe('rate limiting', () => {
  it('throttles login attempts per IP with 429 + Retry-After', async () => {
    const statuses: number[] = [];
    let retryAfter: string | undefined;
    for (let i = 0; i < 12; i++) {
      const r = await new Client(app).post('/auth/login', { identifier: `probe${i}@blackveil.test`, password: 'irrelevant-pass' });
      statuses.push(r.status);
      retryAfter ??= r.headers['retry-after'];
    }
    expect(statuses.slice(0, 10).every((s) => s === 401)).toBe(true);
    expect(statuses.slice(10)).toEqual([429, 429]);
    expect(Number(retryAfter)).toBeGreaterThan(0);
  });
});

describe('owner bootstrap & powers', () => {
  let owner: Client;
  let ownerFactors: Factors;

  it('setup link goes only to OWNER_EMAIL; the owner is active immediately after enrollment', async () => {
    const s = await new Client(app).get('/setup/status').expect(200);
    expect(s.body.initialized).toBe(false);
    await new Client(app).post('/setup/start').expect(202);
    ownerFactors = await enroll(app, lastLinkFor('owner@blackveil.test'), PW);
    const { c, res } = await login(app, 'owner@blackveil.test', ownerFactors);
    expect(res.status).toBe(200);
    expect(res.body.user.role).toBe('OWNER');
    owner = c;
    alice.c = (await login(app, alice.code, alice.f)).c; // her old session ended at the password reset
    expect((await new Client(app).get('/setup/status')).body.initialized).toBe(true);
    await new Client(app).post('/setup/start').expect(409); // nobody can re-run setup
  });

  it('owner inherits HR and Security Admin powers; others cannot use owner routes', async () => {
    await owner.get('/hr/employees').expect(200);
    await owner.get('/hr/missions').expect(200);
    await owner.get('/admin/audit-log').expect(200);
    await owner.get('/owner/staff').expect(200);
    await hr.get('/owner/staff').expect(403);
    await admin.get('/owner/staff').expect(403);
    await alice.c.get('/owner/staff').expect(403);
  });

  it('owner can assign a mission (RLS allows OWNER like HR)', async () => {
    const r = await owner.post('/hr/missions', {
      assigneeId: alice.id, codename: 'KESTREL', briefing: 'Owner-issued task.', classification: 'CONFIDENTIAL',
    }).expect(201);
    await alice.c.get(`/me/missions/${r.body.id}`).expect(200);
  });

  it('a Security Admin cannot lock, reset or demote the owner', async () => {
    const o = await db.selectFrom('users').select('id').where('role', '=', 'OWNER').executeTakeFirstOrThrow();
    await admin.post(`/admin/users/${o.id}/lock`, { reason: 'takeover attempt', minutes: 60 }).expect(403);
    await admin.post(`/admin/users/${o.id}/mfa-reset`, { reason: 'takeover attempt here' }).expect(403);
    await admin.patch(`/admin/users/${o.id}/role`, { role: 'EMPLOYEE', reason: 'takeover' }).expect(403);
    await admin.del(`/admin/users/${o.id}/sessions`, { reason: 'takeover' }).expect(403);
  });

  it('the database refuses a second owner', async () => {
    await expect(db.updateTable('users').set({ role: 'OWNER' }).where('email', '=', 'sec@blackveil.test').execute()).rejects.toThrow();
  });

  it('transfers ownership: roles swap and both must sign in again', async () => {
    const hrUser = await db.selectFrom('users').select('id').where('email', '=', 'hr@blackveil.test').executeTakeFirstOrThrow();
    const { c: hrNow } = await login(app, 'hr@blackveil.test', hrFactors);
    await owner.post('/owner/transfer', { targetUserId: hrUser.id, myNewRole: 'SECURITY_ADMIN', reason: 'handover' }).expect(200);
    await owner.get('/owner/staff').expect(401);
    await hrNow.get('/hr/employees').expect(401);
    const roles = await db.selectFrom('users').select(['email', 'role']).where('email', 'in', ['hr@blackveil.test', 'owner@blackveil.test']).execute();
    expect(Object.fromEntries(roles.map((r) => [r.email, r.role]))).toEqual({
      'hr@blackveil.test': 'OWNER', 'owner@blackveil.test': 'SECURITY_ADMIN',
    });
    const { c: newOwner } = await login(app, 'hr@blackveil.test', hrFactors);
    await newOwner.get('/owner/staff').expect(200);
  });
});
