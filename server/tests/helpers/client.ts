import request from 'supertest';
import { vi } from 'vitest';
import type { Express } from 'express';
import { hotp, currentStep } from '../../src/modules/auth/totp.js';
import { sentMail } from '../../src/lib/mailer.js';
import { VirtualAuthenticator } from './virtualAuthenticator.js';

export const ORIGIN = 'http://localhost:5173';

/** A browser-like client: keeps cookies, sends Origin, and attaches the CSRF token once logged in. */
export class Client {
  agent: ReturnType<typeof request.agent>;
  csrf: string | null = null;
  constructor(app: Express) { this.agent = request.agent(app); }

  private h<T extends request.Test>(t: T): T {
    t.set('Origin', ORIGIN);
    if (this.csrf) t.set('X-CSRF-Token', this.csrf);
    return t;
  }
  get(path: string) { return this.h(this.agent.get(`/api/v1${path}`)); }
  post(path: string, body: object = {}) { return this.h(this.agent.post(`/api/v1${path}`).send(body)); }
  patch(path: string, body: object = {}) { return this.h(this.agent.patch(`/api/v1${path}`).send(body)); }
  del(path: string, body?: object) { const t = this.h(this.agent.delete(`/api/v1${path}`)); return body ? t.send(body) : t; }
}

export function base32Decode(s: string): Buffer {
  const A = 'ABCDEFGHIJKLMNOPQRSTUVWXYZ234567';
  let bits = 0, value = 0; const out: number[] = [];
  for (const c of s) {
    value = (value << 5) | A.indexOf(c); bits += 5;
    if (bits >= 8) { out.push((value >>> (bits - 8)) & 255); bits -= 8; }
  }
  return Buffer.from(out);
}

/** Move the (faked) clock forward one TOTP step and return a fresh valid code. */
export function nextTotp(secret: Buffer): string {
  vi.setSystemTime(Date.now() + 30_000);
  return hotp(secret, currentStep());
}

export function lastLinkFor(email: string): string {
  const mail = [...sentMail].reverse().find((m) => m.to === email.toLowerCase());
  const m = mail?.text.match(/#token=([A-Za-z0-9_-]+)/);
  if (!m) throw new Error(`no link mailed to ${email}`);
  return m[1]!;
}

export interface Factors { password: string; totpSecret: Buffer; authenticator: VirtualAuthenticator; recoveryCodes: string[] }

export async function enroll(app: Express, token: string, password: string): Promise<Factors> {
  const c = new Client(app);
  const start = await c.post('/enrollment/start', { token });
  if (start.status !== 200) throw new Error(`enroll start ${start.status} ${JSON.stringify(start.body)}`);
  if (start.body.needsPassword) await c.post('/enrollment/password', { password }).expect(200);
  const setup = await c.post('/enrollment/totp/setup').expect(200);
  const totpSecret = base32Decode(setup.body.manualKey);
  await c.post('/enrollment/totp/confirm', { code: nextTotp(totpSecret) }).expect(200);
  const authenticator = new VirtualAuthenticator(ORIGIN, 'localhost');
  const opts = await c.post('/enrollment/webauthn/options').expect(200);
  await c.post('/enrollment/webauthn/verify', { response: authenticator.register(opts.body.options) }).expect(200);
  const done = await c.post('/enrollment/complete').expect(200);
  return { password, totpSecret, authenticator, recoveryCodes: done.body.recoveryCodes };
}

/** Full 3-stage login. Returns the client (with session) and the final response. */
export async function login(app: Express, identifier: string, f: Factors) {
  const c = new Client(app);
  await c.post('/auth/login', { identifier, password: f.password }).expect(200);
  await c.post('/auth/login/totp', { code: nextTotp(f.totpSecret) }).expect(200);
  const opts = await c.post('/auth/login/webauthn/options').expect(200);
  const res = await c.post('/auth/login/webauthn/verify', { response: f.authenticator.assert(opts.body.options) });
  if (res.status === 200) c.csrf = res.body.csrfToken;
  return { c, res };
}
