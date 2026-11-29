import { createHmac, randomBytes, timingSafeEqual } from 'node:crypto';

/**
 * RFC 6238 TOTP (SHA-1, 6 digits, 30 s): the parameters every authenticator app supports.
 * Implemented directly on node:crypto so the verification logic is small and auditable.
 */

const STEP_SECONDS = 30;
const DIGITS = 6;
const B32 = 'ABCDEFGHIJKLMNOPQRSTUVWXYZ234567';

export const generateTotpSecret = () => randomBytes(20); // 160 bits, as RFC 4226 recommends

export function base32Encode(buf: Buffer): string {
  let bits = 0, value = 0, out = '';
  for (const byte of buf) {
    value = (value << 8) | byte;
    bits += 8;
    while (bits >= 5) {
      out += B32[(value >>> (bits - 5)) & 31];
      bits -= 5;
    }
  }
  if (bits > 0) out += B32[(value << (5 - bits)) & 31];
  return out;
}

export function hotp(secret: Buffer, counter: number): string {
  const msg = Buffer.alloc(8);
  msg.writeBigUInt64BE(BigInt(counter));
  const mac = createHmac('sha1', secret).update(msg).digest();
  const offset = mac[mac.length - 1]! & 0x0f;
  const bin = (mac.readUInt32BE(offset) & 0x7fffffff) % 10 ** DIGITS;
  return bin.toString().padStart(DIGITS, '0');
}

export const currentStep = (nowMs = Date.now()) => Math.floor(nowMs / 1000 / STEP_SECONDS);

export type TotpResult = { ok: true; step: number } | { ok: false; replay: boolean };

/**
 * Accepts the current step ±1 (clock drift). Rejects any step at or before the
 * last accepted one, so an intercepted code can never be replayed.
 */
export function verifyTotp(secret: Buffer, code: string, lastUsedStep: number | null): TotpResult {
  if (!/^\d{6}$/.test(code)) return { ok: false, replay: false };
  const now = currentStep();
  const given = Buffer.from(code);
  for (const step of [now - 1, now, now + 1]) {
    if (timingSafeEqual(Buffer.from(hotp(secret, step)), given)) {
      if (lastUsedStep !== null && step <= lastUsedStep) return { ok: false, replay: true };
      return { ok: true, step };
    }
  }
  return { ok: false, replay: false };
}

export function otpauthUri(secret: Buffer, issuer: string, account: string): string {
  const label = encodeURIComponent(`${issuer}:${account}`);
  const params = new URLSearchParams({
    secret: base32Encode(secret), issuer, algorithm: 'SHA1', digits: String(DIGITS), period: String(STEP_SECONDS),
  });
  return `otpauth://totp/${label}?${params.toString()}`;
}
