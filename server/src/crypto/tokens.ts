import { createHash, createHmac, randomBytes, timingSafeEqual } from 'node:crypto';
import { config } from '../config/env.js';

/** 256-bit random token, URL-safe. Used for sessions, challenges, invites and resets. */
export const randomToken = (bytes = 32) => randomBytes(bytes).toString('base64url');

/** Tokens are stored only as SHA-256 hashes; a DB leak can't be replayed as cookies/links. */
export const sha256 = (value: string) => createHash('sha256').update(value, 'utf8').digest();

/** Keyed hash for low-entropy values (recovery codes, identifiers, device fingerprints). */
export const hmac = (value: string) => createHmac('sha256', config.hmacKey).update(value, 'utf8').digest();

export function safeEqual(a: string, b: string): boolean {
  const ab = Buffer.from(a, 'utf8');
  const bb = Buffer.from(b, 'utf8');
  return ab.length === bb.length && timingSafeEqual(ab, bb);
}

/** Human-friendly one-time recovery code: XXXXX-XXXXX from an unambiguous alphabet (~50 bits). */
export function recoveryCode(): string {
  const alphabet = 'ABCDEFGHJKLMNPQRSTUVWXYZ23456789';
  const bytes = randomBytes(10);
  let out = '';
  for (let i = 0; i < 10; i++) {
    out += alphabet[bytes[i]! % alphabet.length];
    if (i === 4) out += '-';
  }
  return out;
}

export const normalizeRecoveryCode = (code: string) => code.toUpperCase().replace(/[^A-Z0-9]/g, '');
