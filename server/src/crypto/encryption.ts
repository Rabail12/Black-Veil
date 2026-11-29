import { createCipheriv, createDecipheriv, randomBytes } from 'node:crypto';
import { config } from '../config/env.js';

/**
 * Application-level field encryption: AES-256-GCM.
 * Blob layout: [1 byte key version][12 byte IV][ciphertext][16 byte auth tag]
 *
 * AAD binds each ciphertext to "table:column:rowId", so an attacker with DB write
 * access cannot copy one row's encrypted briefing into another row.
 */

const IV_LEN = 12;
const TAG_LEN = 16;

export function aad(table: string, column: string, rowId: string): string {
  return `${table}:${column}:${rowId}`;
}

export function encrypt(plaintext: string, context: string): Buffer {
  const version = config.ENCRYPTION_CURRENT_KEY_VERSION;
  const key = config.keyRing.get(version)!;
  const iv = randomBytes(IV_LEN);
  const cipher = createCipheriv('aes-256-gcm', key, iv);
  cipher.setAAD(Buffer.from(context, 'utf8'));
  const ct = Buffer.concat([cipher.update(plaintext, 'utf8'), cipher.final()]);
  return Buffer.concat([Buffer.from([version]), iv, ct, cipher.getAuthTag()]);
}

export function encryptBytes(plain: Buffer, context: string): Buffer {
  return encrypt(plain.toString('base64'), context);
}

export function decrypt(blob: Buffer, context: string): string {
  if (blob.length < 1 + IV_LEN + TAG_LEN) throw new Error('ciphertext too short');
  const version = blob[0]!;
  const key = config.keyRing.get(version);
  if (!key) throw new Error(`unknown encryption key version ${version}`);
  const iv = blob.subarray(1, 1 + IV_LEN);
  const tag = blob.subarray(blob.length - TAG_LEN);
  const ct = blob.subarray(1 + IV_LEN, blob.length - TAG_LEN);
  const decipher = createDecipheriv('aes-256-gcm', key, iv);
  decipher.setAAD(Buffer.from(context, 'utf8'));
  decipher.setAuthTag(tag);
  return Buffer.concat([decipher.update(ct), decipher.final()]).toString('utf8');
}

export function decryptBytes(blob: Buffer, context: string): Buffer {
  return Buffer.from(decrypt(blob, context), 'base64');
}

export const encryptNullable = (v: string | null | undefined, ctx: string) =>
  v == null || v === '' ? null : encrypt(v, ctx);
export const decryptNullable = (b: Buffer | null, ctx: string) => (b ? decrypt(b, ctx) : null);

/** Which key version encrypted this blob (used by the key-rotation command). */
export const keyVersionOf = (blob: Buffer) => blob[0]!;
