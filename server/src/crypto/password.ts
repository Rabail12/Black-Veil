import argon2 from 'argon2';
import { createHmac, randomBytes } from 'node:crypto';
import { config } from '../config/env.js';

/**
 * Argon2id password hashing with a server-side pepper.
 * The pepper (HMAC key held outside the DB) means a database dump alone
 * is not enough to mount an offline cracking attack.
 */

const OPTIONS = {
  type: argon2.argon2id,
  memoryCost: config.ARGON2_MEMORY_KIB,
  timeCost: config.ARGON2_TIME_COST,
  parallelism: 1,
} as const;

const pepper = (password: string) => createHmac('sha256', config.pepper).update(password, 'utf8').digest();

export const hashPassword = (password: string) => argon2.hash(pepper(password), OPTIONS);

let dummyHash: Promise<string> | null = null;

/**
 * Always performs one Argon2 verification, even when the user doesn't exist,
 * so response time doesn't reveal which identifiers are registered.
 */
export async function verifyPassword(hash: string | null | undefined, password: string): Promise<boolean> {
  if (!hash) {
    dummyHash ??= hashPassword(randomBytes(16).toString('hex'));
    await argon2.verify(await dummyHash, pepper(password));
    return false;
  }
  try {
    return await argon2.verify(hash, pepper(password));
  } catch {
    return false;
  }
}

export const needsRehash = (hash: string) => argon2.needsRehash(hash, OPTIONS);
