import {
  generateAuthenticationOptions,
  generateRegistrationOptions,
  verifyAuthenticationResponse,
  verifyRegistrationResponse,
} from '@simplewebauthn/server';
import type { AuthenticationResponseJSON, AuthenticatorTransportFuture, RegistrationResponseJSON } from '@simplewebauthn/server';
import { z } from 'zod';
import { config } from '../../config/env.js';
import { db } from '../../db/client.js';

/**
 * WebAuthn (passkeys). Phishing-resistant: the browser binds every assertion to
 * our origin and RP ID, so a credential can't be relayed through a look-alike site.
 * User verification (device PIN/biometric) is required, not just presence.
 */

export const webauthnResponseSchema = z.object({
  id: z.string().min(1).max(1024),
  rawId: z.string().min(1).max(1024),
  type: z.literal('public-key'),
  response: z.record(z.unknown()),
  clientExtensionResults: z.record(z.unknown()).default({}),
  authenticatorAttachment: z.string().optional(),
}).passthrough();

const uuidToBytes = (uuid: string) => new Uint8Array(Buffer.from(uuid.replaceAll('-', ''), 'hex'));

export async function registrationOptions(user: { id: string; employee_code: string }) {
  const existing = await db.selectFrom('webauthn_credentials')
    .select(['credential_id', 'transports']).where('user_id', '=', user.id).execute();
  return generateRegistrationOptions({
    rpName: config.RP_NAME,
    rpID: config.RP_ID,
    userID: uuidToBytes(user.id),
    userName: user.employee_code,
    userDisplayName: user.employee_code, // no real name inside the authenticator
    attestationType: 'none',
    timeout: 120_000,
    excludeCredentials: existing.map((c) => ({
      id: c.credential_id, transports: c.transports as AuthenticatorTransportFuture[],
    })),
    authenticatorSelection: { residentKey: 'preferred', userVerification: 'required' },
  });
}

/** Verify a registration and store the credential. Returns the new row id. */
export async function verifyAndStoreRegistration(
  userId: string, expectedChallenge: string, response: unknown, nickname: string | null,
): Promise<string | null> {
  let result;
  try {
    result = await verifyRegistrationResponse({
      response: response as RegistrationResponseJSON,
      expectedChallenge,
      expectedOrigin: config.APP_ORIGIN,
      expectedRPID: config.RP_ID,
      requireUserVerification: true,
    });
  } catch {
    return null;
  }
  if (!result.verified) return null;
  const info = result.registrationInfo;
  const row = await db.insertInto('webauthn_credentials').values({
    user_id: userId,
    credential_id: info.credential.id,
    public_key: Buffer.from(info.credential.publicKey),
    sign_count: info.credential.counter,
    transports: info.credential.transports ?? [],
    aaguid: info.aaguid,
    backed_up: info.credentialBackedUp,
    nickname,
  }).returning('id').executeTakeFirstOrThrow();
  return row.id;
}

export async function authenticationOptions(userId: string) {
  const creds = await db.selectFrom('webauthn_credentials')
    .select(['credential_id', 'transports']).where('user_id', '=', userId).execute();
  return generateAuthenticationOptions({
    rpID: config.RP_ID,
    timeout: 120_000,
    userVerification: 'required',
    allowCredentials: creds.map((c) => ({
      id: c.credential_id, transports: c.transports as AuthenticatorTransportFuture[],
    })),
  });
}

export type AssertionResult =
  | { ok: true; credentialRowId: string; credentialId: string }
  | { ok: false; counterRegression: boolean };

/** Verify an assertion against one of THIS user's credentials and bump its counter. */
export async function verifyAssertion(userId: string, expectedChallenge: string, response: unknown): Promise<AssertionResult> {
  const resp = response as AuthenticationResponseJSON;
  const cred = await db.selectFrom('webauthn_credentials').selectAll()
    .where('user_id', '=', userId).where('credential_id', '=', resp.id).executeTakeFirst();
  if (!cred) return { ok: false, counterRegression: false };
  try {
    const result = await verifyAuthenticationResponse({
      response: resp,
      expectedChallenge,
      expectedOrigin: config.APP_ORIGIN,
      expectedRPID: config.RP_ID,
      requireUserVerification: true,
      credential: {
        id: cred.credential_id,
        publicKey: new Uint8Array(cred.public_key),
        counter: Number(cred.sign_count),
        transports: cred.transports as AuthenticatorTransportFuture[],
      },
    });
    if (!result.verified) return { ok: false, counterRegression: false };
    await db.updateTable('webauthn_credentials')
      .set({ sign_count: result.authenticationInfo.newCounter, last_used_at: new Date() })
      .where('id', '=', cred.id).execute();
    return { ok: true, credentialRowId: cred.id, credentialId: cred.credential_id };
  } catch (e) {
    // A counter that goes backwards suggests a cloned authenticator.
    return { ok: false, counterRegression: /counter/i.test((e as Error).message) };
  }
}
