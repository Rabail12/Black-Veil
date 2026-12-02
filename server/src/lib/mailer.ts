import nodemailer from 'nodemailer';
import { waitUntil } from '@vercel/functions';
import { config } from '../config/env.js';
import { logger } from './logger.js';

export interface Mail { to: string; subject: string; text: string }

/** In tests, mail is captured here so test code can read invitation/reset links. */
export const sentMail: Mail[] = [];

const transport = config.SMTP_HOST
  ? nodemailer.createTransport({
      host: config.SMTP_HOST,
      port: config.SMTP_PORT,
      secure: config.SMTP_SECURE,
      auth: config.SMTP_USER ? { user: config.SMTP_USER, pass: config.SMTP_PASS } : undefined,
    })
  : null;

export async function sendMail(mail: Mail): Promise<void> {
  if (config.isTest) {
    sentMail.push(mail);
    return;
  }
  if (!transport) {
    // Development only (config refuses to start in production without SMTP).
    // eslint-disable-next-line no-console
    console.log(`\n──────── DEV MAIL (no SMTP configured) ────────\nTo: ${mail.to}\nSubject: ${mail.subject}\n\n${mail.text}\n───────────────────────────────────────────────\n`);
    return;
  }
  await transport.sendMail({ from: config.MAIL_FROM, ...mail });
}

/**
 * Fire-and-forget so response timing doesn't reveal whether an email was sent.
 * waitUntil keeps a serverless function (Vercel) alive until the send finishes;
 * on a normal Node server it just lets the promise run.
 */
export function sendMailInBackground(mail: Mail): void {
  waitUntil(sendMail(mail).catch((err) => logger.error({ err, subject: mail.subject }, 'mail delivery failed')));
}
