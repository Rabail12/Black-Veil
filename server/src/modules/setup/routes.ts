import { Router } from 'express';
import { config } from '../../config/env.js';
import { db } from '../../db/client.js';
import { AppError } from '../../lib/errors.js';
import { sendMail } from '../../lib/mailer.js';
import { rateLimit } from '../../middleware/rateLimit.js';
import { audit } from '../audit/audit.js';
import { createInvitedUser, issueEnrollmentLink } from '../employees/service.js';

/**
 * First-run bootstrap. Anyone may *trigger* it, but the enrollment link is only ever
 * emailed to OWNER_EMAIL (set by whoever deploys the server). So control of that
 * inbox, not being the first visitor, is what makes someone the owner.
 */
export const setupRouter = Router();

const maskEmail = (e: string) => e.replace(/^(.)(.*)(.@.*)$/, (_m, a, b, c) => a + '*'.repeat(Math.min(b.length, 6)) + c);

async function currentOwner() {
  return db.selectFrom('users').select(['id', 'email', 'status'])
    .where('role', '=', 'OWNER').where('status', '!=', 'DEACTIVATED').executeTakeFirst();
}

setupRouter.get('/status', async (_req, res) => {
  const owner = await currentOwner();
  res.json({
    initialized: !!owner && owner.status !== 'INVITED',
    ownerEmailConfigured: !!config.OWNER_EMAIL,
    ownerHint: config.OWNER_EMAIL ? maskEmail(config.OWNER_EMAIL) : null,
  });
});

setupRouter.post('/start', rateLimit({ name: 'setup-ip', limit: 3, windowSec: 3600 }), async (req, res) => {
  if (!config.OWNER_EMAIL) {
    throw new AppError(503, 'SETUP_NOT_CONFIGURED', 'OWNER_EMAIL is not configured on the server.');
  }
  const owner = await currentOwner();
  if (owner && owner.status !== 'INVITED') {
    throw new AppError(409, 'ALREADY_INITIALIZED', 'This system already has an owner.');
  }

  if (owner) {
    // Owner was invited but never finished: send a fresh link (the old one stops working).
    const link = await issueEnrollmentLink(owner.id, null, 'ENROLLMENT');
    await sendMail({ to: owner.email, subject: 'BLACK VEIL: owner setup link',
      text: `Complete owner setup within 72 hours (single use):\n${link}` });
    await audit(req, { action: 'OWNER_SETUP_LINK_RESENT', targetType: 'user', targetId: owner.id });
  } else {
    const u = await createInvitedUser({ email: config.OWNER_EMAIL, fullName: config.OWNER_NAME, role: 'OWNER', createdBy: null });
    await audit(req, { action: 'OWNER_SETUP_STARTED', targetType: 'user', targetId: u.id });
  }
  res.status(202).json({ message: `Setup link sent to ${maskEmail(config.OWNER_EMAIL)}.` });
});
