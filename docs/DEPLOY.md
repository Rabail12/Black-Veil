# Deploying BLACK VEIL (Vercel + Neon + Gmail)

After this, BLACK VEIL runs at one web address you own. You become the **owner**. Everyone else is invited by email and never touches a terminal.

You need three free accounts: **GitHub** (you have it), **Vercel** and **Neon** (the database). Plus your **Gmail**. Total time: about 20 minutes.

---

## 1. Gmail app password (for sending emails)
1. Go to https://myaccount.google.com/security and turn on **2-Step Verification** if it's off.
2. Go to https://myaccount.google.com/apppasswords, type a name like `BLACK VEIL`, and click **Create**.
3. Copy the 16-character password and remove the spaces. This is `SMTP_PASS`. Google shows it only once.

## 2. Database (Neon)
1. Sign up at https://neon.tech and create a project. Pick the region closest to you; any Postgres version 15+ works.
2. On the project dashboard, click **Connect**. You'll see a connection string like:
   `postgresql://neondb_owner:AbC123@ep-cool-name-123456.eu-central-1.aws.neon.tech/neondb?sslmode=require`
3. Copy it **with "Connection pooling" switched OFF**. This is your `DATABASE_ADMIN_URL`.
4. Now build `DATABASE_URL`, the low-privilege app login that BLACK VEIL creates for itself:
   - Run `npm run secrets` on your PC and copy the `APP_DB_PASSWORD` value.
   - Take the **pooled** connection string (switch "Connection pooling" ON; the host gains `-pooler`).
   - Replace `neondb_owner:...` with `bv_app:<APP_DB_PASSWORD>`.

   ```
   DATABASE_URL=postgresql://bv_app:<APP_DB_PASSWORD>@ep-cool-name-123456-pooler.eu-central-1.aws.neon.tech/neondb?sslmode=require
   ```
   If you see an error mentioning `channel_binding`, delete `&channel_binding=require` from both URLs.

## 3. Vercel project
1. Sign up at https://vercel.com with your GitHub account.
2. Click **Add New → Project** and import your **Black-Veil** repository.
3. **Project name** sets your address: name it e.g. `black-veil` and your site will be `https://black-veil.vercel.app`. If that's taken, Vercel tells you the address after the first deploy.
4. Leave **Framework Preset = Other** and **Root Directory = ./**. The build settings come from `vercel.json`.
5. Open **Environment Variables** and add each of these:

| Name | Value |
|---|---|
| `DATABASE_ADMIN_URL` | Neon string, pooling **off** (step 2.3) |
| `DATABASE_URL` | `bv_app` string, pooling **on** (step 2.4) |
| `APP_ORIGIN` | `https://black-veil.vercel.app` (your address, no trailing slash) |
| `RP_ID` | `black-veil.vercel.app` (the same address without `https://`) |
| `COOKIE_SECURE` | `true` |
| `TRUST_PROXY` | `true` |
| `ENCRYPTION_KEYS` | from `npm run secrets` |
| `ENCRYPTION_CURRENT_KEY_VERSION` | `1` |
| `PASSWORD_PEPPER` | from `npm run secrets` |
| `HMAC_KEY` | from `npm run secrets` |
| `SMTP_HOST` | `smtp.gmail.com` |
| `SMTP_PORT` | `465` |
| `SMTP_SECURE` | `true` |
| `SMTP_USER` | your Gmail address |
| `SMTP_PASS` | the app password from step 1 |
| `MAIL_FROM` | `BLACK VEIL <your Gmail address>` |
| `OWNER_EMAIL` | **your** email. The owner setup link goes only here. |
| `OWNER_NAME` | your name |

6. Click **Deploy**. The build compiles everything and creates the database tables automatically.

> If Vercel gave you a different address than you expected, update `APP_ORIGIN` and `RP_ID` to the real one, then go to **Deployments → ⋯ → Redeploy**. Passkeys only work on the exact address in `RP_ID`.

## 4. Become the owner
1. Open your site. The login page says **"First-time setup: this system has no owner yet."**
2. Click **Send owner setup link**. The email goes to `OWNER_EMAIL` only, so nobody else can claim ownership.
3. Open the email link and complete the four screens: password, authenticator, passkey, recovery codes.
4. Sign in. You now have the **owner console** with three tabs:
   - **Staff & ownership**: invite HR and Security staff, approve or suspend them, transfer ownership.
   - **Employees & missions**: invite employees, approve them, assign missions and schedules.
   - **Security**: alerts, audit log, login events, incident response.

Everyone you invite gets a real email with their own setup link.

## Good to know
- **Keep a private copy of the secrets** (`ENCRYPTION_KEYS`, `PASSWORD_PEPPER`, `HMAC_KEY`). If they're lost, encrypted data and passwords can't be recovered. Never commit them.
- **Use the production address only.** Vercel preview URLs (`black-veil-git-xyz…vercel.app`) don't match `RP_ID`, so passkeys fail there by design.
- **Gmail limit:** about 500 emails per day, plenty for a project.
- **Free tiers:** Neon and Vercel free plans are enough for a demo. The first request after a quiet period may take a few seconds (cold start).
- **Transferring ownership:** in the owner console, use **Staff & ownership → Transfer ownership**. You pick your own new role, and both of you are signed out to pick up the change.
