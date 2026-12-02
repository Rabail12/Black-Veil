# BLACK VEIL: Classified Employee Mission Management System

A security-focused employee portal (PPIT project). Employees sign in with **three factors**: an Argon2id password, then a TOTP code, then a WebAuthn passkey. HR must also have **approved** the account. After that, employees see only their own missions and schedule.

Design and threat model: [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md).

> **Want one shared online copy, with you as owner and real invitation emails?** Follow [docs/DEPLOY.md](docs/DEPLOY.md) (Vercel + Neon + Gmail). The rest of this page is about running it on your own PC for development.

## Roles

| Role | Can do |
|---|---|
| **Owner** (one at a time) | Everything below, plus invite/approve/suspend staff and transfer ownership. Created through the first-run setup link sent to `OWNER_EMAIL`. |
| **HR Personnel** | Invite, approve, suspend and deactivate employees; assign missions and schedules |
| **Security Administrator** | Alerts, audit log, login events, lock/unlock, force logout, MFA reset (cannot act on the owner) |
| **Employee** | See and update only their own missions and schedule |

## Prerequisites (one-time, on your machine)

| You need | Why | Notes |
|---|---|---|
| **Node.js 20+** (22 LTS recommended) | Runs everything | `node -v` |
| **An authenticator app** on your phone | TOTP (2nd factor) | Google Authenticator, Microsoft Authenticator, 1Password, Authy… |
| **A passkey-capable device/browser** | WebAuthn (3rd factor) | Windows Hello (PIN/face/fingerprint), Touch ID, an Android/iPhone passkey, or a USB security key. Use Chrome or Edge. |

You do **not** need to install PostgreSQL, Redis, Docker or a mail server for development:
- `npm run db` runs a real PostgreSQL 17 from an npm package.
- Rate limiting is stored in Postgres.
- Without SMTP settings, emails (invitation and reset links) are printed in the API terminal.

## First run

```bash
npm run install:all      # install server + web dependencies
npm run setup            # creates .env with random secrets (never commit it)
```

Then use **three terminals**:

```bash
# Terminal 1: database (leave running)
npm run db

# Terminal 2: create tables/roles, bootstrap staff, start the API
npm run migrate
npm run cli -- create-staff --role HR --email hr@yourdomain.test --name "HR Officer"
npm run cli -- create-staff --role SECURITY_ADMIN --email sec@yourdomain.test --name "Security Officer"
npm run dev:api

# Terminal 3: web UI
npm run dev:web          # http://localhost:5173
```

### Walk-through
1. Open each **enrollment link** printed by `create-staff` in the browser. Set a password, scan the QR code with your authenticator app, create a passkey, and **save the recovery codes**.
2. Approve the staff accounts. Staff accounts are bootstrapped from the server, not by HR:
   ```bash
   npm run cli -- approve-staff --email hr@yourdomain.test
   npm run cli -- approve-staff --email sec@yourdomain.test
   ```
3. Sign in as HR at http://localhost:5173 and invite an employee. The invitation link appears in the API terminal (Terminal 2).
4. Open the link in another browser profile, enroll the employee, then approve them as HR.
5. As HR, assign a mission and schedule entries to the employee. Sign in as the employee to see them.
6. Try the security controls: suspend the employee while they're signed in (their next click logs them out). Then, as the Security Admin, check the alerts, the audit log and **Verify integrity**.

> **Tip:** A TOTP code can be used only once. If you sign in right after confirming the authenticator, wait for the next code.
> **Tip:** Use `localhost` exactly (not `127.0.0.1`), because passkeys are bound to that hostname.

## Tests

```bash
npm test
```
The tests spin up a throwaway PostgreSQL and run 28 security tests against the real API. They use a software passkey authenticator and cover:
- stage skipping and password-only login
- TOTP replay
- phishing-origin passkeys
- user enumeration and SQL injection
- the HR activation gate
- IDOR and row-level security
- RBAC and mass assignment
- encryption at rest
- CSRF
- suspension revocation
- password reset
- lockout and rate limiting
- audit-chain tamper detection

## Commands

| Command | Purpose |
|---|---|
| `npm run cli -- create-staff --role HR\|SECURITY_ADMIN --email E --name N` | Invite a staff account |
| `npm run cli -- approve-staff --email E` | Activate an enrolled staff account |
| `npm run cli -- verify-audit` | Verify the audit log hash chain |
| `npm run cli -- rotate-keys` | Re-encrypt data after adding a new key version to `ENCRYPTION_KEYS` |
| `npm run build` / `npm start` | Production build; the API then also serves the web UI |

## Optional: Docker / real email

If you have Docker Desktop, `docker compose --env-file .env up -d` runs PostgreSQL and **Mailpit** (an email inbox UI). Use it instead of `npm run db`. Set `SMTP_HOST=localhost` and `SMTP_PORT=1025` in `.env`, then read mail at http://localhost:8025.

## Production deployment checklist (not needed for the demo)
- Serve over **HTTPS** with a real domain:
  - set `APP_ORIGIN=https://your.domain` and `RP_ID=your.domain`
  - set `COOKIE_SECURE=true` (cookies become `__Host-` prefixed)
  - set `TRUST_PROXY=true` behind a reverse proxy
- Use a managed PostgreSQL with TLS. Run `npm run migrate` with the admin URL; the app connects as the low-privilege role.
- Configure real SMTP (`SMTP_HOST`, …). The server refuses to start in production without it.
- Store `.env` secrets in a secret manager. Back up `ENCRYPTION_KEYS`: losing them makes encrypted data unrecoverable.
