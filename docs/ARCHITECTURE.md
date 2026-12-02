# BLACK VEIL — Classified Employee Mission Management System
## Architecture & Security Design

Status: **IMPLEMENTED (v0.2)**. See the implementation notes below for where the build differs from the original draft.

## Implementation notes (changes from the v0.1 draft)

| Area | Draft said | Built as | Why |
|---|---|---|---|
| Rate limiting | Redis + rate-limiter-flexible | Postgres table with an atomic upsert (fixed window), failing closed | Removes a whole service; still shared across API instances |
| TOTP library | otplib | ~60-line RFC 6238 implementation on node:crypto, checked against the RFC test vector | otplib v12 is deprecated; small code is easier to audit |
| Recovery codes | Argon2id-hashed | HMAC-SHA256 under a server-held key | ~50-bit random codes don't need a slow hash; the keyed hash makes a DB leak useless and keeps lookup O(1) |
| DB access | Kysely | Kysely (as planned); the only raw SQL is parameterized `sql` templates | Same SQL-injection guarantee |
| Pre-auth CSRF | Synchronizer token | Origin + Sec-Fetch-Site + SameSite=Strict before login; synchronizer token after | No session exists yet to bind a token to; the Origin check blocks cross-site login attempts |
| Dev database | Docker Compose | Embedded PostgreSQL 17 (`npm run db`); Docker Compose kept as an option | No Docker required on the dev machine |
| Lock checks | — | Lock expiry is compared in SQL (`locked_until > now()`) | Avoids app/DB clock-skew bugs (found by the tests) |
| Staff accounts | — | HR manages EMPLOYEE accounts only; HR/Admin accounts are created and approved via the server CLI | Separation of duties: nobody can approve their own peers over HTTP |
| Owner role (v0.3) | — | A single OWNER, bootstrapped by a setup link emailed only to OWNER_EMAIL; inherits all HR and Security Admin powers, manages staff, can transfer ownership. A unique DB index enforces one owner; Security Admins cannot act on the owner | Requested for a hosted, single-tenant deployment. Trade-off: one account holds all power, mitigated by 3-factor login, audit logging of every owner action, and ownership transfer revoking both sessions |
| Hosting (v0.3) | Single server | Vercel serverless function (api/index.js) + static SPA; Neon Postgres; Gmail SMTP. waitUntil keeps background email sends alive after the response | See docs/DEPLOY.md |
| Impossible-travel detection | GeoIP | Not implemented. Risk rules: new device, new /24 network, recent failures, off-hours, recovery-code use | Needs a licensed GeoIP database |

Scope: PPIT project. Backend security is the primary concern; UI is deliberately minimal.

---

## 0. Decisions that need your sign-off

These are assumptions I made where the brief was silent. Everything below follows them; change any and I'll revise the design.

| # | Assumption | Why it matters |
|---|---|---|
| A1 | **HR Personnel create missions and schedules** and assign each to exactly one employee. | The brief names no mission author. Alternative: a separate "Mission Controller" role. |
| A2 | **All three roles use the same 3-stage login** (password → TOTP → passkey). | Privileged accounts are the highest-value targets; weaker auth for HR/Admin would undermine the model. |
| A3 | **Separation of duties**: HR cannot reset credentials or read audit logs; Security Admin cannot read mission content or activate accounts. | Prevents any single insider from both granting access and hiding it. |
| A4 | **Stack**: Node.js 22 LTS + TypeScript + Express 5, PostgreSQL 16, Redis 7, React (Vite) SPA. | Mature, well-audited libraries exist for every factor (see §1.3). |
| A5 | Single deployable backend (modular monolith), run locally via Docker Compose. | Right size for a PPIT project; microservices would add attack surface without benefit. |
| A6 | Email (for invitations and password recovery) goes to a local dev mail catcher (Mailpit) in development. | No real mail provider needed for the project demo. |

---

## 1. Requirements analysis

### 1.1 Actors and capabilities

| Capability | Employee | HR Personnel | Security Admin |
|---|:-:|:-:|:-:|
| View **own** missions and schedule | ✅ | — | — |
| Update own mission status (e.g. acknowledged / completed) | ✅ | — | — |
| Create employee records, send enrollment invitations | — | ✅ | — |
| Approve / activate / suspend / reactivate employees | — | ✅ | — |
| Create, assign, edit missions and schedule entries | — | ✅ (A1) | — |
| View audit logs, login events, security alerts | — | — | ✅ |
| Force-logout a user, lock/unlock an account | — | — | ✅ |
| Reset a user's MFA factors (assisted recovery) | — | — | ✅ |
| Manage staff roles (grant HR / Admin) | — | — | ✅ (requires 2nd admin approval — optional stretch) |
| Manage own passkeys, own password | ✅ | ✅ | ✅ |

**HR approval is an authorization gate, not an authentication factor.** Authentication answers "who are you?" (three factors). Activation answers "is the organization currently allowing you in?" A user can be fully authenticated and still be denied.

### 1.2 Functional requirements
- FR1 Multi-stage login: password (Argon2id) → TOTP → WebAuthn, then activation check.
- FR2 Employee enrollment via single-use HR invitation; employee sets password, enrolls TOTP and passkey.
- FR3 HR activation/suspension; suspension revokes all sessions **immediately**.
- FR4 Employees see only their own missions and schedule.
- FR5 Password recovery that cannot by itself grant access.
- FR6 MFA-loss recovery via one-time recovery codes or Security Admin–assisted reset.
- FR7 Audit trail for every security-relevant action.
- FR8 Suspicious login detection with alerts.

### 1.3 Key libraries (all maintained, widely used)
| Concern | Library |
|---|---|
| Argon2id | `argon2` (native binding to reference implementation) |
| TOTP | `otplib` |
| WebAuthn | `@simplewebauthn/server` / `@simplewebauthn/browser` |
| Validation | `zod` (every request body, query, and param) |
| DB access | `pg` via **Kysely** (typed query builder; parameterized by construction) |
| Rate limiting | `rate-limiter-flexible` (Redis backend) |
| Security headers | `helmet` |
| Logging | `pino` (structured, with redaction) |
| Encryption | Node `crypto` (AES-256-GCM) — no third-party crypto |

---

## 2. System architecture

```
                    ┌──────────────────────────────────────────────┐
 Browser (SPA)      │  Reverse proxy (Caddy/nginx)                 │
 React + WebAuthn ──┼─► TLS 1.3, HSTS, request size limits         │
   HTTPS only       └───────────────┬──────────────────────────────┘
                                    │ (internal network only)
                    ┌───────────────▼──────────────────────────────┐
                    │  API server (Express, TypeScript)            │
                    │                                              │
                    │  Middleware pipeline (order matters):        │
                    │   1 request-id + structured logging          │
                    │   2 helmet / CSP / no-store on API           │
                    │   3 rate limiter (IP + account)              │
                    │   4 body size limit + zod validation         │
                    │   5 session loader (cookie → session row)    │
                    │   6 user-status re-check (every request)     │
                    │   7 CSRF check (state-changing methods)      │
                    │   8 RBAC guard  (route → required role)      │
                    │   9 handler → service → repository           │
                    │                                              │
                    │  Modules: auth · enrollment · employees ·    │
                    │  missions · schedule · security · audit      │
                    │                                              │
                    │  Crypto service (AES-256-GCM, key ring)      │
                    └──────┬──────────────────────────┬────────────┘
                           │                          │
              ┌────────────▼─────────┐     ┌──────────▼──────────┐
              │ PostgreSQL 16        │     │ Redis 7             │
              │  - app data          │     │  - rate-limit       │
              │  - sessions          │     │    counters         │
              │  - audit log (append │     │  (no auth state —   │
              │    only role)        │     │   losing Redis must │
              │  - Row-Level Security│     │   not grant access) │
              └──────────────────────┘     └─────────────────────┘
```

### 2.1 Key architectural choices

1. **Server-side opaque sessions, not JWTs.** The requirement "immediate session revocation on suspension" is impossible to guarantee with stateless JWTs. A random 256-bit token in an `HttpOnly` cookie, looked up in Postgres on every request, is revocable instantly.
2. **User status is re-checked on every authenticated request**, not just at login. Suspension therefore takes effect on the very next request, even if session deletion were somehow missed (defence in depth).
3. **Layered data isolation for employees**:
   - Layer 1 — API design: employee endpoints are `/me/...`; the employee ID always comes from the session, never from the client.
   - Layer 2 — Repository: every employee query includes `WHERE assignee_id = :sessionUserId`.
   - Layer 3 — PostgreSQL **Row-Level Security**: the app sets `SET LOCAL app.user_id` / `app.role` per transaction; RLS policies refuse rows that don't belong to the caller even if application code has a bug.
4. **Least-privilege DB roles**: `app_rw` (normal tables), `audit_writer` (INSERT only on `audit_log`), `migrator` (DDL, used only by migrations). The running app never holds DDL rights or UPDATE/DELETE on audit tables.
5. **Application-level encryption** for sensitive fields (TOTP secrets, mission briefings, schedule details, PII) with AES-256-GCM and a versioned key ring loaded from environment/secret store, never from the DB.

---

## 3. Database schema

Conventions: all PKs are `uuid` (v4, random — not guessable, no sequential IDs exposed); timestamps are `timestamptz`; `*_enc` columns are `bytea` holding `key_version || iv(12) || ciphertext || tag(16)`; `*_hash` columns hold SHA-256 of a high-entropy token (never the token itself).

### 3.1 Identity & credentials

```sql
CREATE TYPE user_role   AS ENUM ('EMPLOYEE','HR','SECURITY_ADMIN');
CREATE TYPE user_status AS ENUM ('INVITED','PENDING_APPROVAL','ACTIVE','SUSPENDED','DEACTIVATED');

CREATE TABLE users (
  id                  uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  employee_code       text UNIQUE NOT NULL,          -- e.g. BV-000123 (login identifier)
  email               citext UNIQUE NOT NULL,         -- login identifier + recovery channel
  full_name_enc       bytea NOT NULL,                 -- PII, encrypted
  role                user_role NOT NULL DEFAULT 'EMPLOYEE',
  status              user_status NOT NULL DEFAULT 'INVITED',
  password_hash       text,                           -- Argon2id PHC string; NULL until enrollment
  password_changed_at timestamptz,
  failed_login_count  int NOT NULL DEFAULT 0,
  locked_until        timestamptz,                    -- temporary lockout
  status_changed_at   timestamptz,
  status_changed_by   uuid REFERENCES users(id),
  status_reason       text,
  created_by          uuid REFERENCES users(id),
  created_at          timestamptz NOT NULL DEFAULT now(),
  updated_at          timestamptz NOT NULL DEFAULT now()
);

CREATE TABLE totp_credentials (
  user_id          uuid PRIMARY KEY REFERENCES users(id) ON DELETE CASCADE,
  secret_enc       bytea NOT NULL,                    -- 160-bit secret, AES-GCM encrypted
  confirmed_at     timestamptz,                       -- NULL until first valid code during enrollment
  last_used_step   bigint                             -- replay protection: reject step <= this
);

CREATE TABLE webauthn_credentials (
  id               uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  user_id          uuid NOT NULL REFERENCES users(id) ON DELETE CASCADE,
  credential_id    bytea UNIQUE NOT NULL,
  public_key       bytea NOT NULL,                    -- COSE key
  sign_count       bigint NOT NULL DEFAULT 0,
  transports       text[],
  aaguid           uuid,
  backed_up        boolean,
  nickname         text,
  created_at       timestamptz NOT NULL DEFAULT now(),
  last_used_at     timestamptz
);

CREATE TABLE recovery_codes (                         -- 10 one-time codes issued at enrollment
  id               uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  user_id          uuid NOT NULL REFERENCES users(id) ON DELETE CASCADE,
  code_hash        text NOT NULL,                     -- Argon2id (codes are low-entropy-ish)
  used_at          timestamptz
);
```

### 3.2 Sessions & multi-stage login state

```sql
-- Short-lived state for an in-progress login (between factors). Not a session.
CREATE TYPE login_stage AS ENUM ('AWAIT_TOTP','AWAIT_WEBAUTHN');

CREATE TABLE login_challenges (
  id                 uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  token_hash         bytea UNIQUE NOT NULL,           -- SHA-256 of cookie value
  user_id            uuid NOT NULL REFERENCES users(id) ON DELETE CASCADE,
  stage              login_stage NOT NULL,
  webauthn_challenge bytea,                           -- single-use, set when entering AWAIT_WEBAUTHN
  attempts           int NOT NULL DEFAULT 0,          -- max 5 per stage, then challenge destroyed
  ip                 inet NOT NULL,
  user_agent         text,
  created_at         timestamptz NOT NULL DEFAULT now(),
  expires_at         timestamptz NOT NULL             -- now() + 5 minutes
);

CREATE TABLE sessions (
  id               uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  token_hash       bytea UNIQUE NOT NULL,             -- SHA-256 of cookie value
  user_id          uuid NOT NULL REFERENCES users(id) ON DELETE CASCADE,
  csrf_secret      bytea NOT NULL,
  ip               inet NOT NULL,
  user_agent       text,
  created_at       timestamptz NOT NULL DEFAULT now(),
  last_seen_at     timestamptz NOT NULL DEFAULT now(),
  idle_expires_at  timestamptz NOT NULL,              -- sliding: +15 min
  abs_expires_at   timestamptz NOT NULL,              -- fixed: +8 h
  revoked_at       timestamptz,
  revoked_reason   text                               -- LOGOUT | SUSPENDED | PASSWORD_RESET | ADMIN_FORCE | ...
);
CREATE INDEX ON sessions (user_id) WHERE revoked_at IS NULL;
```

### 3.3 Onboarding & recovery tokens

```sql
CREATE TYPE token_purpose AS ENUM ('ENROLLMENT','PASSWORD_RESET','MFA_RESET');

CREATE TABLE one_time_tokens (
  id           uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  user_id      uuid NOT NULL REFERENCES users(id) ON DELETE CASCADE,
  purpose      token_purpose NOT NULL,
  token_hash   bytea UNIQUE NOT NULL,
  created_by   uuid REFERENCES users(id),             -- HR (enrollment) / Admin (MFA reset) / NULL (self-service reset)
  expires_at   timestamptz NOT NULL,                  -- enrollment 72h, password reset 15m, MFA reset 30m
  used_at      timestamptz
);
```

### 3.4 Missions & schedules

```sql
CREATE TYPE mission_status AS ENUM ('ASSIGNED','ACKNOWLEDGED','IN_PROGRESS','COMPLETED','CANCELLED');
CREATE TYPE classification AS ENUM ('CONFIDENTIAL','SECRET','TOP_SECRET');

CREATE TABLE missions (
  id               uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  assignee_id      uuid NOT NULL REFERENCES users(id),  -- individually assigned
  codename         text NOT NULL,
  briefing_enc     bytea NOT NULL,                      -- encrypted mission body
  classification   classification NOT NULL,
  status           mission_status NOT NULL DEFAULT 'ASSIGNED',
  starts_at        timestamptz,
  due_at           timestamptz,
  created_by       uuid NOT NULL REFERENCES users(id),
  created_at       timestamptz NOT NULL DEFAULT now(),
  updated_at       timestamptz NOT NULL DEFAULT now()
);
CREATE INDEX ON missions (assignee_id);

CREATE TABLE schedule_entries (
  id               uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  employee_id      uuid NOT NULL REFERENCES users(id),
  mission_id       uuid REFERENCES missions(id),
  starts_at        timestamptz NOT NULL,
  ends_at          timestamptz NOT NULL CHECK (ends_at > starts_at),
  title_enc        bytea NOT NULL,
  location_enc     bytea,
  notes_enc        bytea,
  created_by       uuid NOT NULL REFERENCES users(id),
  created_at       timestamptz NOT NULL DEFAULT now()
);
CREATE INDEX ON schedule_entries (employee_id, starts_at);
-- Integrity: a schedule entry linked to a mission must belong to the same employee (enforced by trigger).
```

### 3.5 Security telemetry & audit

```sql
CREATE TABLE login_events (
  id            bigserial PRIMARY KEY,
  user_id       uuid REFERENCES users(id),             -- NULL if identifier didn't match
  identifier_hash bytea,                               -- HMAC of submitted identifier (detect spraying without storing raw)
  stage         text NOT NULL,                         -- PASSWORD | TOTP | WEBAUTHN | ACTIVATION_GATE
  outcome       text NOT NULL,                         -- SUCCESS | FAIL | LOCKED | DENIED_STATUS
  ip            inet NOT NULL,
  user_agent    text,
  risk_score    int,
  risk_reasons  text[],
  created_at    timestamptz NOT NULL DEFAULT now()
);

CREATE TABLE known_devices (                           -- for "new device" detection
  user_id       uuid REFERENCES users(id) ON DELETE CASCADE,
  device_hash   bytea,                                 -- HMAC(UA family + passkey credential id)
  first_seen_at timestamptz, last_seen_at timestamptz,
  PRIMARY KEY (user_id, device_hash)
);

CREATE TABLE security_alerts (
  id            uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  user_id       uuid REFERENCES users(id),
  type          text NOT NULL,                         -- BRUTE_FORCE | NEW_DEVICE | IMPOSSIBLE_TRAVEL | TOTP_REPLAY | ...
  severity      text NOT NULL,                         -- LOW | MEDIUM | HIGH
  details       jsonb NOT NULL,
  acknowledged_by uuid REFERENCES users(id),
  acknowledged_at timestamptz,
  created_at    timestamptz NOT NULL DEFAULT now()
);

CREATE TABLE audit_log (                               -- append-only: app role has INSERT + SELECT only
  id            bigserial PRIMARY KEY,
  occurred_at   timestamptz NOT NULL DEFAULT now(),
  request_id    uuid,
  actor_id      uuid,                                  -- NULL for anonymous / system
  actor_role    user_role,
  action        text NOT NULL,                         -- e.g. EMPLOYEE_SUSPENDED, MISSION_VIEWED
  target_type   text,
  target_id     uuid,
  outcome       text NOT NULL,                         -- SUCCESS | DENIED | ERROR
  ip            inet,
  metadata      jsonb,                                 -- never secrets, tokens, passwords, or decrypted content
  prev_hash     bytea NOT NULL,
  entry_hash    bytea NOT NULL                         -- SHA-256(prev_hash || canonical(row)) → tamper-evident chain
);
-- Trigger rejects UPDATE/DELETE even for the table owner.
```

### 3.6 Row-Level Security (defence in depth)

```sql
ALTER TABLE missions ENABLE ROW LEVEL SECURITY;
ALTER TABLE missions FORCE  ROW LEVEL SECURITY;

CREATE POLICY employee_own_missions ON missions FOR SELECT
  USING (current_setting('app.role') = 'EMPLOYEE'
         AND assignee_id = current_setting('app.user_id')::uuid);

CREATE POLICY hr_all_missions ON missions FOR ALL
  USING (current_setting('app.role') = 'HR');
-- No policy for SECURITY_ADMIN → admins cannot read missions (A3).
-- Same pattern for schedule_entries.
```

---

## 4. Threat model (STRIDE)

Assets: mission briefings, schedules, employee PII, credentials/factor secrets, sessions, audit log integrity.
Trust boundaries: (1) browser ↔ proxy, (2) proxy ↔ API, (3) API ↔ Postgres/Redis, (4) API ↔ email channel, (5) between roles inside the app.

| STRIDE | Threat | Where | Mitigation |
|---|---|---|---|
| **S**poofing | Credential stuffing / brute force on password | `/auth/login` | Argon2id; IP + account rate limits; progressive lockout; password alone never yields a session |
| S | Stolen password + phished TOTP | Login | Third factor is WebAuthn — origin-bound, phishing-resistant |
| S | Session hijacking via stolen cookie | All | `__Host-` cookie, `HttpOnly`, `Secure`, `SameSite=Strict`; short idle timeout; CSP to block XSS exfiltration; sessions bound to server-side record |
| S | Session fixation | Login | New session token issued only after final stage; pre-auth challenge token discarded |
| S | Forged password-reset / enrollment link | Recovery | 256-bit random tokens, stored hashed, short expiry, single use; reset does not bypass MFA |
| **T**ampering | SQL injection | All DB access | Kysely parameterized queries only; raw SQL banned by lint rule; zod input validation; least-privilege DB role |
| T | Mass assignment (e.g. employee sets own `status`/`role`) | Update endpoints | Explicit zod schemas per endpoint; whitelisted fields only; role/status changes are separate audited endpoints |
| T | Tampering with audit log | DB | INSERT-only DB role; UPDATE/DELETE trigger block; hash chain verification job |
| T | Modified ciphertext in DB | Encrypted fields | AES-GCM authentication tag; record id bound as AAD so ciphertext can't be swapped between rows |
| **R**epudiation | HR denies suspending/activating someone; admin denies MFA reset | HR/Admin actions | Every privileged action writes an audit entry with actor, target, reason, IP, request id; tamper-evident chain |
| **I**nformation disclosure | IDOR — employee requests another's mission | `/me/missions/:id` | Session-derived owner filter + RLS; returns **404** (not 403) so existence isn't leaked; random UUIDs |
| I | User enumeration on login / reset | Auth | Identical responses and similar timing (dummy Argon2 verify for unknown users); reset always replies "if the account exists…" |
| I | DB dump / backup leak | Postgres | Argon2id hashes; sensitive fields AES-256-GCM encrypted with key held outside DB; TOTP secrets encrypted |
| I | Secrets in logs | Logging | pino redaction of `password`, `code`, `token`, cookies, `Authorization`; never log decrypted content |
| I | Verbose errors / stack traces | API | Central error handler returns generic message + request id; details only in server logs |
| I | Account status leaked to attacker with only a password | Login | Status gate evaluated **after** all factors, so status is only revealed to someone who passed all three |
| **D**enial of service | Login flooding; Argon2 CPU exhaustion | Auth | Rate limits before hashing; concurrency cap on hash workers; body size limits |
| D | Lockout abuse (attacker locks out real employees) | Auth | Temporary, exponential lockouts (not permanent); per-IP limits trip first; admin unlock |
| **E**levation of privilege | Employee calls HR/Admin endpoints | RBAC | Deny-by-default router: every route declares required role(s); unannotated route fails startup test |
| E | Skipping a login stage (call WebAuthn verify without TOTP) | Login state machine | Server-side `login_challenges.stage`; each endpoint only accepts its expected stage |
| E | Suspended user keeps working with live session | Sessions | All sessions revoked in the same transaction as suspension; status re-checked on every request |
| E | HR grants themselves admin / admin activates accounts | Roles | Separation of duties (A3); role changes only by Security Admin, audited; cannot change own role |
| E | CSRF causing a logged-in HR user to suspend someone | State-changing routes | SameSite=Strict + synchronizer CSRF token header + Origin check |

---

## 5. Vulnerabilities & mitigation detail

### 5.1 Passwords (Argon2id)
- Parameters: `m = 64 MiB, t = 3, p = 1` (above OWASP minimum of 19 MiB/t=2); benchmark target ~250–500 ms on the server. Stored as PHC string so parameters can be upgraded; rehash on next successful login if outdated.
- Optional **pepper**: HMAC-SHA-256 with a server secret before hashing, so a DB-only leak can't be cracked offline.
- Policy (NIST 800-63B): min 12 chars, max 128, no composition rules, reject top-N common/breached passwords from a local list, reject passwords containing employee code/email.

### 5.2 TOTP
- RFC 6238, SHA-1, 6 digits, 30 s (maximum authenticator compatibility); accept ±1 step for clock drift.
- Secret: 160-bit random, encrypted at rest, shown once as QR during enrollment, confirmed by a valid code before being activated.
- **Replay prevention**: store `last_used_step`; reject any code whose step ≤ last used.
- Max 5 attempts per login challenge, then the challenge is destroyed and the user restarts from stage 1.

### 5.3 WebAuthn / passkeys
- `rpID` = configured domain; expected origin verified exactly.
- `userVerification: 'required'` (device PIN/biometric), `residentKey: 'preferred'`, attestation `'none'`.
- Challenges: 32 random bytes, stored server-side, single-use, 5 min expiry.
- `allowCredentials` restricted to the user's registered credentials.
- Sign-counter regression → reject + HIGH alert (possible cloned authenticator), except for counters that are always 0 (synced passkeys).
- Users may register multiple passkeys (backup device); removing the last one is not allowed.

### 5.4 Sessions
- Token: 32 random bytes, base64url; cookie `__Host-bv_session`; DB stores SHA-256 only (a DB read leak can't be replayed).
- Idle timeout 15 min, absolute 8 h. Re-authentication (passkey) required for sensitive self-service actions (change password, add/remove passkey).
- Revocation triggers: logout, suspension, deactivation, password change/reset, MFA reset, admin force-logout, role change.
- API responses: `Cache-Control: no-store`.

### 5.5 CSRF
Cookie-authenticated API → CSRF applies. Three layers: `SameSite=Strict`, per-session synchronizer token sent in `X-CSRF-Token` header (fetched from `/auth/csrf`), and `Origin`/`Sec-Fetch-Site` validation on all non-GET requests. GET endpoints are strictly side-effect free.

### 5.6 Rate limiting (Redis, sliding window)
| Key | Limit |
|---|---|
| `/auth/login` per IP | 10 / min, 100 / hour |
| `/auth/login` per identifier | 5 failures → 1 min lock, doubling to max 1 h |
| TOTP / WebAuthn per challenge | 5 attempts total |
| `/auth/password/forgot` per IP & per email | 3 / hour |
| Authenticated API per session | 300 / min |
If Redis is unavailable, auth endpoints **fail closed** (503), not open.

### 5.7 Encryption
- At rest (app-level): AES-256-GCM, random 96-bit IV per value, AAD = `table:column:row_id`. Key ring `{version → key}` from environment/secret file; new writes use the current version; a rotation script re-encrypts old rows.
- In transit: TLS 1.3 at the proxy; HSTS (1 year, includeSubDomains); internal DB connection uses TLS in deployment.
- Honest limitation: the API server can decrypt (it must, to serve missions). Encryption protects against DB/backup theft and DBA snooping, not a fully compromised app server.

### 5.8 Secure password recovery
1. `POST /auth/password/forgot` → always 202 "If the account exists, a link was sent."
2. Email contains single-use 256-bit token (15 min). Only the hash is stored.
3. `POST /auth/password/reset` with token + new password → password updated, **all sessions revoked**, all outstanding reset tokens invalidated, user notified by email, audit entry written.
4. **The reset does not log the user in.** They must still pass TOTP and passkey. A compromised mailbox alone therefore grants nothing.
5. Lost MFA device: use a one-time recovery code in place of TOTP **or** passkey (not both), or request Security Admin–assisted reset (identity verified out-of-band, reason recorded, HIGH audit event, user notified).

### 5.9 Suspicious login detection
Risk score computed at each login, from rules (no ML needed):
| Signal | Score |
|---|---|
| New device for this user | +30 |
| New IP /24 or new country (offline GeoLite2 DB) | +20 |
| Impossible travel (distance/time between logins) | +50 |
| ≥ 3 failed attempts in last 15 min | +20 |
| Login outside configured working hours | +10 |
| TOTP replay or WebAuthn counter regression | +100 |
| Same IP failing across many accounts (spraying) | flag IP |

Actions: ≥ 30 → alert + email to user; ≥ 60 → alert to Security Admin dashboard; ≥ 100 → deny login and temporarily lock account.

### 5.10 Other hardening
- CSP: `default-src 'self'; script-src 'self'; object-src 'none'; frame-ancestors 'none'; base-uri 'none'`.
- React auto-escaping; no `dangerouslySetInnerHTML`; mission briefings rendered as plain text.
- `npm audit` / Dependabot, lockfile committed, `eslint-plugin-security`.
- Secrets only via environment / Docker secrets; `.env` git-ignored; startup fails if required secrets are missing or weak.
- Security test suite: automated tests for IDOR, stage skipping, CSRF, suspension revocation, enumeration, SQLi payloads.

---

## 6. Folder structure

```
black-veil/
├── docker-compose.yml           # postgres, redis, mailpit, api, web, proxy
├── .env.example                 # documented, no real secrets
├── docs/
│   ├── ARCHITECTURE.md          # this file
│   ├── THREAT_MODEL.md          # expanded STRIDE + data-flow diagram
│   └── API.md                   # generated from route definitions
├── server/
│   ├── src/
│   │   ├── app.ts               # middleware pipeline assembly
│   │   ├── server.ts            # process entry
│   │   ├── config/              # env parsing (zod), fail-fast on bad config
│   │   ├── db/
│   │   │   ├── client.ts        # Kysely + per-transaction SET LOCAL for RLS
│   │   │   ├── migrations/      # SQL migrations incl. roles, RLS, triggers
│   │   │   └── seed/            # bootstrap first Security Admin + HR (CLI only)
│   │   ├── middleware/
│   │   │   ├── requestContext.ts
│   │   │   ├── securityHeaders.ts
│   │   │   ├── rateLimit.ts
│   │   │   ├── validate.ts
│   │   │   ├── session.ts       # load + status re-check
│   │   │   ├── csrf.ts
│   │   │   ├── requireRole.ts   # RBAC guard
│   │   │   └── errorHandler.ts
│   │   ├── modules/
│   │   │   ├── auth/            # login state machine, password, totp, webauthn, recovery
│   │   │   ├── enrollment/      # invitation acceptance, factor registration
│   │   │   ├── employees/       # HR: create, approve, suspend, reactivate
│   │   │   ├── missions/        # HR CRUD + employee /me views
│   │   │   ├── schedule/
│   │   │   ├── security/        # admin: alerts, login events, force logout, MFA reset
│   │   │   └── audit/           # audit writer + chain verifier
│   │   │       (each module: routes.ts · controller.ts · service.ts · repository.ts · schemas.ts)
│   │   ├── crypto/              # aes-gcm key ring, token generation, hashing helpers
│   │   ├── risk/                # suspicious-login rules engine
│   │   └── lib/                 # logger, mailer, errors
│   └── tests/
│       ├── unit/
│       ├── integration/         # real Postgres via testcontainers
│       └── security/            # IDOR, CSRF, stage-skip, revocation, SQLi, enumeration
├── web/
│   └── src/
│       ├── api/                 # fetch wrapper (credentials: 'include', CSRF header)
│       ├── features/            # login, enrollment, employee, hr, admin
│       └── routes/              # role-based routing (UX only — server enforces)
└── proxy/
    └── Caddyfile                # TLS, HSTS, size limits
```

---

## 7. API endpoints

All under `/api/v1`. JSON only. Every non-GET requires `X-CSRF-Token` once a session or challenge exists. 🔓 = public, ⏳ = requires login challenge cookie, 🔐 = full session.

### 7.1 Authentication
| Method | Path | Auth | Purpose |
|---|---|---|---|
| POST | `/auth/login` | 🔓 | Stage 1: `{identifier, password}` → sets `__Host-bv_challenge`, returns `{next: "TOTP"}` |
| POST | `/auth/login/totp` | ⏳ AWAIT_TOTP | Stage 2: `{code}` or `{recoveryCode}` → `{next: "WEBAUTHN"}` |
| POST | `/auth/login/webauthn/options` | ⏳ AWAIT_WEBAUTHN | Returns assertion options + challenge |
| POST | `/auth/login/webauthn/verify` | ⏳ AWAIT_WEBAUTHN | Stage 3: verifies assertion → **activation gate** → issues session |
| POST | `/auth/logout` | 🔐 | Revoke current session |
| GET | `/auth/session` | 🔐 | Current user, role, expiry |
| GET | `/auth/csrf` | ⏳/🔐 | CSRF token for the current session/challenge |
| POST | `/auth/password/forgot` | 🔓 | Always 202 |
| POST | `/auth/password/reset` | 🔓 (token) | Set new password; revoke sessions |

### 7.2 Enrollment (invited user)
| Method | Path | Auth | Purpose |
|---|---|---|---|
| POST | `/enrollment/start` | 🔓 (invite token) | Validates token, creates enrollment challenge |
| POST | `/enrollment/password` | enrollment | Set password |
| POST | `/enrollment/totp/setup` | enrollment | Returns otpauth URI / QR |
| POST | `/enrollment/totp/confirm` | enrollment | Confirms first code |
| POST | `/enrollment/webauthn/options` · `/verify` | enrollment | Register passkey |
| POST | `/enrollment/complete` | enrollment | Returns recovery codes (shown once); status → `PENDING_APPROVAL` |

### 7.3 Self-service (any role)
| Method | Path | Purpose |
|---|---|---|
| GET | `/me` | Own profile |
| POST | `/me/password` | Change password (requires passkey re-auth) |
| GET | `/me/passkeys` · POST `/me/passkeys/options` · `/verify` · DELETE `/me/passkeys/:id` | Manage own passkeys (owner-scoped) |
| GET | `/me/sessions` · DELETE `/me/sessions/:id` | View / revoke own sessions |

### 7.4 Employee
| Method | Path | Purpose |
|---|---|---|
| GET | `/me/missions` | List own missions |
| GET | `/me/missions/:id` | Own mission detail (404 if not owner) |
| PATCH | `/me/missions/:id/status` | `{status: ACKNOWLEDGED|IN_PROGRESS|COMPLETED}` — validated transitions only |
| GET | `/me/schedule?from&to` | Own schedule (range capped at 31 days) |

### 7.5 HR
| Method | Path | Purpose |
|---|---|---|
| GET | `/hr/employees` | List (paginated, filter by status) |
| POST | `/hr/employees` | Create employee record + send invitation |
| GET | `/hr/employees/:id` | Detail (no credential data) |
| POST | `/hr/employees/:id/approve` | `PENDING_APPROVAL → ACTIVE` |
| POST | `/hr/employees/:id/suspend` | `{reason}` → `SUSPENDED`, revoke all sessions (same transaction) |
| POST | `/hr/employees/:id/reactivate` | `SUSPENDED → ACTIVE` |
| POST | `/hr/employees/:id/reinvite` | New enrollment token (only while `INVITED`) |
| GET/POST | `/hr/missions` | List / create missions |
| GET/PATCH/DELETE | `/hr/missions/:id` | Manage mission (DELETE = soft cancel) |
| GET/POST | `/hr/schedule` | List / create schedule entries |
| PATCH/DELETE | `/hr/schedule/:id` | Manage entry |

### 7.6 Security Admin
| Method | Path | Purpose |
|---|---|---|
| GET | `/admin/audit-log` | Filter by actor/action/target/date |
| GET | `/admin/audit-log/verify` | Verify hash chain integrity |
| GET | `/admin/login-events` | Login telemetry |
| GET | `/admin/alerts` · POST `/admin/alerts/:id/ack` | Security alerts |
| GET | `/admin/users/:id/sessions` · DELETE `/admin/users/:id/sessions` | View / force-logout |
| POST | `/admin/users/:id/unlock` | Clear temporary lockout |
| POST | `/admin/users/:id/mfa-reset` | `{reason}` → wipes factors, issues MFA-reset token, revokes sessions |
| PATCH | `/admin/users/:id/role` | Change role (not self) |

---

## 8. Authentication & authorization workflow

### 8.1 Account lifecycle

```
 HR creates record ──► INVITED ──(employee completes enrollment:
                                  password + TOTP + passkey)──► PENDING_APPROVAL
                                                                     │ HR approves
                                                                     ▼
                         DEACTIVATED ◄──── HR ────  SUSPENDED ◄──► ACTIVE
                         (terminal)                (HR suspend / reactivate;
                                                    suspend revokes sessions)
```

### 8.2 Login sequence

```
Client                                   API                                         DB
  │ POST /auth/login {id, pwd}            │                                           │
  │──────────────────────────────────────►│ rate-limit (IP, identifier)               │
  │                                       │ lookup user (or dummy) ───────────────────►│
  │                                       │ Argon2id verify (always runs)             │
  │                                       │ fail → generic 401, count failure         │
  │                                       │ ok   → create login_challenge(AWAIT_TOTP) ►│
  │◄── 200 {next:"TOTP"} + challenge cookie (5 min, HttpOnly)                         │
  │                                       │                                           │
  │ POST /auth/login/totp {code}          │ load challenge, require stage=AWAIT_TOTP  │
  │──────────────────────────────────────►│ verify code ±1 step, step > last_used     │
  │                                       │ fail → attempts++ (5 max → destroy)       │
  │                                       │ ok   → stage=AWAIT_WEBAUTHN, rotate token ►│
  │◄── 200 {next:"WEBAUTHN"}                                                          │
  │                                       │                                           │
  │ POST …/webauthn/options               │ generate challenge, store on row ─────────►│
  │◄── PublicKeyCredentialRequestOptions                                              │
  │ navigator.credentials.get() (user verifies on device)                             │
  │ POST …/webauthn/verify {assertion}    │ verify origin, rpID, UV flag, signature,  │
  │──────────────────────────────────────►│ challenge (single-use), sign count        │
  │                                       │ ─── AUTHENTICATED ───                     │
  │                                       │ ACTIVATION GATE: status == ACTIVE?        │
  │                                       │   no  → 403 "account not active", audit,  │
  │                                       │         destroy challenge, NO session     │
  │                                       │   yes → risk scoring → maybe alert/deny   │
  │                                       │         delete challenge                  │
  │                                       │         create session (new token) ──────►│
  │◄── 200 {role} + __Host-bv_session cookie                                          │
```

Rules:
- Each stage endpoint accepts **only** its expected stage; the challenge token is rotated at each transition.
- Failing any stage after 5 attempts restarts from stage 1.
- Password-only, or password+TOTP, never produces a session.
- The activation gate runs after all factors so account status isn't revealed to someone holding only a password.

### 8.3 Per-request authorization

```
request
  → session middleware: hash cookie → find session where revoked_at IS NULL
                         and idle/abs expiry not passed      (else 401)
  → re-load user status + role from DB; status != ACTIVE      → revoke session, 401
  → slide idle expiry
  → CSRF check (non-GET)                                      (else 403)
  → requireRole(route.roles)                                  (else 403)
  → open transaction: SET LOCAL app.user_id, app.role         (RLS context)
  → handler: employee routes use session.userId as owner filter
  → object not found OR not owned                             → 404
  → audit write for security-relevant actions
```

### 8.4 Suspension (immediate revocation)

In **one transaction**: `UPDATE users SET status='SUSPENDED'` → `UPDATE sessions SET revoked_at=now(), revoked_reason='SUSPENDED' WHERE user_id=…` → delete pending login challenges → insert audit entry. Because every request re-checks session and user status in Postgres, the suspended user's next request — even one already in flight queue — is rejected. No cache sits between the check and the DB (a deliberate trade of a few ms latency for guaranteed revocation).

---

## 9. Proposed build order (after approval)

1. Repo scaffold, Docker Compose, config validation, DB migrations (roles, RLS, audit triggers).
2. Crypto service + audit writer + logging with redaction.
3. Session/CSRF/RBAC middleware + security test harness.
4. Enrollment flow (password, TOTP, passkey, recovery codes).
5. 3-stage login state machine + activation gate + rate limiting.
6. HR module (employees lifecycle, missions, schedules).
7. Employee `/me` endpoints.
8. Security Admin module, risk engine, alerts.
9. Password recovery + MFA reset.
10. Minimal React UI; security test suite; documentation for PPIT submission.
