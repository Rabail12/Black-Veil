-- BLACK VEIL initial schema.
-- Runs as the migration (owner) role. {{APP_ROLE}} is replaced with the quoted
-- application role, which is NOT the table owner, so Row-Level Security applies to it.

CREATE EXTENSION IF NOT EXISTS citext;
CREATE EXTENSION IF NOT EXISTS pgcrypto;

CREATE TYPE user_role      AS ENUM ('EMPLOYEE', 'HR', 'SECURITY_ADMIN');
CREATE TYPE user_status    AS ENUM ('INVITED', 'PENDING_APPROVAL', 'ACTIVE', 'SUSPENDED', 'DEACTIVATED');
CREATE TYPE login_stage    AS ENUM ('AWAIT_TOTP', 'AWAIT_WEBAUTHN');
CREATE TYPE token_purpose  AS ENUM ('ENROLLMENT', 'PASSWORD_RESET', 'MFA_RESET');
CREATE TYPE mission_status AS ENUM ('ASSIGNED', 'ACKNOWLEDGED', 'IN_PROGRESS', 'COMPLETED', 'CANCELLED');
CREATE TYPE classification AS ENUM ('CONFIDENTIAL', 'SECRET', 'TOP_SECRET');

-- ───────────────────────── Identity & credentials ─────────────────────────

CREATE TABLE users (
  id                  uuid PRIMARY KEY,
  employee_code       text UNIQUE NOT NULL CHECK (employee_code ~ '^BV-[0-9]{6}$'),
  email               citext UNIQUE NOT NULL CHECK (length(email) <= 254),
  full_name_enc       bytea NOT NULL,
  role                user_role NOT NULL DEFAULT 'EMPLOYEE',
  status              user_status NOT NULL DEFAULT 'INVITED',
  password_hash       text,
  password_changed_at timestamptz,
  failed_login_count  int NOT NULL DEFAULT 0,
  locked_until        timestamptz,
  status_changed_at   timestamptz,
  status_changed_by   uuid REFERENCES users(id),
  status_reason       text CHECK (length(status_reason) <= 500),
  created_by          uuid REFERENCES users(id),
  created_at          timestamptz NOT NULL DEFAULT now(),
  updated_at          timestamptz NOT NULL DEFAULT now()
);

CREATE TABLE totp_credentials (
  user_id        uuid PRIMARY KEY REFERENCES users(id) ON DELETE CASCADE,
  secret_enc     bytea NOT NULL,
  confirmed_at   timestamptz,
  last_used_step bigint
);

CREATE TABLE webauthn_credentials (
  id            uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  user_id       uuid NOT NULL REFERENCES users(id) ON DELETE CASCADE,
  credential_id text UNIQUE NOT NULL,          -- base64url
  public_key    bytea NOT NULL,                -- COSE
  sign_count    bigint NOT NULL DEFAULT 0,
  transports    text[] NOT NULL DEFAULT '{}',
  aaguid        text,
  backed_up     boolean NOT NULL DEFAULT false,
  nickname      text CHECK (length(nickname) <= 64),
  created_at    timestamptz NOT NULL DEFAULT now(),
  last_used_at  timestamptz
);
CREATE INDEX ON webauthn_credentials (user_id);

CREATE TABLE recovery_codes (
  id        uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  user_id   uuid NOT NULL REFERENCES users(id) ON DELETE CASCADE,
  code_hash bytea NOT NULL,                    -- HMAC-SHA256(server key, code)
  used_at   timestamptz,
  UNIQUE (user_id, code_hash)
);

-- ───────────────────────── Login state & sessions ─────────────────────────

CREATE TABLE login_challenges (
  id                 uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  token_hash         bytea UNIQUE NOT NULL,
  user_id            uuid NOT NULL REFERENCES users(id) ON DELETE CASCADE,
  stage              login_stage NOT NULL,
  webauthn_challenge text,
  used_recovery      boolean NOT NULL DEFAULT false,
  attempts           int NOT NULL DEFAULT 0,
  ip                 inet NOT NULL,
  user_agent         text,
  created_at         timestamptz NOT NULL DEFAULT now(),
  expires_at         timestamptz NOT NULL
);
CREATE INDEX ON login_challenges (user_id);

CREATE TABLE enrollment_sessions (
  id                 uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  token_hash         bytea UNIQUE NOT NULL,
  user_id            uuid NOT NULL REFERENCES users(id) ON DELETE CASCADE,
  purpose            token_purpose NOT NULL CHECK (purpose IN ('ENROLLMENT', 'MFA_RESET')),
  password_set       boolean NOT NULL DEFAULT false,
  totp_confirmed     boolean NOT NULL DEFAULT false,
  passkey_registered boolean NOT NULL DEFAULT false,
  webauthn_challenge text,
  attempts           int NOT NULL DEFAULT 0,
  created_at         timestamptz NOT NULL DEFAULT now(),
  expires_at         timestamptz NOT NULL
);

CREATE TABLE sessions (
  id                 uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  token_hash         bytea UNIQUE NOT NULL,
  user_id            uuid NOT NULL REFERENCES users(id) ON DELETE CASCADE,
  csrf_token         text NOT NULL,
  ip                 inet NOT NULL,
  user_agent         text,
  created_at         timestamptz NOT NULL DEFAULT now(),
  last_seen_at       timestamptz NOT NULL DEFAULT now(),
  idle_expires_at    timestamptz NOT NULL,
  abs_expires_at     timestamptz NOT NULL,
  reauth_at          timestamptz,
  webauthn_challenge text,
  revoked_at         timestamptz,
  revoked_reason     text
);
CREATE INDEX ON sessions (user_id) WHERE revoked_at IS NULL;

CREATE TABLE one_time_tokens (
  id         uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  user_id    uuid NOT NULL REFERENCES users(id) ON DELETE CASCADE,
  purpose    token_purpose NOT NULL,
  token_hash bytea UNIQUE NOT NULL,
  created_by uuid REFERENCES users(id),
  created_at timestamptz NOT NULL DEFAULT now(),
  expires_at timestamptz NOT NULL,
  used_at    timestamptz
);
CREATE INDEX ON one_time_tokens (user_id, purpose);

CREATE TABLE rate_limits (
  key          text PRIMARY KEY,
  count        int NOT NULL,
  window_start timestamptz NOT NULL
);

-- ───────────────────────── Missions & schedules ─────────────────────────

CREATE TABLE missions (
  id             uuid PRIMARY KEY,
  assignee_id    uuid NOT NULL REFERENCES users(id),
  codename       text NOT NULL CHECK (length(codename) BETWEEN 1 AND 80),
  briefing_enc   bytea NOT NULL,
  classification classification NOT NULL,
  status         mission_status NOT NULL DEFAULT 'ASSIGNED',
  starts_at      timestamptz,
  due_at         timestamptz,
  created_by     uuid NOT NULL REFERENCES users(id),
  created_at     timestamptz NOT NULL DEFAULT now(),
  updated_at     timestamptz NOT NULL DEFAULT now(),
  CHECK (due_at IS NULL OR starts_at IS NULL OR due_at >= starts_at)
);
CREATE INDEX ON missions (assignee_id);

CREATE TABLE schedule_entries (
  id           uuid PRIMARY KEY,
  employee_id  uuid NOT NULL REFERENCES users(id),
  mission_id   uuid REFERENCES missions(id),
  starts_at    timestamptz NOT NULL,
  ends_at      timestamptz NOT NULL CHECK (ends_at > starts_at),
  title_enc    bytea NOT NULL,
  location_enc bytea,
  notes_enc    bytea,
  created_by   uuid NOT NULL REFERENCES users(id),
  created_at   timestamptz NOT NULL DEFAULT now()
);
CREATE INDEX ON schedule_entries (employee_id, starts_at);

-- A schedule entry linked to a mission must belong to that mission's assignee.
-- SECURITY DEFINER so the check sees the mission regardless of the caller's RLS context.
CREATE FUNCTION schedule_mission_owner_check() RETURNS trigger
LANGUAGE plpgsql SECURITY DEFINER SET search_path = public, pg_temp AS $$
BEGIN
  IF NEW.mission_id IS NOT NULL AND NOT EXISTS (
       SELECT 1 FROM missions WHERE id = NEW.mission_id AND assignee_id = NEW.employee_id) THEN
    RAISE EXCEPTION 'schedule entry mission must be assigned to the same employee'
      USING ERRCODE = 'check_violation';
  END IF;
  RETURN NEW;
END $$;
CREATE TRIGGER schedule_mission_owner BEFORE INSERT OR UPDATE ON schedule_entries
  FOR EACH ROW EXECUTE FUNCTION schedule_mission_owner_check();

-- ───────────────────────── Row-Level Security ─────────────────────────
-- The API sets app.user_id / app.role with SET LOCAL inside each transaction.
-- Outside such a transaction the settings are empty, so every policy denies.

CREATE FUNCTION app_user_id() RETURNS uuid LANGUAGE sql STABLE AS
$$ SELECT nullif(current_setting('app.user_id', true), '')::uuid $$;
CREATE FUNCTION app_role() RETURNS text LANGUAGE sql STABLE AS
$$ SELECT nullif(current_setting('app.role', true), '') $$;

ALTER TABLE missions ENABLE ROW LEVEL SECURITY;
ALTER TABLE missions FORCE ROW LEVEL SECURITY;
CREATE POLICY missions_employee_select ON missions FOR SELECT
  USING (app_role() = 'EMPLOYEE' AND assignee_id = app_user_id());
CREATE POLICY missions_employee_update ON missions FOR UPDATE
  USING (app_role() = 'EMPLOYEE' AND assignee_id = app_user_id())
  WITH CHECK (app_role() = 'EMPLOYEE' AND assignee_id = app_user_id());
CREATE POLICY missions_hr_all ON missions FOR ALL
  USING (app_role() = 'HR') WITH CHECK (app_role() = 'HR');
-- No policy for SECURITY_ADMIN: administrators cannot read mission content.

ALTER TABLE schedule_entries ENABLE ROW LEVEL SECURITY;
ALTER TABLE schedule_entries FORCE ROW LEVEL SECURITY;
CREATE POLICY schedule_employee_select ON schedule_entries FOR SELECT
  USING (app_role() = 'EMPLOYEE' AND employee_id = app_user_id());
CREATE POLICY schedule_hr_all ON schedule_entries FOR ALL
  USING (app_role() = 'HR') WITH CHECK (app_role() = 'HR');

-- ───────────────────────── Security telemetry ─────────────────────────

CREATE TABLE login_events (
  id              bigserial PRIMARY KEY,
  user_id         uuid REFERENCES users(id) ON DELETE SET NULL,
  identifier_hash bytea,
  stage           text NOT NULL,
  outcome         text NOT NULL,
  ip              inet NOT NULL,
  user_agent      text,
  risk_score      int,
  risk_reasons    text[],
  created_at      timestamptz NOT NULL DEFAULT now()
);
CREATE INDEX ON login_events (user_id, created_at DESC);
CREATE INDEX ON login_events (ip, created_at DESC);

CREATE TABLE known_devices (
  user_id       uuid NOT NULL REFERENCES users(id) ON DELETE CASCADE,
  device_hash   bytea NOT NULL,
  first_seen_at timestamptz NOT NULL DEFAULT now(),
  last_seen_at  timestamptz NOT NULL DEFAULT now(),
  PRIMARY KEY (user_id, device_hash)
);

CREATE TABLE security_alerts (
  id              uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  user_id         uuid REFERENCES users(id) ON DELETE SET NULL,
  type            text NOT NULL,
  severity        text NOT NULL CHECK (severity IN ('LOW', 'MEDIUM', 'HIGH')),
  details         jsonb NOT NULL DEFAULT '{}',
  acknowledged_by uuid REFERENCES users(id),
  acknowledged_at timestamptz,
  created_at      timestamptz NOT NULL DEFAULT now()
);
CREATE INDEX ON security_alerts (created_at DESC);

-- ───────────────────────── Tamper-evident audit log ─────────────────────────

CREATE SEQUENCE audit_log_seq;
CREATE TABLE audit_log (
  id          bigint PRIMARY KEY DEFAULT 0,  -- real value assigned by trigger under lock
  occurred_at timestamptz NOT NULL DEFAULT now(),
  request_id  uuid,
  actor_id    uuid,
  actor_role  user_role,
  action      text NOT NULL,
  target_type text,
  target_id   uuid,
  outcome     text NOT NULL CHECK (outcome IN ('SUCCESS', 'DENIED', 'FAILURE')),
  ip          inet,
  metadata    jsonb,
  prev_hash   bytea NOT NULL DEFAULT ''::bytea,
  entry_hash  bytea NOT NULL DEFAULT ''::bytea
);
CREATE INDEX ON audit_log (actor_id, id DESC);
CREATE INDEX ON audit_log (target_id, id DESC);
CREATE INDEX ON audit_log (action, id DESC);

CREATE FUNCTION audit_canonical(r audit_log) RETURNS text LANGUAGE sql IMMUTABLE AS $$
  SELECT concat_ws('|',
    r.id::text,
    to_char(r.occurred_at AT TIME ZONE 'UTC', 'YYYY-MM-DD"T"HH24:MI:SS.US'),
    coalesce(r.request_id::text, ''), coalesce(r.actor_id::text, ''), coalesce(r.actor_role::text, ''),
    r.action, coalesce(r.target_type, ''), coalesce(r.target_id::text, ''), r.outcome,
    coalesce(host(r.ip), ''), coalesce(r.metadata::text, ''))
$$;

-- Each row's hash covers the previous row's hash: editing or deleting any row breaks the chain.
CREATE FUNCTION audit_chain() RETURNS trigger LANGUAGE plpgsql AS $$
DECLARE prev bytea;
BEGIN
  PERFORM pg_advisory_xact_lock(7272747);          -- serialise appends
  NEW.id := nextval('audit_log_seq');
  NEW.occurred_at := now();
  SELECT entry_hash INTO prev FROM audit_log ORDER BY id DESC LIMIT 1;
  NEW.prev_hash := coalesce(prev, ''::bytea);
  NEW.entry_hash := digest(NEW.prev_hash || convert_to(audit_canonical(NEW), 'UTF8'), 'sha256');
  RETURN NEW;
END $$;
CREATE TRIGGER audit_chain BEFORE INSERT ON audit_log FOR EACH ROW EXECUTE FUNCTION audit_chain();

CREATE FUNCTION audit_immutable() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN RAISE EXCEPTION 'audit_log is append-only'; END $$;
CREATE TRIGGER audit_no_update BEFORE UPDATE OR DELETE ON audit_log
  FOR EACH ROW EXECUTE FUNCTION audit_immutable();
CREATE TRIGGER audit_no_truncate BEFORE TRUNCATE ON audit_log
  FOR EACH STATEMENT EXECUTE FUNCTION audit_immutable();

CREATE FUNCTION audit_verify_chain() RETURNS TABLE (checked bigint, first_broken_id bigint)
LANGUAGE plpgsql STABLE AS $$
DECLARE r audit_log; prev bytea := ''::bytea; n bigint := 0;
BEGIN
  FOR r IN SELECT * FROM audit_log ORDER BY id LOOP
    n := n + 1;
    IF r.prev_hash <> prev
       OR r.entry_hash <> digest(r.prev_hash || convert_to(audit_canonical(r), 'UTF8'), 'sha256') THEN
      checked := n; first_broken_id := r.id; RETURN NEXT; RETURN;
    END IF;
    prev := r.entry_hash;
  END LOOP;
  checked := n; first_broken_id := NULL; RETURN NEXT;
END $$;

-- ───────────────────────── Least-privilege grants ─────────────────────────

REVOKE ALL ON ALL TABLES IN SCHEMA public FROM PUBLIC;
GRANT USAGE ON SCHEMA public TO {{APP_ROLE}};

GRANT SELECT, INSERT, UPDATE, DELETE ON
  totp_credentials, webauthn_credentials, recovery_codes, login_challenges,
  enrollment_sessions, sessions, one_time_tokens, rate_limits, known_devices
TO {{APP_ROLE}};
GRANT SELECT, INSERT, UPDATE ON users TO {{APP_ROLE}};               -- users are never hard-deleted
GRANT SELECT, INSERT, UPDATE ON missions TO {{APP_ROLE}};            -- missions are cancelled, not deleted
GRANT SELECT, INSERT, UPDATE, DELETE ON schedule_entries TO {{APP_ROLE}};
GRANT SELECT, INSERT ON login_events TO {{APP_ROLE}};
GRANT SELECT, INSERT, UPDATE ON security_alerts TO {{APP_ROLE}};
GRANT SELECT, INSERT ON audit_log TO {{APP_ROLE}};                   -- append-only
GRANT USAGE ON SEQUENCE audit_log_seq, login_events_id_seq TO {{APP_ROLE}};
