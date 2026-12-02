import type { ColumnType, Generated, Insertable, Selectable } from 'kysely';

export type Role = 'EMPLOYEE' | 'HR' | 'SECURITY_ADMIN' | 'OWNER';
export type UserStatus = 'INVITED' | 'PENDING_APPROVAL' | 'ACTIVE' | 'SUSPENDED' | 'DEACTIVATED';
export type LoginStage = 'AWAIT_TOTP' | 'AWAIT_WEBAUTHN';
export type TokenPurpose = 'ENROLLMENT' | 'PASSWORD_RESET' | 'MFA_RESET';
export type MissionStatus = 'ASSIGNED' | 'ACKNOWLEDGED' | 'IN_PROGRESS' | 'COMPLETED' | 'CANCELLED';
export type Classification = 'CONFIDENTIAL' | 'SECRET' | 'TOP_SECRET';

type Timestamp = ColumnType<Date, Date | string, Date | string>;
type DefaultTimestamp = ColumnType<Date, Date | string | undefined, Date | string>;
type Bytes = ColumnType<Buffer, Buffer, Buffer>;
/** int8 columns come back from pg as strings. */
type Int8 = ColumnType<string, string | number | bigint, string | number | bigint>;

export interface UsersTable {
  id: string;
  employee_code: string;
  email: string;
  full_name_enc: Bytes;
  role: Generated<Role>;
  status: Generated<UserStatus>;
  password_hash: string | null;
  password_changed_at: Timestamp | null;
  failed_login_count: Generated<number>;
  locked_until: Timestamp | null;
  status_changed_at: Timestamp | null;
  status_changed_by: string | null;
  status_reason: string | null;
  created_by: string | null;
  created_at: DefaultTimestamp;
  updated_at: DefaultTimestamp;
}

export interface TotpCredentialsTable {
  user_id: string;
  secret_enc: Bytes;
  confirmed_at: Timestamp | null;
  last_used_step: Int8 | null;
}

export interface WebauthnCredentialsTable {
  id: Generated<string>;
  user_id: string;
  credential_id: string;
  public_key: Bytes;
  sign_count: Int8;
  transports: ColumnType<string[], string[] | undefined, string[]>;
  aaguid: string | null;
  backed_up: Generated<boolean>;
  nickname: string | null;
  created_at: DefaultTimestamp;
  last_used_at: Timestamp | null;
}

export interface RecoveryCodesTable {
  id: Generated<string>;
  user_id: string;
  code_hash: Bytes;
  used_at: Timestamp | null;
}

export interface LoginChallengesTable {
  id: Generated<string>;
  token_hash: Bytes;
  user_id: string;
  stage: LoginStage;
  webauthn_challenge: string | null;
  used_recovery: Generated<boolean>;
  attempts: Generated<number>;
  ip: string;
  user_agent: string | null;
  created_at: DefaultTimestamp;
  expires_at: Timestamp;
}

export interface EnrollmentSessionsTable {
  id: Generated<string>;
  token_hash: Bytes;
  user_id: string;
  purpose: 'ENROLLMENT' | 'MFA_RESET';
  password_set: Generated<boolean>;
  totp_confirmed: Generated<boolean>;
  passkey_registered: Generated<boolean>;
  webauthn_challenge: string | null;
  attempts: Generated<number>;
  created_at: DefaultTimestamp;
  expires_at: Timestamp;
}

export interface SessionsTable {
  id: Generated<string>;
  token_hash: Bytes;
  user_id: string;
  csrf_token: string;
  ip: string;
  user_agent: string | null;
  created_at: DefaultTimestamp;
  last_seen_at: DefaultTimestamp;
  idle_expires_at: Timestamp;
  abs_expires_at: Timestamp;
  reauth_at: Timestamp | null;
  webauthn_challenge: string | null;
  revoked_at: Timestamp | null;
  revoked_reason: string | null;
}

export interface OneTimeTokensTable {
  id: Generated<string>;
  user_id: string;
  purpose: TokenPurpose;
  token_hash: Bytes;
  created_by: string | null;
  created_at: DefaultTimestamp;
  expires_at: Timestamp;
  used_at: Timestamp | null;
}

export interface RateLimitsTable {
  key: string;
  count: number;
  window_start: Timestamp;
}

export interface MissionsTable {
  id: string;
  assignee_id: string;
  codename: string;
  briefing_enc: Bytes;
  classification: Classification;
  status: Generated<MissionStatus>;
  starts_at: Timestamp | null;
  due_at: Timestamp | null;
  created_by: string;
  created_at: DefaultTimestamp;
  updated_at: DefaultTimestamp;
}

export interface ScheduleEntriesTable {
  id: string;
  employee_id: string;
  mission_id: string | null;
  starts_at: Timestamp;
  ends_at: Timestamp;
  title_enc: Bytes;
  location_enc: Bytes | null;
  notes_enc: Bytes | null;
  created_by: string;
  created_at: DefaultTimestamp;
}

export interface LoginEventsTable {
  id: Generated<Int8>;
  user_id: string | null;
  identifier_hash: Bytes | null;
  stage: string;
  outcome: string;
  ip: string;
  user_agent: string | null;
  risk_score: number | null;
  risk_reasons: string[] | null;
  created_at: DefaultTimestamp;
}

export interface KnownDevicesTable {
  user_id: string;
  device_hash: Bytes;
  first_seen_at: DefaultTimestamp;
  last_seen_at: DefaultTimestamp;
}

export interface SecurityAlertsTable {
  id: Generated<string>;
  user_id: string | null;
  type: string;
  severity: 'LOW' | 'MEDIUM' | 'HIGH';
  details: ColumnType<unknown, string, string>;
  acknowledged_by: string | null;
  acknowledged_at: Timestamp | null;
  created_at: DefaultTimestamp;
}

export interface AuditLogTable {
  id: Generated<Int8>;
  occurred_at: DefaultTimestamp;
  request_id: string | null;
  actor_id: string | null;
  actor_role: Role | null;
  action: string;
  target_type: string | null;
  target_id: string | null;
  outcome: 'SUCCESS' | 'DENIED' | 'FAILURE';
  ip: string | null;
  metadata: ColumnType<unknown, string | null, never>;
  prev_hash: ColumnType<Buffer, never, never>;
  entry_hash: ColumnType<Buffer, never, never>;
}

export interface DB {
  users: UsersTable;
  totp_credentials: TotpCredentialsTable;
  webauthn_credentials: WebauthnCredentialsTable;
  recovery_codes: RecoveryCodesTable;
  login_challenges: LoginChallengesTable;
  enrollment_sessions: EnrollmentSessionsTable;
  sessions: SessionsTable;
  one_time_tokens: OneTimeTokensTable;
  rate_limits: RateLimitsTable;
  missions: MissionsTable;
  schedule_entries: ScheduleEntriesTable;
  login_events: LoginEventsTable;
  known_devices: KnownDevicesTable;
  security_alerts: SecurityAlertsTable;
  audit_log: AuditLogTable;
}

export type User = Selectable<UsersTable>;
export type NewUser = Insertable<UsersTable>;
export type LoginChallenge = Selectable<LoginChallengesTable>;
export type EnrollmentSession = Selectable<EnrollmentSessionsTable>;
