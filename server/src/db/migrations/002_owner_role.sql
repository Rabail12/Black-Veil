-- Adds the OWNER role. Kept in its own migration: a new enum value can't be
-- used in the same transaction that creates it.
ALTER TYPE user_role ADD VALUE IF NOT EXISTS 'OWNER';
