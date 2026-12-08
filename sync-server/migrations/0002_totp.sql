-- Migration: two-step verification (TOTP). Apply once to an existing database:
--   npx wrangler d1 execute lados-sync --file=./migrations/0002_totp.sql --remote
-- (A fresh database gets everything from schema.sql; this is only for databases
-- created before 2FA.)

ALTER TABLE accounts ADD COLUMN totp_secret TEXT;
ALTER TABLE accounts ADD COLUMN totp_enabled_at INTEGER;
ALTER TABLE accounts ADD COLUMN totp_last_step INTEGER;

CREATE TABLE IF NOT EXISTS auth_tickets (
  id          TEXT PRIMARY KEY,
  account_id  TEXT NOT NULL,
  purpose     TEXT NOT NULL,
  expires_at  INTEGER NOT NULL
);

CREATE TABLE IF NOT EXISTS totp_pending (
  account_id  TEXT PRIMARY KEY,
  secret      TEXT NOT NULL,
  expires_at  INTEGER NOT NULL
);

CREATE TABLE IF NOT EXISTS backup_codes (
  account_id  TEXT NOT NULL,
  code_hash   TEXT NOT NULL,
  used_at     INTEGER
);
CREATE INDEX IF NOT EXISTS idx_backup_codes_account ON backup_codes(account_id);
