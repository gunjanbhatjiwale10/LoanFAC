-- LoanFAC LOS Migration 002: IAM Credentials, Single-Use Password Resets & Security Audit Trail
-- Dialect compatibility: PostgreSQL Community Edition & SQLite (with PRAGMA foreign_keys = ON)
-- Enforces foreign-key integrity to users(id) and unique token_hash constraints.

CREATE TABLE IF NOT EXISTS credentials (
  user_id TEXT PRIMARY KEY,
  password_hash TEXT NOT NULL,
  salt_hex TEXT NOT NULL,
  hash_algorithm TEXT NOT NULL,
  totp_secret TEXT,
  totp_enrolled INTEGER NOT NULL DEFAULT 0,
  changed_at TEXT NOT NULL,
  FOREIGN KEY (user_id) REFERENCES users(id) ON DELETE CASCADE
);

CREATE TABLE IF NOT EXISTS password_resets (
  id TEXT PRIMARY KEY,
  user_id TEXT NOT NULL,
  token_hash TEXT NOT NULL UNIQUE,
  initiated_by_id TEXT NOT NULL,
  initiated_by_name TEXT NOT NULL,
  expires_at TEXT NOT NULL,
  used_at TEXT,
  created_at TEXT NOT NULL,
  FOREIGN KEY (user_id) REFERENCES users(id) ON DELETE CASCADE
);

CREATE INDEX IF NOT EXISTS idx_password_resets_user_id ON password_resets(user_id);

CREATE TABLE IF NOT EXISTS authentication_events (
  id TEXT PRIMARY KEY,
  timestamp TEXT NOT NULL,
  event_type TEXT NOT NULL,
  outcome TEXT NOT NULL,
  actor_id TEXT NOT NULL,
  actor_name TEXT NOT NULL,
  actor_role TEXT NOT NULL,
  target_user_id TEXT,
  target_identifier TEXT,
  correlation_id TEXT NOT NULL,
  source_ip TEXT,
  summary TEXT NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_auth_events_timestamp ON authentication_events(timestamp);
