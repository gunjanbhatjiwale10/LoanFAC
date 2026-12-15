-- LoanFAC LOS Migration 004: M2.1 Gate Closure — Concurrency-Safe TOTP Time-Step Replay Protection
-- Dialect compatibility: PostgreSQL Community Edition & SQLite (with PRAGMA foreign_keys = ON)
-- Enforces single-use RFC 6238 time-step acceptance across sequential and concurrent authentication attempts.

CREATE TABLE IF NOT EXISTS totp_used_steps (
  user_id TEXT NOT NULL,
  time_step BIGINT NOT NULL,
  used_at TEXT NOT NULL,
  PRIMARY KEY (user_id, time_step),
  FOREIGN KEY (user_id) REFERENCES users(id) ON DELETE CASCADE
);

CREATE INDEX IF NOT EXISTS idx_totp_used_steps_user_step ON totp_used_steps(user_id, time_step);
