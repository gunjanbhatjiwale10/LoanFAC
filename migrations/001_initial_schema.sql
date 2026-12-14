-- LoanFAC LOS Migration 001: Core Operational & Governance Schema
-- Dialect compatibility: PostgreSQL Community Edition & SQLite (zero-cost local-first)
-- Idempotent: safe to re-run on clean or existing databases.

CREATE TABLE IF NOT EXISTS policy_rules (
  product TEXT PRIMARY KEY,
  version TEXT NOT NULL,
  effective_date TEXT NOT NULL,
  status TEXT NOT NULL,
  max_foir_pct REAL NOT NULL,
  max_ltv_pct REAL NOT NULL,
  min_cibil_score INTEGER NOT NULL,
  min_business_vintage_months INTEGER NOT NULL,
  require_legal_technical INTEGER NOT NULL,
  deviation_approval_role TEXT NOT NULL,
  base_interest_rate_pct REAL NOT NULL,
  min_age_years INTEGER NOT NULL,
  max_age_at_maturity_salaried INTEGER NOT NULL,
  max_age_at_maturity_self_employed INTEGER NOT NULL,
  max_tenure_months INTEGER NOT NULL,
  max_loan_amount_lakhs REAL NOT NULL,
  allow_partial_disbursement INTEGER NOT NULL,
  max_funding_variance_amount REAL NOT NULL,
  allow_automated_final_approval INTEGER NOT NULL,
  updated_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS users (
  id TEXT PRIMARY KEY,
  name TEXT NOT NULL,
  email TEXT NOT NULL UNIQUE,
  role TEXT NOT NULL,
  employee_id TEXT,
  phone TEXT,
  employment_status TEXT,
  location TEXT,
  business_unit TEXT,
  reporting_manager TEXT,
  branch TEXT NOT NULL,
  region TEXT NOT NULL,
  products_json TEXT NOT NULL,
  status TEXT NOT NULL,
  mfa_enabled INTEGER NOT NULL,
  mfa_enrolled INTEGER NOT NULL DEFAULT 0,
  must_change_password INTEGER NOT NULL DEFAULT 0,
  last_login_at TEXT,
  failed_login_count INTEGER NOT NULL DEFAULT 0,
  locked_until TEXT,
  is_synthetic INTEGER NOT NULL DEFAULT 0,
  created_at TEXT,
  updated_at TEXT,
  approval_limit_lakhs REAL NOT NULL,
  dsa_code TEXT
);

CREATE TABLE IF NOT EXISTS release_gates (
  id TEXT PRIMARY KEY,
  name TEXT NOT NULL,
  scope TEXT NOT NULL,
  exit_criteria TEXT NOT NULL,
  status TEXT NOT NULL,
  verified_by TEXT,
  verified_at TEXT,
  notes TEXT
);

CREATE TABLE IF NOT EXISTS leads (
  id TEXT PRIMARY KEY,
  product TEXT NOT NULL,
  status TEXT NOT NULL,
  created_at TEXT NOT NULL,
  updated_at TEXT NOT NULL,
  payload_json TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS applications (
  id TEXT PRIMARY KEY,
  lead_id TEXT,
  product TEXT NOT NULL,
  status TEXT NOT NULL,
  current_stage INTEGER NOT NULL,
  branch TEXT NOT NULL,
  region TEXT NOT NULL,
  created_at TEXT NOT NULL,
  updated_at TEXT NOT NULL,
  payload_json TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS open_decisions (
  id TEXT PRIMARY KEY,
  status TEXT NOT NULL,
  payload_json TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS audit_events (
  id TEXT PRIMARY KEY,
  timestamp TEXT NOT NULL,
  actor_id TEXT NOT NULL,
  actor_name TEXT NOT NULL,
  actor_role TEXT NOT NULL,
  action TEXT NOT NULL,
  entity_type TEXT NOT NULL,
  entity_id TEXT NOT NULL,
  summary TEXT NOT NULL,
  before_val TEXT,
  after_val TEXT
);

CREATE TABLE IF NOT EXISTS app_config (
  key TEXT PRIMARY KEY,
  value_json TEXT NOT NULL,
  updated_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS idempotency_keys (
  idempotency_key TEXT PRIMARY KEY,
  application_id TEXT NOT NULL,
  created_at TEXT NOT NULL
);
