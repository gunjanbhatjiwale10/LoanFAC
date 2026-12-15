# LoanFAC — Loan Origination System (LOS)

**Milestone M3.0 — Foundation Verification & M4 Readiness Checkpoint (Zero-Cost Local-First Baseline)**

LoanFAC LOS is a local-first, zero-cost Loan Origination System undergoing controlled strangler-fig migration from the legacy Node.js/Express/TypeScript runtime (`/server.ts`) to the mandatory **Java 21 / Spring Boot 3.4 + PostgreSQL Community Edition** target backend (`/backend-java/`). Approved target product catalogue (**P2**): **Loan Against Property (LAP)**, **Business Loan**, **Personal Loan**, **Home Loan**, and **Loan for Purchase of Commercial Property** (five distinct products).

> **M3.0 Checkpoint Status:** **`REJECT M3` (M3 remains OPEN; M4 implementation NOT AUTHORISED)** until host-executed live PostgreSQL validation (`M3.0-01`) and Java Maven build/tests/startup (`M3.0-02`) are independently evidenced. See `/docs/M3.0_VERIFICATION_AND_DECISION_REPORT.md` and `/docs/M3.0_API_MIGRATION_AND_DATA_OWNERSHIP_MATRIX.md`.
>
> **Production Boundary Notice (Gate G6):** This zero-cost local baseline is designed for development, demonstrations, and internal UAT using **synthetic data only**. It must **not** process real customer records or originate live loans until production hosting, TLS, managed database operations, off-device encrypted backups/DR, approved out-of-band reset delivery, regulated provider contracts, penetration testing, and formal Gate G6 approvals are completed.

---

## 1. Free Local Prerequisites (Zero-Cost Stack)

All required components are free, open-source, and run locally on existing hardware without any paid cloud service, API subscription, or commercial library:

- **Node.js 22.14+** (includes built-in `node:sqlite`, `node:crypto`, and `node:test`)
- **npm 10+** (bundled with Node.js)
- **Git** (local version control)
- **Optional — PostgreSQL Community Edition 15+** (local instance for PostgreSQL verification; zero-config local SQLite is the default fallback when `DATABASE_URL` is unset)

---

## 2. Installation

The repository commits `bun.lock` for deterministic, frozen-lockfile installation. Use `bun` for reproducible installs from the committed lockfile (or `npm install` if Bun is not installed locally):

```bash
# 1. Reproducible install from the committed bun.lock (recommended)
bun install --frozen-lockfile

# Alternative (when using npm without Bun)
npm install

# 2. Copy the environment template to a local, git-ignored .env file
cp .env.example .env
```

Never commit `.env`, database files (`data/`), or secret keys to source control.

---

## 3. Environment Variables & Secure Local Secret Generation

Configure `.env` locally before starting the server on an uninitialized database:

| Variable | Required? | Purpose |
| --- | --- | --- |
| `LOS_BOOTSTRAP_SECRET` | **Mandatory on uninitialized DB** | External one-time secret (min 16 chars, non-placeholder) required to create the first System Administrator via `POST /api/iam/bootstrap`. Verified using constant-time SHA-256 comparison and permanently invalidated after bootstrap. |
| `LOS_TOTP_ENCRYPTION_KEY` | **Mandatory for TOTP MFA** | External 32-byte key (64 hex chars or 32-byte base64) used for AES-256-GCM authenticated encryption of TOTP secrets at rest (bound per-user via AAD). Missing/invalid keys fail closed (`503`). |
| `DATABASE_URL` | Optional | PostgreSQL connection URL (e.g., `postgres://loanfac:password@localhost:5432/loanfac_los`) or explicit SQLite path (`sqlite:./data/loanfac.sqlite`). Defaults to local SQLite at `./data/loanfac.sqlite`. |
| `LOS_RELEASE_BUILD` | Optional | Set to `true` (or run with `NODE_ENV=production`) to permanently disable local test role simulation on both API and UI. |
| `PORT` | Optional | HTTP port for the Express + Vite server (default `3000`). |

### Generate Strong Local Secrets (Free Local Commands)

```bash
# Generate LOS_BOOTSTRAP_SECRET (48 hex chars / 192 bits)
node -e "console.log('LOS_BOOTSTRAP_SECRET=' + require('crypto').randomBytes(24).toString('hex'))"

# Generate LOS_TOTP_ENCRYPTION_KEY (64 hex chars / 256-bit AES-GCM key)
node -e "console.log('LOS_TOTP_ENCRYPTION_KEY=' + require('crypto').randomBytes(32).toString('hex'))"
```

Paste both generated lines into your local `.env` file. Do **not** leave placeholder strings (`CHANGE_ME`, `MY_...`, etc.) in `.env`; the server explicitly rejects missing, short, low-entropy, or placeholder values.

---

## 4. First System Administrator Setup (Bootstrap)

No default, shared, or hardcoded administrator credentials ship with LoanFAC LOS.

1. Set a strong `LOS_BOOTSTRAP_SECRET` (and optionally `LOS_TOTP_ENCRYPTION_KEY`) in `.env`.
2. Start the server (`npm run dev`).
3. Open `http://localhost:3000` in your browser. On an uninitialized database, LoanFAC displays the **First-Time System Administrator Setup** screen.
4. Enter:
   - The exact `LOS_BOOTSTRAP_SECRET` from your `.env`
   - A unique User ID (e.g., `ADMIN-001`), Employee ID, Full Name, Corporate Email, and Branch
   - A strong password satisfying the server-side complexity policy (minimum 10 characters, uppercase, digit, special character, non-common password)
5. Submit to provision the first `SYSTEM_ADMIN` atomically:
   - Concurrent bootstrap requests are serialized atomically (SQLite `BEGIN IMMEDIATE` / PostgreSQL advisory lock + write-once `bootstrap_metadata` guard); only one succeeds (`201`) and all others receive `410 Gone`.
   - Bootstrap is **permanently disabled** immediately after creation and cannot be re-enabled through any ordinary API call (including synthetic fixture resets).
   - Both rejected and successful bootstrap attempts are written to `authentication_events` and `audit_events` without logging secrets.
   - After bootstrap completes, you may remove `LOS_BOOTSTRAP_SECRET` from `.env`.
6. Create additional user accounts and roles inside **System Administration → User Management**.

---

## 5. Database Setup & Version-Controlled Migrations (SQLite & PostgreSQL)

Version-controlled SQL migrations in `/migrations/` execute automatically in lexical order on startup and are recorded in `schema_migrations`:
- `/migrations/001_initial_schema.sql` — Core operational, policy, lead, application, audit, and governance tables (`UNIQUE(email)` on `users`).
- `/migrations/002_iam_credentials_and_audit.sql` — `credentials`, `password_resets` (`UNIQUE(token_hash)`), and `authentication_events`, with `FOREIGN KEY (user_id) REFERENCES users(id) ON DELETE CASCADE`.
- `/migrations/003_m2_sessions_and_hardening.sql` — Persistent hashed `sessions` table (with `FOREIGN KEY (user_id) REFERENCES users(id) ON DELETE CASCADE`), session indexes, and `schema_migrations`.
- `/migrations/004_totp_replay_protection.sql` — Concurrency-safe single-use TOTP time-step replay guard (`totp_used_steps`).
- `/backend-java/src/main/resources/db/migration/V1__initial_core_and_iam_schema.sql` — Authoritative Flyway PostgreSQL foundation migration for the Java/Spring Boot backend (see `/backend-java/README.md`).
- Safe additive upgrades (`ALTER TABLE users ...`) run automatically when upgrading pre-existing v1.0 / M1 databases.

### Option A: Local SQLite (Zero-Config Default)
- Leave `DATABASE_URL` unset (or set `DATABASE_URL="sqlite:./data/loanfac.sqlite"`).
- LoanFAC creates `./data/loanfac.sqlite` in WAL mode with `PRAGMA foreign_keys = ON`, `busy_timeout = 5000`, and serialized `BEGIN IMMEDIATE` transactions.

### Option B: Local PostgreSQL Community Edition
1. Install PostgreSQL Community Edition locally and start the local service.
2. Create a local database and role:
   ```bash
   createuser -P loanfac
   createdb -O loanfac loanfac_los
   ```
3. Set `DATABASE_URL` in `.env`:
   ```env
   DATABASE_URL="postgres://loanfac:<your-local-password>@localhost:5432/loanfac_los"
   ```
4. Start LoanFAC (`npm run dev`). Tables, indexes, `schema_migrations`, and synthetic demo fixtures initialize automatically.

---

## 6. Start, Build & Stop Commands

```bash
# Development mode (Express API + Vite middleware on port 3000)
npm run dev

# Type-check & ESLint check (Node/TS baseline)
npm run lint

# Prettier formatting check
npm run format:check

# Build production frontend bundle
npm run build

# Start in release mode (disables test role simulation)
NODE_ENV=production LOS_RELEASE_BUILD=true npm start

# Stop the local server
# Press Ctrl+C in the terminal running the process
```

---

## 7. Repeatable Backup & Restore Procedures

> Local backups on the same machine do **not** constitute disaster recovery. Store local test backups on a separate or removable drive and never place them in a public directory.

### A. In-App Logical Snapshot (SHA-256 Verified, Secrets Excluded)
1. **Export:** Sign in as `SYSTEM_ADMIN` → **System Administration → Zero-Cost Baseline, Backup & Gates** → **Download Local Backup Snapshot (.json)** (`GET /api/admin/backup`). Password hashes, TOTP secrets, and session tokens are excluded.
2. **Verify:** Click **Verify Restore Snapshot (.json)** (`POST /api/admin/restore-verify`) to validate schema structure and SHA-256 checksum before restoring.
3. **Restore:** Enter your System Administrator password and select the verified `.json` snapshot under **Restore Snapshot (.json)** (`POST /api/admin/restore`). Business records (`policy_rules`, `leads`, `applications`, `open_decisions`, `release_gates`) are restored atomically inside a database transaction while preserving IAM credentials, active sessions, and the permanent bootstrap lock.

### B. Local SQLite File Backup & Restore
```bash
# Stop the server first (or use sqlite3 .backup for a hot copy)
cp data/loanfac.sqlite backups/loanfac_backup_$(date +%F).sqlite

# Restore
cp backups/loanfac_backup_YYYY-MM-DD.sqlite data/loanfac.sqlite
```

### C. Local PostgreSQL Backup & Restore
```bash
# Backup (custom archive format)
pg_dump --format=custom --no-owner --file=backups/loanfac_backup_$(date +%F).dump "$DATABASE_URL"

# Restore into a clean database
pg_restore --clean --if-exists --no-owner --dbname="$DATABASE_URL" backups/loanfac_backup_YYYY-MM-DD.dump
```

### D. Document Directory & Local Configuration Backup/Recovery
1. **Uploaded Documents:** Store any local document uploads outside `/public` (e.g., `./uploads/`). Archive them alongside database backups:
   ```bash
   tar -czf backups/loanfac_docs_$(date +%F).tar.gz uploads/
   # Restore:
   tar -xzf backups/loanfac_docs_YYYY-MM-DD.tar.gz -C .
   ```
2. **Environment Configuration (`.env`):** Back up `.env` (containing `LOS_TOTP_ENCRYPTION_KEY` and `DATABASE_URL`) separately on an encrypted removable medium—never inside source control or alongside unencrypted database dumps. Restoring a database with enrolled TOTP users requires the matching `LOS_TOTP_ENCRYPTION_KEY` (otherwise TOTP decryption fails closed by design).

---

## 8. Password Reset & Controlled Local Administrator Recovery

### A. User Password Reset (`DEVELOPMENT ONLY` Local Delivery)
- Administrators initiate password resets via `POST /api/iam/users/:id/password-reset` after **password re-authentication**.
- Reset tokens are cryptographically random, expiring, single-use, stored **only as SHA-256 hashes** (`password_resets.token_hash`), consumed atomically, and **never written to logs or audit trails**.
- Unknown user IDs, inactive/suspended accounts, and invalid/expired/used tokens return an identical `400` response to prevent account enumeration.
- Initiating or completing a reset immediately revokes all active sessions for the target user.
- **DEVELOPMENT ONLY Delivery:** In this zero-cost local baseline, the API returns the one-time reset token to the authenticated System Administrator UI tagged with `deliveryChannel: "LOCAL_DEV_ONLY"` and an explicit `DEVELOPMENT ONLY` warning.
- **Production Requirement (Mandatory before Gate G6):** Production deployments **must** replace the local response echo with an approved out-of-band secure delivery channel and **must never** return raw reset tokens in HTTP API responses.

### B. Controlled Local System Administrator Recovery CLI (Host-Shell Only)
If a System Administrator is locked out or loses MFA access, bootstrap is **never** re-enabled over HTTP. Instead, an operator with local host shell access runs the audited recovery CLI:

```bash
# Supply the replacement password via an environment variable (never in CLI argv)
LOS_RECOVERY_PASSWORD="<NewStrongPassword#2026!>" npm run admin:recover -- \
  --user-id ADMIN-001 \
  --password-env LOS_RECOVERY_PASSWORD \
  --reason "INC-2026-001 Verified administrator lockout recovery" \
  --confirm-local-recovery \
  --reset-mfa
```

- Strictly restricted to accounts that already hold `SYSTEM_ADMIN` (cannot escalate standard users).
- Enforces active server-side password policy, revokes all active sessions for that administrator, sets `mustChangePassword = true`, and writes `ADMIN_RECOVERY` (`authentication_events`) and `LOCAL_ADMIN_RECOVERY` (`audit_events`) without logging the password.

---

## 9. Running Automated Tests

LoanFAC includes automated Node.js security & regression suites (`tests/m2-security.test.ts` and `tests/m2-regression.test.ts`) using Node's built-in test runner (`node:test`) covering **22 test cases**, plus the Java/Spring Boot JUnit 5 & PostgreSQL integration suite in `/backend-java/`:
- First-admin bootstrap failure/success, constant-time verification, permanent disable, audit logging, and 8-way concurrent race protection
- Controlled local System Administrator recovery CLI (`scripts/recover-admin.ts`)
- Salted `scrypt` password hashing, verification, and credential non-exposure
- AES-256-GCM TOTP at-rest encryption, AAD binding, tamper rejection, and fail-closed key handling
- Invalid login throttling, temporary lockout, and session revocation on lockout
- Password reset admin re-auth, `DEVELOPMENT ONLY` / `LOCAL_DEV_ONLY` tagging, account enumeration prevention, zero log leaks, expiry, and atomic single-use redemption
- Real RFC 6238 TOTP enrollment/verification, concurrent single-use replay rejection, and deterministic clean + reused-database repeatability (`M3.0-04`)
- Remote PostgreSQL strict TLS (`verify-full`) enforcement + live OpenSSL negative TLS handshake verification rejecting untrusted, hostname-mismatched, and expired certificates (`M3.0-05`)
- Direct API server-side RBAC matrix across all 13 LoanFAC roles, segregation of duties, Last Active System Administrator protection, and release-build role-simulation disablement
- Session expiry, logout, and revocation on password/MFA/role/status changes
- Version-controlled SQL migrations (`001..004`), foreign-key & UNIQUE constraint enforcement, legacy v1.0 upgrade migration, transaction rollback, concurrent writes, restart persistence, SHA-256 backup/restore, and PostgreSQL placeholder/transaction contract checks
- Full 11-module LoanFAC business regression (Dashboard, Lead Management, Application Capture, Applicant/Co-applicant, Document Upload/Malware/RBAC, Credit/Deviation, Legal, Technical, Sanction, Disbursement, and MIS CSV Export)

```bash
# Run the full local Node.js test suite twice consecutively (SQLite + live OpenSSL TLS)
npm test && npm test

# Also execute the live PostgreSQL integration test against a local PostgreSQL database
TEST_POSTGRES_URL="postgres://loanfac:<password>@localhost:5432/loanfac_los_test" npm test

# Run the Java/Spring Boot Checkstyle, unit, MockMvc, and live PostgreSQL integration tests (requires JDK 21, Maven 3.9+, PostgreSQL 15+)
cd backend-java && mvn clean verify
```

See `/docs/M3.0_VERIFICATION_AND_DECISION_REPORT.md`, `/docs/M3.0_API_MIGRATION_AND_DATA_OWNERSHIP_MATRIX.md`, and `/docs/M2_SECURITY_AUDIT_AND_TRACEABILITY.md` for full evidence, migration mapping, and traceability.

---

## 10. Troubleshooting

- **`503` / "LOS_BOOTSTRAP_SECRET is not configured" on fresh DB:** Generate a random 16+ character secret (Section 3), add it to `.env`, and restart the server. Avoid placeholder words like `CHANGE_ME` or `MY_SECRET`.
- **`503` when enrolling TOTP MFA or signing in with MFA:** Set a valid 32-byte `LOS_TOTP_ENCRYPTION_KEY` (64 hex chars or base64) in `.env` and restart. If the key was changed after TOTP enrollment, previously encrypted secrets cannot be decrypted (by design, fail-closed); an admin must reset/disable the user's MFA or restore the original key.
- **Cannot disable role simulation or enable it in release mode:** When `NODE_ENV=production` or `LOS_RELEASE_BUILD=true`, role simulation is permanently locked off server-side.
- **Cannot deactivate/demote System Administrator (`409`):** Create and activate a second `SYSTEM_ADMIN` account first; Last Active System Administrator protection prevents lockouts.
- **Port 3000 already in use:** Set `PORT=3001` in `.env` or stop the conflicting local process.
- **PostgreSQL connection refused:** Ensure local PostgreSQL is running (`pg_isready`), credentials in `DATABASE_URL` match, and the target database exists.
