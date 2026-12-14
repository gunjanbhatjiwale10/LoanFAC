# LoanFAC LOS — Milestone M2 Security Audit, Architecture Map & Requirement Traceability

**Scope:** Milestone M2 — Authentication, Administrator Security & Database Foundation Hardening (Sequences 1–8)  
**Constraint:** Zero-Cost, Local-First Development Baseline (Synthetic Data Only)  
**Production Boundary:** This milestone hardens the local development and UAT foundation. It is **not** a production readiness sign-off (Gate G6 remains separate).

---

## 1. Architecture Map & Component Inventory (Sequence 2)

| Layer | Implementation in Repository | Entry Points / Key Files | Notes |
| --- | --- | --- | --- |
| **Web Frontend** | React 19 + TypeScript + Vite + Tailwind CSS | `/index.html`, `/src/main.tsx`, `/src/App.tsx`, `/src/lib/api.ts`, `/src/components/*` | In-memory bearer session handling; role-scoped views; zero plaintext credentials or secrets in client bundle. |
| **Backend API Server** | Node.js 22 + Express 4 + TypeScript (`tsx`) | `/server.ts` (`createApp`, `startServer`) | Modular monolith REST API (`/api/*`); server-side authentication, RBAC, maker-checker, workflow guards, and audit logging. |
| **Cryptography & Security Core** | Node.js built-in `node:crypto` | `/server/crypto.ts`, `/server/totp.ts` | Salted `scrypt` (`N=16384, r=8, p=1`), constant-time SHA-256 secret comparison, AES-256-GCM TOTP at-rest encryption with user-bound AAD, RFC 6238 TOTP. |
| **Database Layer** | Dual-engine SQL (`pg` for PostgreSQL + `node:sqlite` for local fallback) | `/server/db.ts`, `/migrations/001_initial_schema.sql`, `/migrations/002_iam_credentials_and_audit.sql`, `/migrations/003_m2_sessions_and_hardening.sql` | Parameterized queries, transactional execution (`BEGIN IMMEDIATE` / `pg_advisory_xact_lock`), WAL mode, foreign-key & UNIQUE constraints, repeatable SQL migrations. |
| **Local Host Admin Recovery** | Host-shell CLI (never exposed via HTTP) | `/scripts/recover-admin.ts` (`npm run admin:recover`) | Requires `--confirm-local-recovery`, `--reason`, and password via `--password-env`; unlocks/reactivates `SYSTEM_ADMIN`, revokes sessions, enforces password change, and writes audit records. |
| **Business Calculations** | Shared pure TypeScript engine | `/src/shared/calculations.ts`, `/src/shared/types.ts` | Configurable FOIR, LTV, EMI, age/tenure, and dynamic policy deviation detection. |
| **Automated Tests** | Node built-in `node:test` + `assert/strict` | `/tests/m2-security.test.ts`, `/tests/m2-regression.test.ts` | 18 automated test cases (17 executed & passing on SQLite; 1 live PostgreSQL test explicitly marked `NOT TESTED` in container without Postgres daemon). |
| **Android Sales Application** | **Not present in this repository** | Web-based offline draft sync simulator exists at `/src/components/FieldMobileView.tsx` + `POST /api/offline-sync` | Native Kotlin/Android client is outside this web workspace and remains tracked separately under Release Gate G4. |

---

## 2. Security Gap & Audit Findings Report (Critical / High / Medium / Low)

### Remediated Findings in Milestone M2

| ID | Severity | Finding (Pre-M2 Baseline) | Remediation Implemented & Verified |
| --- | --- | --- | --- |
| **SEC-001** | **Critical** | `LOS_BOOTSTRAP_SECRET` was optional on an uninitialized database, permitting unauthenticated network callers to claim the first System Administrator without an external secret. | Made `LOS_BOOTSTRAP_SECRET` strictly mandatory on uninitialized DBs (`server/crypto.ts`, `server.ts`); rejects missing, short (`<16` chars), low-entropy, or placeholder values (`503`); compares via constant-time SHA-256 digest (`403` on mismatch). |
| **SEC-002** | **Critical** | Non-atomic first-admin creation allowed a race condition if two simultaneous `POST /api/iam/bootstrap` requests arrived together. | Implemented `bootstrapFirstAdminAtomic()` inside a database transaction (`BEGIN IMMEDIATE` on SQLite / `pg_advisory_xact_lock` on PostgreSQL) with write-once `app_config` (`ON CONFLICT(key) DO NOTHING`). Verified by 8-way concurrent test. |
| **SEC-003** | **Critical** | TOTP MFA secrets (`credentials.totp_secret`) were stored unencrypted in the database. | Encrypted all TOTP secrets at rest with AES-256-GCM (`enc:aes256gcm:v1:${iv}:${tag}:${ciphertext}`) using external `LOS_TOTP_ENCRYPTION_KEY` and per-user AAD (`loanfac:totp:v1:${userId}`). Fails closed (`503`) if key is missing/invalid/mismatched. |
| **SEC-004** | **High** | Active user sessions were stored only in volatile in-memory `Map`, preventing restart persistence, cross-process revocation, and DB-level auditing. | Migrated sessions to SQL table `sessions` storing SHA-256 token hashes (`token_hash`), expiration timestamps, and `FOREIGN KEY (user_id) REFERENCES users(id) ON DELETE CASCADE`. Automatically revokes sessions on logout, lockout, password change/reset, MFA disable, deactivation, role change, and admin recovery. |
| **SEC-005** | **High** | Password reset redemption checked token state outside an atomic transaction and returned distinct error messages (`400` vs `403`) that could leak account existence or status. | Implemented atomic `consumePasswordResetAtomic()` (`UPDATE ... WHERE used_at IS NULL AND expires_at > ?`) and unified unknown-user, inactive/suspended-user, and invalid/expired/used-token failures to an identical `400` response. |
| **SEC-006** | **High** | External `DSA_CONNECTOR` accounts were able to invoke `GET /api/reports/export` (bulk MIS CSV export). | Added explicit server-side role block (`403`) preventing `DSA_CONNECTOR` from exporting MIS CSV reports, isolating external partners from internal MIS permissions. |
| **SEC-007** | **High** | No controlled audited recovery procedure existed if all System Administrators were locked out or lost MFA access. | Implemented host-shell-only CLI `/scripts/recover-admin.ts` (`npm run admin:recover`) executing `recoverSystemAdminAtomic()` inside a DB transaction; strictly limited to existing `SYSTEM_ADMIN` accounts, revokes all sessions, forces password change, and writes `ADMIN_RECOVERY` & `LOCAL_ADMIN_RECOVERY` audit events without logging secrets. |
| **SEC-008** | **Medium** | `toPostgresPlaceholders` could rewrite `?` inside SQL single-quoted string literals, and legacy v1.0 upgrades lacked `users.status` column backfill and explicit foreign-key constraints. | Hardened `toPostgresPlaceholders` with a single-quote-aware parser; externalized DDL into version-controlled `/migrations/001..003.sql` with `FOREIGN KEY ... ON DELETE CASCADE` and `UNIQUE` constraints; preserved additive legacy upgrade migrations. |
| **SEC-009** | **Medium** | Concurrent `POST /api/leads` requests could collide on sequential lead IDs (`1001 + existingLeads.length`). | Added cryptographic 4-hex random suffix to generated lead IDs to prevent primary-key collisions under concurrency. |
| **SEC-010** | **Low** | Test-only role simulation needed an explicit release-build lockout independent of DB toggle state, and local password reset responses needed an unmistakable `DEVELOPMENT ONLY` notice. | Enforced `NODE_ENV=production` / `LOS_RELEASE_BUILD=true` server-side lockout on `POST /api/auth/switch-role` (`403`) and UI toggle; labelled reset response with `deliveryChannel: "LOCAL_DEV_ONLY"` and explicit `"DEVELOPMENT ONLY"` notice. |

### Remaining Pre-Production Limitations & Risks (Tracked Under Gate G6)

| Risk Area | Severity | Current M2 Status | Required Action Before Production (Gate G6) |
| --- | --- | --- | --- |
| Live PostgreSQL Server Verification | High | Driver, parameterized SQL, advisory locks, and SQL migrations implemented & contract-tested; **live PostgreSQL daemon test NOT TESTED** in this container (no Postgres server installed). | Execute `TEST_POSTGRES_URL="postgres://..." npm test` and `pg_dump`/`pg_restore` against a live PostgreSQL Community Edition instance on the host machine. |
| Out-of-Band Password Reset Delivery | High | Local-only API echo clearly tagged `LOCAL_DEV_ONLY` / `DEVELOPMENT ONLY`. | Replace with approved authenticated corporate email/SMS gateway delivering signed reset links out-of-band; remove raw token from HTTP response. |
| Transport & Cookie/Host Security | High | Localhost HTTP development mode; in-memory Bearer tokens; no WAF or external reverse proxy. | Enforce HTTPS/TLS 1.3, HSTS, strict CORS allowlist, reverse-proxy rate limiting, and host/disk encryption. |
| Document Storage & Malware Scanning | Medium | Metadata/filename quarantine in local baseline; no external binary AV daemon or encrypted object store. | Store uploaded files outside web root in encrypted object storage with real antivirus scanning (e.g., ClamAV) and signed backend-mediated downloads. |
| Native Android Sales Client | Medium | Not part of this web repository (`FieldMobileView.tsx` simulates offline sync). | Build and test native Kotlin Android app under Gate G4 against the same authenticated backend APIs. |

---

## 3. Version-Controlled Database Migration Scripts (Sequence 7)

| Script | Purpose | Key Constraints / Indexes |
| --- | --- | --- |
| `/migrations/001_initial_schema.sql` | Core LoanFAC operational & governance tables (`policy_rules`, `users`, `release_gates`, `leads`, `applications`, `open_decisions`, `audit_events`, `app_config`, `idempotency_keys`) | Primary keys on all tables; `UNIQUE` constraint on `users.email`. |
| `/migrations/002_iam_credentials_and_audit.sql` | IAM tables (`credentials`, `password_resets`, `authentication_events`) | `FOREIGN KEY (user_id) REFERENCES users(id) ON DELETE CASCADE` on `credentials` and `password_resets`; `UNIQUE` on `password_resets.token_hash`; indexes on `password_resets(user_id)` and `authentication_events(timestamp)`. |
| `/migrations/003_m2_sessions_and_hardening.sql` | Milestone M2 persistent hashed `sessions` table and `schema_migrations` registry | `FOREIGN KEY (user_id) REFERENCES users(id) ON DELETE CASCADE` on `sessions`; indexes on `sessions(user_id)` and `sessions(expires_at)`. |

---

## 4. Requirement-to-Test Traceability Matrix (Sequence 8)

Status definitions per Sequence 8:
- **`PASS`** — verified by executed automated test.
- **`PARTIAL`** — implementation exists, verification incomplete.
- **`FAIL`** — test failed or requirement unsatisfied.
- **`NOT TESTED`** — no execution evidence.

| Seq / Req ID | Requirement Summary | Verification Test / Evidence | Status |
| --- | --- | --- | --- |
| **Seq 3 / IAM-BOOT-001..006** | Mandatory `LOS_BOOTSTRAP_SECRET`, placeholder rejection, constant-time compare, atomic concurrent bootstrap, permanent disable, audit events | `tests/m2-security.test.ts` #6 & #7 (8-way concurrent race test, invalid/missing/placeholder rejection, permanent `410`, audit log check) | **PASS** |
| **Seq 3 & 5 / Admin Recovery** | Controlled host-only System Administrator recovery with audit trail & session revocation | `tests/m2-regression.test.ts` #2 (spawns `scripts/recover-admin.ts`; verifies refusal without confirm, refusal on non-admin, unlock, session revocation, `mustChangePassword`, `ADMIN_RECOVERY` audit) | **PASS** |
| **Seq 4 / IAM-CRED-001..003** | Salted `scrypt` password hashing, unique salt, server-side complexity & common-password policy, zero API/backup hash exposure | `tests/m2-security.test.ts` #8 | **PASS** |
| **Seq 4 / TOTP At-Rest Encryption** | AES-256-GCM encryption of TOTP secrets with external key, user-bound AAD, tamper detection, fail-closed on missing/wrong key | `tests/m2-security.test.ts` #9 & #12 | **PASS** |
| **Seq 5 / IAM-CRED-004..006** | Expiring, single-use hashed password reset tokens, admin re-auth, `DEVELOPMENT ONLY` label, zero log leaks, account enumeration prevention | `tests/m2-security.test.ts` #11 & `tests/m2-regression.test.ts` #3 | **PASS** |
| **Seq 6 / IAM-AUTH-001..006** | Login throttling/lockout, session expiry, secure logout, session revocation on password/role/status/MFA change, release-build role-simulation disable | `tests/m2-security.test.ts` #10, #13, #15 | **PASS** |
| **Seq 6 / IAM-USER-001..008** | All-13-roles direct API server-side RBAC enforcement, privilege escalation prevention, Last Active System Administrator protection | `tests/m2-security.test.ts` #13, #14 & `tests/m2-regression.test.ts` #4 | **PASS** |
| **Seq 7 / SQL Migrations, FKs & UNIQUE** | Version-controlled SQL migrations (`001..003`), `PRAGMA foreign_keys = ON` orphan rejection, `UNIQUE` email & token hash enforcement, legacy v1.0 upgrade | `tests/m2-regression.test.ts` #1 & `tests/m2-security.test.ts` #16 | **PASS** |
| **Seq 7 / Persistence, Tx & Backup/Restore (SQLite)** | Restart persistence, rollback on failed tx, concurrent writes, SHA-256 logical backup export, verify & transactional restore | `tests/m2-security.test.ts` #16 | **PASS** |
| **Seq 7 / PostgreSQL Driver SQL Contract** | Quote-safe `?` -> `$N` placeholder rewriting and `PoolClient` transaction contract | `tests/m2-security.test.ts` #17 | **PASS** |
| **Seq 7 / Live PostgreSQL Server Integration** | Clean live PostgreSQL server schema creation, bootstrap, restart persistence, and `pg_dump`/`pg_restore` | `tests/m2-security.test.ts` #18 (`SKIP`: no live PostgreSQL daemon installed in container) | **NOT TESTED** |
| **Seq 8 / 11-Module Business Regression** | Dashboard, Lead Management, Application Capture, Applicant/Co-applicant, Document Upload/Malware/RBAC, Credit/Deviation, Legal, Technical, Sanction, Disbursement, MIS Export | `tests/m2-regression.test.ts` #5 (all 11 modules exercised end-to-end over real HTTP + SQLite without weakening any business rules) | **PASS** |
| **Gate G4 / Native Android App** | Native Kotlin Android sales client | Not present in this web workspace | **NOT TESTED** |

---

## 5. Zero-Cost Compliance Confirmation

Confirmed: **Zero paid services, paid APIs, cloud subscriptions, managed databases, or commercial libraries** were introduced during Milestone M2. Every runtime and test component (`node:crypto`, `node:sqlite`, `node:test`, `pg`, `express`, `react`, `vite`, `tailwindcss`, `lucide-react`, `motion`, `tsx`, `typescript`, `dotenv`) is free and open-source, operating strictly locally.
