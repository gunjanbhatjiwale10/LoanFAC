# LoanFAC LOS — M3 Prompt 3: M2.1 Gate Closure & Security Verification Report

**Document Version:** 1.0  
**Date:** 15 December 2026  
**Milestone Gate:** M2.1 Security & PostgreSQL Gate Closure (Prompt 3 of M3 Sequential Pack)  
**Overall M2.1 Gate Status:** **`PARTIAL / STILL BLOCKED ON LIVE POSTGRESQL (`DEF-M2.1-001`)`** — **HOLD M3 FEATURE IMPLEMENTATION (PROMPTS 5–10) & CUTOVER**

---

## 1. M2.1 Unresolved Gate Disposition Summary

| Defect / Gate ID | Severity | Requirement | Action Taken in Prompt 3 | Verification Status |
| --- | --- | --- | --- | --- |
| **DEF-M2.1-003** | **Medium** | Concurrency-safe single-use TOTP time-step replay protection (including concurrent attempts, zero code/secret logging) | Added `/migrations/004_totp_replay_protection.sql` (`totp_used_steps` PK `(user_id, time_step)`), `verifyTotpCodeWithStep()` in `server/totp.ts`, atomic `consumeTotpTimeStepAtomic()` in `server/db.ts`, wired into `/api/auth/login` and `/api/auth/mfa/verify-enroll` with `MFA_REPLAY_BLOCKED` audit events. | **`PASS` (CLOSED)** — Verified via 8-way concurrent HTTP replay test + sequential/older-step replay test + zero secret/code log assertion. |
| **DEF-M2.1-004** | **Medium (Pre-Prod)** | Remote PostgreSQL TLS certificate & hostname verification (no `rejectUnauthorized: false` for remote deployments) | Replaced insecure remote SSL option in `server/db.ts` with strict `resolvePostgresSslConfig()` enforcing `rejectUnauthorized: true`, `minVersion: 'TLSv1.2'`, `tls.checkServerIdentity`, optional `PGSSLROOTCERT`/`LOS_PG_CA_CERT_PATH`, and fail-closed rejection (`PostgresTlsConfigError`) of remote `sslmode=disable/allow/prefer/no-verify`. Updated `.env.example`. | **`PASS` (CLOSED)** — Verified via unit tests covering loopback, remote default TLS, custom CA PEM loading, missing CA fail-closed, and rejection of all insecure `sslmode` values. |
| **DEF-M2.1-001** | **High** | Live PostgreSQL clean-DB migrations, critical identity/security flows, restart persistence, and `pg_dump`/`pg_restore` | Re-probed environment (`postgres`, `psql`, `pg_ctl`, `initdb`, `pg_dump`, `pg_restore`, `docker` all **`NOT FOUND`**). No local PostgreSQL daemon exists in this sandbox container. SQLite is **not** substituted. | **`BLOCKED` (OPEN)** — Must be executed on a local host with PostgreSQL Community Edition 15+ before closing M2.1 or starting Prompts 5–10. |
| **DEF-M2.1-005** | **Low (Backlog)** | ESLint / Prettier configuration | Recorded with owner (Engineering) and target (M3.0 post-gate). Does not block M3 design. | **`OPEN` (Backlog)** |

---

## 2. Environment Probe Evidence (Live PostgreSQL & Java Toolchain)

Command executed:
```bash
for cmd in java javac mvn gradle postgres psql pg_ctl initdb pg_dump pg_restore docker; do
  p=$(command -v "$cmd" 2>/dev/null || true)
  if [ -n "$p" ]; then echo "$cmd: $p"; else echo "$cmd: NOT FOUND"; fi
done
```
Observed output (exit code `0`):
- `java: NOT FOUND`
- `javac: NOT FOUND`
- `mvn: NOT FOUND`
- `gradle: NOT FOUND`
- `postgres: NOT FOUND`
- `psql: NOT FOUND`
- `pg_ctl: NOT FOUND`
- `initdb: NOT FOUND`
- `pg_dump: NOT FOUND`
- `pg_restore: NOT FOUND`
- `docker: NOT FOUND`

**Conclusion:** Live PostgreSQL verification (`AC-10`) and Java/Spring Boot compilation (`Prompt 4`) are both **environmentally `BLOCKED`** inside this container and MUST be executed on a local developer host with PostgreSQL Community Edition 15+, JDK 21, and Maven 3.9+.

---

## 3. Automated Test Execution Evidence (Node.js Security & Regression Suites)

Command executed: `npm test` (`node --import tsx --test tests/m2-security.test.ts tests/m2-regression.test.ts`)

| Suite | Discovered | Executed | Passed | Failed | Skipped | Not-Run | Status |
| --- | --- | --- | --- | --- | --- | --- | --- |
| `tests/m2-security.test.ts` | 15 | 14 | 14 | 0 | 1 *(Live PostgreSQL)* | 0 | **14 PASS / 1 BLOCKED** |
| `tests/m2-regression.test.ts` | 5 | 5 | 5 | 0 | 0 | 0 | **5 PASS** |
| **Total (`npm test`)** | **20** | **19** | **19** | **0** | **1** | **0** | **Exit `0` (19 PASS, 0 FAIL, 1 BLOCKED)** |

### New Prompt 3 Tests Added & Verified
1. **`tests/m2-security.test.ts` #13 (`M2.1 Gate Closure DEF-M2.1-003`) — `PASS`:**
   - Enrolls TOTP with step `T-1`, then fires **8 concurrent `POST /api/auth/login` requests** with the exact same valid step `T` code.
   - Asserts **exactly `1` request returns `200`** and **`7` concurrent replays return `401`**.
   - Asserts sequential replay of step `T` and older step `T-1` return `401`, advancing to step `T+1` returns `200`, and replaying `T+1` returns `401`.
   - Asserts `MFA_REPLAY_BLOCKED` audit events are created and **zero** TOTP secrets or 6-digit codes appear in audit records or `console.*` logs.
2. **`tests/m2-security.test.ts` #14 (`M2.1 Gate Closure DEF-M2.1-004`) — `PASS`:**
   - Verifies loopback URLs (`localhost`, `127.0.0.1`, `::1`) default to local non-TLS (`undefined`).
   - Verifies remote PostgreSQL URLs enforce `rejectUnauthorized: true`, `minVersion: 'TLSv1.2'`, and `tls.checkServerIdentity`.
   - Verifies insecure remote `sslmode` values (`disable`, `allow`, `prefer`, `no-verify`) and missing custom CA files throw `PostgresTlsConfigError` (fail closed).
   - Verifies `PGSSLROOTCERT` loads custom CA PEM while preserving strict verification.

---

## 4. Local Host Runbook to Unblock `DEF-M2.1-001` (Required Before Prompts 5–10)

Execute the following commands on a local host running **PostgreSQL Community Edition 15+**:

```bash
# 1. Record PostgreSQL version and create an isolated clean database
psql --version
createdb loanfac_los_m21_gate

# 2. Run the full security + regression + live PostgreSQL test suite (must report 20/20 pass, 0 skipped)
TEST_POSTGRES_URL="postgres://postgres:<local-password>@127.0.0.1:5432/loanfac_los_m21_gate" npm test

# 3. Verify explicit application startup, bootstrap, restart persistence against PostgreSQL
DATABASE_URL="postgres://postgres:<local-password>@127.0.0.1:5432/loanfac_los_m21_gate" \
LOS_BOOTSTRAP_SECRET="$(node -e 'console.log(require("crypto").randomBytes(24).toString("hex"))')" \
LOS_TOTP_ENCRYPTION_KEY="$(node -e 'console.log(require("crypto").randomBytes(32).toString("hex"))')" \
npm run dev

# 4. Perform pg_dump backup and pg_restore into a second clean database & verify table counts
pg_dump --format=custom --no-owner --file=/tmp/loanfac_m21_gate.dump \
  "postgres://postgres:<local-password>@127.0.0.1:5432/loanfac_los_m21_gate"
createdb loanfac_los_m21_restore
pg_restore --clean --if-exists --no-owner \
  --dbname="postgres://postgres:<local-password>@127.0.0.1:5432/loanfac_los_m21_restore" \
  /tmp/loanfac_m21_gate.dump
psql "postgres://postgres:<local-password>@127.0.0.1:5432/loanfac_los_m21_restore" \
  -c "SELECT id, applied_at FROM schema_migrations ORDER BY id;"
```

---

## 5. Stop-Condition Compliance Statement
Per M3 Governance Section 10 (Stop Conditions):
- **TOTP replay protection (`DEF-M2.1-003`)** and **remote PostgreSQL TLS verification (`DEF-M2.1-004`)** are now implemented and verified (`PASS`).
- **Live PostgreSQL verification (`DEF-M2.1-001`)** remains **`BLOCKED`** due to container absence of PostgreSQL.
- Therefore, **M2.1 is NOT declared unconditionally closed**, and **M3 feature implementation (`Prompts 5–10`) and backend cutover remain ON HOLD** until the host PostgreSQL gate report and Java foundation build verification are reviewed and authorized by the Project Owner.
