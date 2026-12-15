#!/usr/bin/env bash
# LoanFAC LOS — M3.0 Host Validation Runbook Script (Prompts 3, 4, and 5)
# Zero-Cost / Local-First verification against real PostgreSQL Community 15+, JDK 21, and Maven 3.9+.
#
# Usage:
#   PGUSER=postgres PGPASSWORD=<local-pg-password> bash scripts/verify-m3.0-host.sh
#
# Outputs timestamped raw logs and machine-readable test reports into ./m3.0-host-evidence-<timestamp>/
# (outside source control; never commit generated logs or secrets).

set -euo pipefail

TIMESTAMP="$(date +%Y%m%d_%H%M%S)"
EVIDENCE_DIR="${PWD}/m3.0-host-evidence-${TIMESTAMP}"
mkdir -p "${EVIDENCE_DIR}"

PGHOST="${PGHOST:-127.0.0.1}"
PGPORT="${PGPORT:-5432}"
PGUSER="${PGUSER:-postgres}"
PGPASSWORD="${PGPASSWORD:-}"
export PGHOST PGPORT PGUSER PGPASSWORD

DB_IT="loanfac_m30_it_${TIMESTAMP}"
DB_DEV="loanfac_m30_dev_${TIMESTAMP}"
DB_RESTORE="loanfac_m30_restore_${TIMESTAMP}"
DB_BAD_MIG="loanfac_m30_badmig_${TIMESTAMP}"

log() {
  printf "\n[%s] %s\n" "$(date -Iseconds)" "$*" | tee -a "${EVIDENCE_DIR}/runbook.log"
}

require_cmd() {
  if ! command -v "$1" >/dev/null 2>&1; then
    log "BLOCKED: Required host binary '$1' is not installed on PATH."
    exit 2
  fi
}

log "=== 0. Prerequisite & Environment Inventory ==="
for bin in java javac mvn psql createdb dropdb pg_dump pg_restore node npm openssl curl; do
  require_cmd "${bin}"
done

{
  echo "OS: $(uname -srmo)"
  echo "Date: $(date -Iseconds)"
  echo "Java: $(java -version 2>&1 | tr '\n' ' ')"
  echo "Maven: $(mvn -version 2>&1 | head -n 2 | tr '\n' ' ')"
  echo "PostgreSQL client: $(psql --version)"
  echo "PostgreSQL server: $(psql -d postgres -tAc 'SELECT version();')"
  echo "Node.js: $(node -v)"
  echo "npm: $(npm -v)"
  echo "OpenSSL: $(openssl version)"
} | tee "${EVIDENCE_DIR}/00_environment_versions.txt"

# Generate ephemeral local synthetic secrets (never persisted to repo)
LOS_BOOTSTRAP_SECRET="$(openssl rand -hex 24)"
LOS_TOTP_ENCRYPTION_KEY="$(openssl rand -hex 32)"
export LOS_BOOTSTRAP_SECRET LOS_TOTP_ENCRYPTION_KEY

cleanup() {
  if [ -n "${JAVA_PID:-}" ] && kill -0 "${JAVA_PID}" >/dev/null 2>&1; then
    kill "${JAVA_PID}" >/dev/null 2>&1 || true
    wait "${JAVA_PID}" >/dev/null 2>&1 || true
  fi
  for db in "${DB_IT}" "${DB_DEV}" "${DB_RESTORE}" "${DB_BAD_MIG}"; do
    dropdb --if-exists "${db}" >/dev/null 2>&1 || true
  done
}
trap cleanup EXIT

log "=== 1. Prompt 3 — Clean PostgreSQL Databases & Invalid-Migration Safety Check ==="
createdb "${DB_IT}"
createdb "${DB_DEV}"
createdb "${DB_RESTORE}"
createdb "${DB_BAD_MIG}"

# Verify invalid SQL migration fails transactionally and leaves DB uncorrupted
set +e
psql -v ON_ERROR_STOP=1 -d "${DB_BAD_MIG}" -c "BEGIN; CREATE TABLE should_rollback(id INT); SELECT 1/0; COMMIT;" \
  >"${EVIDENCE_DIR}/01_invalid_migration_safety.log" 2>&1
BAD_RC=$?
set -e
if [ "${BAD_RC}" -eq 0 ]; then
  log "FAIL: Invalid SQL transaction unexpectedly succeeded!"
  exit 1
fi
ROLLBACK_CHECK="$(psql -d "${DB_BAD_MIG}" -tAc "SELECT to_regclass('public.should_rollback');")"
echo "Rollback verification (expected empty): '${ROLLBACK_CHECK}'" | tee -a "${EVIDENCE_DIR}/01_invalid_migration_safety.log"

log "=== 2. Prompt 4 & 5 — Java/Spring Boot Clean Build, Checkstyle, Unit & Live PostgreSQL IT (RUN 1: Clean DB) ==="
export TEST_POSTGRES_JDBC_URL="jdbc:postgresql://${PGHOST}:${PGPORT}/${DB_IT}"
export TEST_POSTGRES_USERNAME="${PGUSER}"
export TEST_POSTGRES_PASSWORD="${PGPASSWORD}"

(
  cd backend-java
  mvn clean verify 2>&1 | tee "${EVIDENCE_DIR}/02_mvn_run1_clean_db.log"
)

log "=== 3. Prompt 4 & 5 — Repeatability Run (RUN 2: Same Reused PostgreSQL DB) ==="
(
  cd backend-java
  mvn verify 2>&1 | tee "${EVIDENCE_DIR}/03_mvn_run2_reused_db.log"
)

cp -r backend-java/target/surefire-reports "${EVIDENCE_DIR}/surefire-reports" 2>/dev/null || true
cp -r backend-java/target/failsafe-reports "${EVIDENCE_DIR}/failsafe-reports" 2>/dev/null || true

log "=== 4. Prompt 3 — PostgreSQL Schema, Constraints, Indexes & Secret-Hygiene Inspection ==="
psql -d "${DB_IT}" -c "\dt" -c "\di" -c "SELECT version, description, success FROM flyway_schema_history ORDER BY installed_rank;" \
  -c "SELECT user_id, hash_algorithm, left(password_hash, 12) AS pw_prefix, left(coalesce(totp_secret,''), 18) AS totp_prefix FROM credentials;" \
  -c "SELECT count(*) AS active_sessions FROM sessions;" \
  -c "SELECT count(*) AS auth_events FROM authentication_events;" \
  | tee "${EVIDENCE_DIR}/04_postgres_schema_and_hygiene.log"

log "=== 5. Prompt 4 — Runtime Startup, Liveness/Readiness & Restart Persistence Smoke Test ==="
export SPRING_DATASOURCE_URL="jdbc:postgresql://${PGHOST}:${PGPORT}/${DB_DEV}"
export SPRING_DATASOURCE_USERNAME="${PGUSER}"
export SPRING_DATASOURCE_PASSWORD="${PGPASSWORD}"

JAR_PATH="$(ls backend-java/target/loanfac-los-backend-*.jar | head -n 1)"
java -jar "${JAR_PATH}" --spring.profiles.active=local >"${EVIDENCE_DIR}/05_java_runtime_boot1.log" 2>&1 &
JAVA_PID=$!

for _ in $(seq 1 30); do
  if curl -sf "http://127.0.0.1:8080/api/ready" >/dev/null 2>&1; then
    break
  fi
  sleep 1
done

{
  echo "--- /api/health ---"
  curl -i -s "http://127.0.0.1:8080/api/health"
  echo ""
  echo "--- /api/ready ---"
  curl -i -s "http://127.0.0.1:8080/api/ready"
  echo ""
  echo "--- /api/auth/config (pre-bootstrap) ---"
  curl -i -s "http://127.0.0.1:8080/api/auth/config"
  echo ""
} | tee "${EVIDENCE_DIR}/06_runtime_smoke_boot1.log"

# Stop and restart the Java application to verify persistence across restarts
kill "${JAVA_PID}" && wait "${JAVA_PID}" || true
unset JAVA_PID

java -jar "${JAR_PATH}" --spring.profiles.active=local >"${EVIDENCE_DIR}/07_java_runtime_boot2.log" 2>&1 &
JAVA_PID=$!
for _ in $(seq 1 30); do
  if curl -sf "http://127.0.0.1:8080/api/ready" >/dev/null 2>&1; then
    break
  fi
  sleep 1
done
curl -i -s "http://127.0.0.1:8080/api/ready" | tee "${EVIDENCE_DIR}/08_runtime_smoke_boot2_after_restart.log"
kill "${JAVA_PID}" && wait "${JAVA_PID}" || true
unset JAVA_PID

log "=== 6. Prompt 3 — PostgreSQL Backup (pg_dump -Fc) & Restore Verification into Empty DB ==="
DUMP_FILE="${EVIDENCE_DIR}/loanfac_it_backup.dump"
pg_dump --format=custom --no-owner --no-acl -d "${DB_IT}" -f "${DUMP_FILE}"
pg_restore --clean --if-exists --no-owner --no-acl -d "${DB_RESTORE}" "${DUMP_FILE}"

{
  echo "Source DB (${DB_IT}) counts:"
  psql -d "${DB_IT}" -c "SELECT 'users' AS tbl, count(*) FROM users UNION ALL SELECT 'credentials', count(*) FROM credentials UNION ALL SELECT 'totp_used_steps', count(*) FROM totp_used_steps UNION ALL SELECT 'authentication_events', count(*) FROM authentication_events;"
  echo "Restored DB (${DB_RESTORE}) counts:"
  psql -d "${DB_RESTORE}" -c "SELECT 'users' AS tbl, count(*) FROM users UNION ALL SELECT 'credentials', count(*) FROM credentials UNION ALL SELECT 'totp_used_steps', count(*) FROM totp_used_steps UNION ALL SELECT 'authentication_events', count(*) FROM authentication_events;"
} | tee "${EVIDENCE_DIR}/09_postgres_backup_restore_reconciliation.log"

log "=== 7. Legacy Node.js Suite Against Live PostgreSQL (2x Consecutive) ==="
export TEST_POSTGRES_URL="postgresql://${PGUSER}:${PGPASSWORD}@${PGHOST}:${PGPORT}/${DB_DEV}"
npm test 2>&1 | tee "${EVIDENCE_DIR}/10_node_suite_run1_with_pg.log"
npm test 2>&1 | tee "${EVIDENCE_DIR}/11_node_suite_run2_with_pg.log"

log "=== COMPLETE: All M3.0 host validation evidence saved under ${EVIDENCE_DIR} ==="
