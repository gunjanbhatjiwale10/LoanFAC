# LoanFAC LOS — Java / Spring Boot Target Backend Foundation (`backend-java/`)

**Milestone:** M3.0 Foundation Verification & M4 Readiness Checkpoint  
**Target Stack:** Java 21 LTS · Spring Boot `3.4.3` · Spring Security 6 · Flyway · PostgreSQL Community Edition `15+` · Maven `3.9+` · Checkstyle `3.6.0`  
**Container Execution Status:** **`BLOCKED / NOT TESTED`** — `java`, `javac`, `mvn`, and `postgres` are not installed in this container sandbox. Host execution is mandatory before M3 can be accepted.

> **Cutover Guard:** The existing Node.js/Express/TypeScript server (`/server.ts`) remains the active reference runtime until `M3.0-01` (live host PostgreSQL validation), `M3.0-02` (clean host `mvn clean verify` + startup smoke test), and `M3.0-03` (Java security parity execution against live PostgreSQL) are independently evidenced on a host workstation.

---

## 1. Security & Architecture Controls Implemented in Source
- **Zero Hardcoded Secrets / Zero Default Credentials:** `LOS_BOOTSTRAP_SECRET` and `LOS_TOTP_ENCRYPTION_KEY` are externalized via environment variables and fail closed if missing, short, or placeholder values.
- **PostgreSQL Only + Strict Remote TLS (`M3.0-05`):** Flyway applies `/src/main/resources/db/migration/V1__initial_core_and_iam_schema.sql` directly against PostgreSQL. `PostgresTlsStartupValidator` allows loopback (`127.0.0.1`, `localhost`, `::1`) for local development and fails closed on startup for any non-loopback PostgreSQL URL unless `sslmode=verify-full` is configured and `NonValidatingFactory` is absent.
- **Spring Security 6 Stateless Session Auth & RBAC (`M3.0-03`):** Opaque 256-bit Bearer tokens stored as SHA-256 hashes in PostgreSQL `sessions`; `@EnableMethodSecurity` + `@PreAuthorize` enforce server-side RBAC on `/api/iam/users`, `/api/iam/users/{id}`, and `/api/iam/users/{id}/password-reset` (read-only `AUDITOR`, privileged mutation `SYSTEM_ADMIN` only).
- **Last-Admin Guard & Password Reset Parity (`M3.0-03`):** `UserAdminService` blocks deactivating, suspending, locking, archiving, or demoting the final active `SYSTEM_ADMIN` (`409 CONFLICT`), revokes active sessions on role/status/password changes, and enforces single-use expiring SHA-256-hashed password reset tokens (`POST /api/auth/complete-password-reset`).
- **Argon2id + AES-256-GCM TOTP + Repeatable Atomic Replay Protection (`M3.0-03`, `M3.0-04`):** `Argon2PasswordEncoder` password hashing, AES-256-GCM TOTP encryption with `userId` AAD, RFC 6238 verification, and atomic single-use TOTP time-step replay rejection via PostgreSQL `totp_used_steps`. `PostgreSqlFoundationIT` uses dynamically generated synthetic IDs and live wall-clock time-steps so it passes repeatedly on both fresh AND reused PostgreSQL databases.
- **Java Static Code Quality (`M3.0-10`):** `maven-checkstyle-plugin` enforces `config/checkstyle/checkstyle.xml` during the `validate` phase.

---

## 2. Local Host Verification Commands (Zero-Cost)

Prerequisites on your local machine: **JDK 21**, **Maven 3.9+**, and **PostgreSQL Community Edition 15+**.

```bash
# 1. Create isolated clean PostgreSQL databases
createdb loanfac_los_java_dev
createdb loanfac_los_java_it

# 2. Export mandatory local secrets (never commit to Git)
export LOS_BOOTSTRAP_SECRET="$(openssl rand -hex 24)"
export LOS_TOTP_ENCRYPTION_KEY="$(openssl rand -hex 32)"
export SPRING_DATASOURCE_URL="jdbc:postgresql://127.0.0.1:5432/loanfac_los_java_dev"
export SPRING_DATASOURCE_USERNAME="postgres"
export SPRING_DATASOURCE_PASSWORD="<your-local-password>"

# 3. Record toolchain versions and run Checkstyle + unit + controller + live PostgreSQL IT (RUN 1: clean DB)
java -version
mvn -version
psql --version
cd backend-java
TEST_POSTGRES_JDBC_URL="jdbc:postgresql://127.0.0.1:5432/loanfac_los_java_it" \
TEST_POSTGRES_USERNAME="postgres" \
TEST_POSTGRES_PASSWORD="<your-local-password>" \
mvn clean verify

# 4. Run a SECOND time against the SAME reused database to verify M3.0-04 repeatability
TEST_POSTGRES_JDBC_URL="jdbc:postgresql://127.0.0.1:5432/loanfac_los_java_it" \
TEST_POSTGRES_USERNAME="postgres" \
TEST_POSTGRES_PASSWORD="<your-local-password>" \
mvn verify

# 5. Start the Java/Spring Boot foundation service locally on port 8080 and smoke-test
mvn spring-boot:run -Dspring-boot.run.profiles=local
# In a second terminal:
curl -s http://127.0.0.1:8080/api/health
curl -s http://127.0.0.1:8080/api/ready
curl -s http://127.0.0.1:8080/api/auth/config
```
