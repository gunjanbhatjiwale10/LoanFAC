# LoanFAC LOS — Java / Spring Boot Target Backend Foundation (`backend-java/`)

**Milestone:** M3 Prompt 4 — Non-Production Target Backend Foundation Skeleton  
**Target Stack:** Java 21 LTS · Spring Boot `3.4.3` · Spring Security 6 · Flyway · PostgreSQL Community Edition `15+` · Maven `3.9+`  
**Status:** **Scaffolded (Build & PostgreSQL Integration Tests `BLOCKED / NOT TESTED` in container because `java`, `mvn`, and `postgres` are not installed in the sandbox environment).**

> **Cutover Guard:** The existing Node.js/Express/TypeScript server (`/server.ts`) remains the active reference runtime until M2.1 PostgreSQL verification (`DEF-M2.1-001`), host `mvn clean verify` against local PostgreSQL, and Phase 1 parity sign-off are completed.

---

## 1. Security & Architecture Controls Built Into This Foundation
- **Zero Hardcoded Secrets / Zero Default Credentials:** `LOS_BOOTSTRAP_SECRET` and `LOS_TOTP_ENCRYPTION_KEY` are strictly externalized via environment variables and validated fail-closed.
- **PostgreSQL Only (No SQLite/H2 Substitution):** Flyway applies `/src/main/resources/db/migration/V1__initial_core_and_iam_schema.sql` directly against PostgreSQL. For remote PostgreSQL URLs, configure `sslmode=verify-full` and `sslrootcert=/path/to/ca.pem` in `SPRING_DATASOURCE_URL`.
- **Spring Security 6 Stateless Session Authentication:** Opaque 256-bit Bearer tokens stored as SHA-256 hashes in PostgreSQL `sessions`; `@EnableMethodSecurity` enforces server-side RBAC across all 13 LoanFAC roles.
- **Password & MFA Hardening:** `Argon2PasswordEncoder` (Argon2id) hashing, AES-256-GCM TOTP encryption with `userId` AAD, RFC 6238 verification, and atomic single-use TOTP time-step replay rejection via PostgreSQL `totp_used_steps`.
- **Structured Error Model:** RFC 7807 `ProblemDetail` (`application/problem+json`) with correlation IDs and validation field details; never exposes stack traces or credentials.

---

## 2. Local Host Build, Test & Run Commands (Zero-Cost)

Prerequisites on your local machine: **JDK 21**, **Maven 3.9+**, and **PostgreSQL Community Edition 15+**.

```bash
# 1. Create an isolated clean PostgreSQL database
createdb loanfac_los_java_dev
createdb loanfac_los_java_it

# 2. Export mandatory local secrets (never commit to Git)
export LOS_BOOTSTRAP_SECRET="$(openssl rand -hex 24)"
export LOS_TOTP_ENCRYPTION_KEY="$(openssl rand -hex 32)"
export SPRING_DATASOURCE_URL="jdbc:postgresql://127.0.0.1:5432/loanfac_los_java_dev"
export SPRING_DATASOURCE_USERNAME="postgres"
export SPRING_DATASOURCE_PASSWORD="<your-local-password>"

# 3. Run unit, controller (MockMvc), and live PostgreSQL integration tests
cd backend-java
TEST_POSTGRES_JDBC_URL="jdbc:postgresql://127.0.0.1:5432/loanfac_los_java_it" \
TEST_POSTGRES_USERNAME="postgres" \
TEST_POSTGRES_PASSWORD="<your-local-password>" \
mvn clean verify

# 4. Run the Java/Spring Boot foundation service locally on port 8080
mvn spring-boot:run -Dspring-boot.run.profiles=local

# 5. Verify health & readiness endpoints
curl -s http://127.0.0.1:8080/api/health
curl -s http://127.0.0.1:8080/api/ready
curl -s http://127.0.0.1:8080/api/auth/config
```
