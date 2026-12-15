# LoanFAC LOS — M3 Approved Baseline, Repository Audit & Java/Spring Boot Migration Plan

**Document Version:** 1.0  
**Date:** 15 December 2026  
**Covers:** M3 Prompt 1 (Approved Baseline & ADR) & M3 Prompt 2 (Repository Audit and Phased Strangler Migration Plan)  
**Baseline Constraint:** Zero-Cost, Local-First Development (Synthetic Data Only; Gate G6 Production Readiness remains separate)

---

## 1. Approved M3 Baseline & Architecture Decision Record (ADR-M3-001)

On **15 December 2026**, the Project Owner issued three binding decisions that govern Milestone M3:

| Decision ID | Topic | Approved Decision | Governing Constraints |
| --- | --- | --- | --- |
| **ADR-M3-001-P2** | **Product Catalogue** | **Option P2 — Five Distinct Loan Products:**<br>1. `LOAN_AGAINST_PROPERTY` (LAP)<br>2. `BUSINESS_LOAN`<br>3. `PERSONAL_LOAN`<br>4. `HOME_LOAN`<br>5. `COMMERCIAL_PROPERTY_LOAN` (Loan for Purchase of Commercial Property) | Treat all 5 products as independent definitions. **Never** equate `BUSINESS_LOAN` with `COMMERCIAL_PROPERTY_LOAN`; **never** merge `HOME_LOAN` with `LOAN_AGAINST_PROPERTY`. Do **not** invent unapproved credit policy thresholds (FOIR, LTV, CIBIL, income norms, loan/tenure limits, SLA durations); missing rules remain `NOT CONFIGURED / BUSINESS DECISION REQUIRED`. |
| **ADR-M3-001-B** | **Backend Architecture** | **Option B — Java + Spring Boot (Mandatory Target Backend)** | Target stack: React + TypeScript web UI, **Java 21 + Spring Boot 3.4** backend, **PostgreSQL Community Edition** transactional database, Kotlin Android internal sales app. Existing **Node.js + Express + TypeScript** backend is retained as the legacy/reference baseline during a controlled **strangler-fig** migration. No big-bang rewrite; no competing sources of truth. |
| **ADR-M3-001-PG** | **PostgreSQL Validation Gate** | **Parallel Discovery/Design, Hard Gate on Feature Implementation & Cutover** | M3 discovery, repository audit, architecture design, and non-production Java/Spring Boot foundation skeleton (`Prompt 4`) proceed in parallel with host PostgreSQL verification. **M3 feature implementation (`Prompts 5–10`) and migration cutover MUST NOT bypass M2.1 PostgreSQL & security gates.** |

---

## 2. Complete Repository Audit (Baseline Snapshot)

### 2.1 Frontend Web Application Inventory (`React 19 + TypeScript + Vite 8 + Tailwind CSS 4`)
Navigation is state-driven via `NavSection` in `src/App.tsx` (single-page application without URL router):

| View / Component | File Path | Purpose & Role Scope | Primary Backend APIs Consumed |
| --- | --- | --- | --- |
| Auth & First-Admin Bootstrap | `src/components/AuthScreen.tsx` | One-time `LOS_BOOTSTRAP_SECRET` setup, password/TOTP login, token password reset | `/api/auth/config`, `/api/iam/bootstrap`, `/api/auth/login`, `/api/auth/complete-password-reset` |
| App Shell & Navigation | `src/components/Layout.tsx` | Role-filtered sidebar, breadcrumbs, gated test-role simulator (disabled in release builds) | `/api/auth/me`, `/api/auth/switch-role`, `/api/auth/logout` |
| My Security Modal | `src/components/MySecurityModal.tsx` | Password change, RFC 6238 TOTP enrollment/verify/disable | `/api/auth/change-password`, `/api/auth/mfa/*` |
| MIS Dashboard | `src/components/DashboardView.tsx` | Portfolio funnel, SLA ageing, role-scoped KPIs, CSV MIS export | `/api/dashboard`, `/api/reports/export` |
| Leads & Sourcing | `src/components/LeadsView.tsx` | Lead CRUD, duplicate mobile/PAN detection, BM/Mgr reassignment, lead-to-application conversion | `/api/leads`, `/api/leads/:id/reassign`, `/api/leads/:id/convert` |
| Applications Queue | `src/components/ApplicationsListView.tsx` | Scoped portfolio list by branch/region/product/DSA | `/api/applications` |
| Application Workspace + 5 Tabs | `src/components/ApplicationWorkspace.tsx` & `src/components/workspace/{ApplicationFormTab,DocumentsOcrTab,UnderwritingCreditTab,LegalTechnicalTab,SanctionDisbursementTab}.tsx` | 2-page form capture, co-applicants, docs/OCR/malware checks, mock KYC/bureau, FOIR/LTV/EMI eligibility, deviations, independent Legal & Technical clearances, sanction, CPs, tranche disbursements, stage transitions | `/api/applications/:id*` |
| Field Offline Sync Simulator | `src/components/FieldMobileView.tsx` | Web simulator for offline draft queue & idempotent sync *(not native Android)* | `/api/offline-sync` |
| Policies & Governance | `src/components/GovernanceView.tsx` | Dynamic `policy_rules` editor, Open Decisions (`OD-001..014`), audit trail | `/api/governance*` |
| System Administration | `src/components/SystemAdminView.tsx` | User lifecycle CRUD, password reset initiation, Security Settings, Auth Events, Zero-Cost Baseline gates, Backup/Restore/Synthetic Reset | `/api/iam/*`, `/api/admin/*` |

### 2.2 Complete Backend API Inventory (54 REST Endpoints + 1 SPA Fallback in `server.ts`) & Java Target Mapping

| Legacy Node.js Endpoint (`server.ts` Line) | Target Java/Spring Boot Module | Migration Action | Security / RBAC Control | Existing Automated Test Coverage |
| --- | --- | --- | --- | --- |
| `GET /api/health` (450) | `platform-ops` (`/api/health`, `/actuator/health`) | **PRESERVE + EXTEND** (add `/api/ready` DB check) | Public (minimal metadata only) | Live smoke + `m2-security.test.ts` |
| `GET /api/auth/config` (457) | `identity-auth` | **PRESERVE** | Public (returns bootstrap state & policy flags; zero secrets) | `m2-security.test.ts` #1, #8 |
| `POST /api/iam/bootstrap` (481) | `identity-auth` | **REDESIGN** (Spring Security + PG advisory lock/unique constraint) | Unauthenticated one-time; mandatory `LOS_BOOTSTRAP_SECRET` constant-time check; permanently closed (`410`) | `m2-security.test.ts` #1, #2 |
| `POST /api/auth/login` (673) | `identity-auth` | **REDESIGN** (Spring Security + Argon2id/scrypt + atomic TOTP replay) | Public; rate limit/lockout, AES-256-GCM TOTP decrypt, single-use time-step replay guard | `m2-security.test.ts` #3–#7, #13 |
| `POST /api/auth/change-password` (924) | `identity-auth` | **PRESERVE** | Authenticated; current password check; revokes prior sessions | `m2-security.test.ts` #10 |
| `POST /api/auth/complete-password-reset` (1012) | `identity-auth` | **PRESERVE** | Public; atomic single-use expiring SHA-256 token redemption; anti-enumeration | `m2-security.test.ts` #6; `m2-regression.test.ts` #3 |
| `POST /api/auth/mfa/enroll` (1124) | `identity-auth` | **PRESERVE** | Authenticated; fail-closed external AES-256-GCM key | `m2-security.test.ts` #4, #7 |
| `POST /api/auth/mfa/verify-enroll` (1161) | `identity-auth` | **PRESERVE + REPLAY GUARD** | Authenticated; RFC 6238 verify + atomic time-step consume; revokes pre-MFA sessions | `m2-security.test.ts` #7, #13 |
| `POST /api/auth/mfa/disable` (1257) | `identity-auth` | **PRESERVE** | Authenticated; re-auth password; blocked when role requires MFA | `m2-security.test.ts` #7 |
| `POST /api/auth/switch-role` (1320) | `identity-auth` | **DEPRECATE IN PROD** (dev-profile only) | Disabled unconditionally when `LOS_RELEASE_BUILD=true` or non-dev Spring profile | `m2-security.test.ts` #8 |
| `POST /api/auth/logout` (1392) | `identity-auth` | **PRESERVE** | Authenticated; deletes hashed session token | `m2-security.test.ts` #10 |
| `GET /api/auth/me` (1415) | `identity-auth` | **PRESERVE** | Authenticated; returns user + security settings | `m2-security.test.ts` #1, #7, #10 |
| `GET /api/dashboard` (1455) | `reporting-mis` | **PRESERVE** | Authenticated + role/branch/DSA scope filter | `m2-regression.test.ts` #5 |
| `GET /api/reports/export` (1594) | `reporting-mis` | **PRESERVE** | Authenticated; `DSA_CONNECTOR` denied (`403`); CSV formula-safe & PII-masked | `m2-regression.test.ts` #4, #5 |
| `GET /api/leads` (1668) | `lead-management` | **PRESERVE** | Authenticated + branch/DSA scope | `m2-regression.test.ts` #5 |
| `POST /api/leads` (1684) | `lead-management` | **PRESERVE** | Sales/BM/Ops/Admin; duplicate mobile/PAN check | `m2-regression.test.ts` #5 |
| `PATCH /api/leads/:id/reassign` (1758) | `lead-management` | **PRESERVE** | `BRANCH_MANAGER`, `REGIONAL_MANAGER`, `OPERATIONS_MANAGER`, `SYSTEM_ADMIN` | `m2-regression.test.ts` #5 |
| `POST /api/leads/:id/convert` (1813) | `lead-management` | **REDESIGN (M3.1)** | Binds active versioned product definition across all 5 products | `m2-regression.test.ts` #5 |
| `GET /api/applications` (2075) | `application-origination` | **PRESERVE** | Authenticated + role/branch/region/product/DSA scope | `m2-security.test.ts` #7; `m2-regression.test.ts` #5 |
| `GET /api/applications/:id` (2088) | `application-origination` | **PRESERVE** | Scope-checked; role-based PAN/Aadhaar/account masking | `m2-regression.test.ts` #4, #5 |
| `PUT /api/applications/:id` (2111) | `application-origination` | **REDESIGN (M3.3)** | Controlled amendment reason, version increment, optimistic lock | `m2-regression.test.ts` #5 |
| `POST /api/applications/:id/submit` (2241) | `workflow-engine` | **REDESIGN (M3.3)** | State machine transition guard + completeness validation | `m2-regression.test.ts` #5 |
| `POST /api/applications/:id/documents/:docId/upload` (2302) | `document-ocr` | **REDESIGN** (local filesystem storage outside webroot) | Scope-checked; malware/file-type quarantine; immutable version append | `m2-regression.test.ts` #5 |
| `PATCH /api/applications/:id/documents/:docId/verify` (2377) | `document-ocr` | **PRESERVE** | Ops/Credit/Legal/Tech roles only (`403` for Sales/Auditor/DSA) | `m2-regression.test.ts` #4, #5 |
| `POST /api/applications/:id/documents/:docId/ocr` (2434) | `document-ocr` | **PRESERVE** (labelled `SIMULATED/MOCK`) | Ops/Credit/Sales; human mismatch review required | `m2-regression.test.ts` #5 |
| `POST /api/applications/:id/documents/:docId/resolve-mismatch` (2528) | `document-ocr` | **PRESERVE** | Ops/Credit roles | Static + regression |
| `POST /api/applications/:id/integrations` (2579) | `integration-adapters` | **PRESERVE** (provider-neutral `SANDBOX_MOCK`) | Consent recorded; idempotency key; always visibly labelled `MOCK/SIMULATED` | `m2-regression.test.ts` #5 |
| `PATCH /api/applications/:id/assessment` (2707) | `underwriting-credit` | **REDESIGN (M3.2)** | Links exact approved policy version + immutable input snapshot | `m2-regression.test.ts` #5 |
| `POST /api/applications/:id/deviation-approval` (2796) | `workflow-exceptions` | **REDESIGN (M3.5)** | Configurable deviation role + maker-checker SoD; immutable decision | `m2-regression.test.ts` #5 |
| `POST /api/applications/:id/credit-decision` (2891) | `underwriting-credit` | **REDESIGN (M3.2/M3.5)** | Blocks on unconfigured policy or unresolved deviation; maker-checker | `m2-regression.test.ts` #4, #5 |
| `PATCH /api/applications/:id/legal` (3021) | `legal-technical` | **PRESERVE** | `LEGAL_EXECUTIVE` / `OPERATIONS_MANAGER` only (`403` other 11 roles) | `m2-regression.test.ts` #4, #5 |
| `PATCH /api/applications/:id/technical` (3074) | `legal-technical` | **PRESERVE** | `TECHNICAL_EXECUTIVE` / `OPERATIONS_MANAGER` only (`403` other 11 roles) | `m2-regression.test.ts` #4, #5 |
| `POST /api/applications/:id/sanction` (3136) | `sanction-disbursement` | **PRESERVE** | Credit/Ops/BM/RM roles; requires approved credit decision | `m2-regression.test.ts` #5 |
| `PATCH /api/applications/:id/sanction/conditions/:condId` (3261) | `sanction-disbursement` | **PRESERVE** | Owner role or Ops/Legal/Credit/Disbursement | `m2-regression.test.ts` #5 |
| `POST /api/applications/:id/disbursements` (3329) | `sanction-disbursement` | **PRESERVE** | `DISBURSEMENT_EXECUTIVE`; blocked if any Condition Precedent is `OPEN` | `m2-regression.test.ts` #5 |
| `PATCH /api/applications/:id/disbursements/:trancheId/approve` (3425) | `sanction-disbursement` | **PRESERVE** | `FINANCE_MANAGER` maker-checker release; cumulative cap check | `m2-regression.test.ts` #4, #5 |
| `POST /api/applications/:id/workflow` (3499) | `workflow-engine` | **REDESIGN (M3.3/M3.4)** | Explicit concurrency-safe state machine + SLA clock events | `m2-regression.test.ts` #5 |
| `POST /api/offline-sync` (3567) | `field-sync` | **PRESERVE** | Idempotency key + optimistic version conflict detection | Static inspection (`NOT TESTED` for native Kotlin) |
| `GET /api/governance` (3876) | `governance-policy` | **REDESIGN (M3.1/M3.2)** | Authenticated; exposes active versioned products/policies/audit | `m2-regression.test.ts` #5 |
| `PATCH /api/governance/policies/:product` (3928) | `policy-engine` | **REDESIGN (M3.2)** | Replace direct overwrite with Draft → Submit → Checker Approve → Effective Date activation | `m2-security.test.ts` #8; `m2-regression.test.ts` #4 |
| `PATCH /api/governance/open-decisions/:id` (4036) | `governance-policy` | **PRESERVE** | `SYSTEM_ADMIN`, `REGIONAL_MANAGER`, `OPERATIONS_MANAGER` | `m2-regression.test.ts` #4 |
| `GET /api/iam/users` (4084) | `user-admin` | **PRESERVE** | `SYSTEM_ADMIN`, `AUDITOR` (`403` others); zero credential hashes | `m2-security.test.ts` #3, #8; `m2-regression.test.ts` #4 |
| `POST /api/iam/users` (4100) | `user-admin` | **PRESERVE** | `SYSTEM_ADMIN` only; server password policy + audit | `m2-security.test.ts` #7, #8 |
| `PATCH /api/iam/users/:id` (4234) | `user-admin` | **PRESERVE** | `SYSTEM_ADMIN` only; re-auth on privileged role change; Last-Admin guard (`409`); session revocation | `m2-security.test.ts` #8, #9, #10 |
| `POST /api/iam/users/:id/password-reset` (4376) | `user-admin` | **PRESERVE** | `SYSTEM_ADMIN` + re-auth password; hashed expiring single-use token; `DEVELOPMENT ONLY` banner | `m2-security.test.ts` #6; `m2-regression.test.ts` #3 |
| `GET /api/iam/security-settings` (4476) | `user-admin` | **PRESERVE** | `SYSTEM_ADMIN`, `AUDITOR` | `m2-regression.test.ts` #4 |
| `PATCH /api/iam/security-settings` (4494) | `user-admin` | **PRESERVE** | `SYSTEM_ADMIN` + re-auth password; release lock on role simulation | `m2-security.test.ts` #7, #8 |
| `GET /api/iam/auth-events` (4598) | `governance-audit` | **PRESERVE** | `SYSTEM_ADMIN`, `AUDITOR`; audit access itself logged | `m2-security.test.ts` #1–#13; `m2-regression.test.ts` #4 |
| `GET /api/admin/baseline` (4626) | `platform-ops` | **PRESERVE** | `SYSTEM_ADMIN`, `AUDITOR` | `m2-regression.test.ts` #4 |
| `PATCH /api/admin/release-gates/:id` (4656) | `platform-ops` | **PRESERVE** | `SYSTEM_ADMIN` only | `m2-regression.test.ts` #4 |
| `GET /api/admin/backup` (4703) | `platform-ops` | **PRESERVE** | `SYSTEM_ADMIN` only; secrets/hashes excluded; SHA-256 checksum | `m2-security.test.ts` #3, #11 |
| `POST /api/admin/restore-verify` (4726) | `platform-ops` | **PRESERVE** | `SYSTEM_ADMIN` only; checksum validation | `m2-security.test.ts` #11 |
| `POST /api/admin/restore` (4787) | `platform-ops` | **PRESERVE** | `SYSTEM_ADMIN` + re-auth; transactional restore | `m2-security.test.ts` #11 |
| `POST /api/admin/reset-synthetic` (4823) | `platform-ops` | **PRESERVE** (dev-only) | `SYSTEM_ADMIN` + re-auth; disabled in production | `m2-regression.test.ts` #4 |
| `GET *` (4874) | Web Static / Reverse Proxy | **REPLACE** | Serves compiled React SPA | Frontend build |

### 2.3 Database Tables, Calculations, Storage, Integrations, Jobs & Android Audit
- **Database Schema (14 SQL tables across `/migrations/001..004.sql`):** `policy_rules`, `users`, `release_gates`, `leads`, `applications`, `open_decisions`, `audit_events`, `app_config`, `idempotency_keys`, `credentials`, `password_resets`, `authentication_events`, `sessions`, `schema_migrations`, plus `totp_used_steps` (Migration 004).
  - **Audit finding:** Operational tables (`leads`, `applications`, `open_decisions`) currently store nested entities in `payload_json`. In M3 Java/Spring Boot (Prompts 5–9), product definitions, versioned credit policies, workflow transitions, tasks/assignments, deviations/exceptions, SLA clock events, and immutable audit logs MUST be normalized relational PostgreSQL tables with explicit foreign keys, indexes, and optimistic locking (`version` column).
- **Calculations (`src/shared/calculations.ts`):** Pure functions for reducing-balance EMI, FOIR, LTV, age-at-maturity, business vintage, funding reconciliation, completeness scoring, dynamic checklists, and PAN/Aadhaar/bank masking. During migration, Java `BigDecimal` (explicit `HALF_UP` rounding) MUST achieve deterministic numerical parity with TypeScript test vectors before cutover.
- **Document Storage:** Currently stores document metadata/checksums in `applications.payload_json` without binary object persistence. Java `document-ocr` module will store uploaded files on a local filesystem directory strictly outside the webroot with path-confinement validation and metadata in PostgreSQL.
- **Integrations:** Provider-neutral deterministic mock adapters (PAN, CKYC, Credit Bureau, Bank Statement, OCR) visibly labelled `SIMULATED / MOCK`. No live commercial APIs.
- **CLI / Jobs:** One local host CLI script: `scripts/recover-admin.ts` (`npm run admin:recover`). No background cron/scheduler yet (SLA breach & session cleanup schedulers will be introduced in Java M3.6).
- **Android Status:** **Not present in repository.** Only a web simulator (`FieldMobileView.tsx` + `/api/offline-sync`) exists. Native Kotlin Android application remains deferred to **Gate G4**.

---

## 3. Target Java/Spring Boot Architecture Design

### 3.1 Modular Monolith Package Layout (`/backend-java`)
- **Runtime & Build:** Java 21 LTS, Spring Boot `3.4.3`, Maven `3.9+` (reproducible `pom.xml`), PostgreSQL Community Edition `15+`, Flyway SQL migrations (`db/migration/V1..Vn`), Spring Security 6, Spring Data JPA / JDBC, Bean Validation (`jakarta.validation`), JUnit 5 + Mockito + Spring Boot Test.
- **Modules (single deployable modular monolith with strict package boundaries):**
  1. `com.loanfac.los.config` — Externalized secret properties (fail-closed validation), strict PostgreSQL TLS enforcement, CORS/JSON/clock config.
  2. `com.loanfac.los.security` — Spring Security filter chain, opaque SHA-256 hashed Bearer session filter, `@PreAuthorize` RBAC matrix across all 13 roles, `PasswordEncoder` (Argon2id/scrypt), AES-256-GCM TOTP cipher with user-ID AAD, RFC 6238 verifier + atomic PostgreSQL `totp_used_steps` replay protection, rate limiting/lockout.
  3. `com.loanfac.los.identity` — First-admin atomic bootstrap, user lifecycle, Last-Admin protection, password reset, MFA enrollment, local recovery CLI runner.
  4. `com.loanfac.los.audit` — Append-only `audit_events` and `authentication_events` repository (no `UPDATE`/`DELETE` operations exposed; secret-redaction guard).
  5. `com.loanfac.los.product` *(M3.1 — Gated)* — Five distinct versioned product definitions (`LAP`, `BUSINESS_LOAN`, `PERSONAL_LOAN`, `HOME_LOAN`, `COMMERCIAL_PROPERTY_LOAN`) with draft/review/approve/activate/suspend lifecycle & maker-checker.
  6. `com.loanfac.los.policy` *(M3.2 — Gated)* — Versioned credit policy engine separate from application code; effective dates; maker-checker; `NOT CONFIGURED / manual hold` when unapproved.
  7. `com.loanfac.los.workflow` *(M3.3–M3.6 — Gated)* — Explicit application state machine with transactional locking, task routing/reassignment, maker-checker deviations/exceptions, reproducible SLA/TAT clocks & ageing queues.
  8. `com.loanfac.los.origination` *(M3.7–M3.8 — Gated)* — Leads, applications, parties, documents, underwriting, legal/technical, sanction, disbursement, MIS, offline sync.

### 3.2 Cross-Cutting Technical Contracts
- **Error Model:** RFC 7807 `application/problem+json` (`ProblemDetail`) with `type`, `title`, `status`, `detail`, `correlationId`, and `fieldErrors` (never leaking stack traces, SQL, or credentials). Legacy `error` field included during strangler transition for zero frontend breakage.
- **Transaction Boundaries:** `@Transactional` at the service layer for all state-changing operations; PostgreSQL `SELECT ... FOR UPDATE` or unique-index conflict guards for bootstrap, password reset redemption, TOTP time-step consumption, Last-Admin protection, and application state transitions.
- **Database Ownership (Single Source of Truth):** Flyway in `/backend-java` becomes the **sole schema migration owner** once Phase 1 cutover is approved. During Phase 0 (before cutover), Node.js owns `/migrations/001..004.sql` and Java mirrors identical table contracts (`V1..V4`) tested against an **isolated** PostgreSQL test database — **never** two backends writing concurrently to the same database!

---

## 4. Phased Strangler-Fig Migration Plan

| Phase | Scope & Ownership | Single Source of Truth | Parity & Verification Criteria | Rollback Procedure |
| --- | --- | --- | --- | --- |
| **Phase 0 (Current — Parallel)** | Repository audit, ADR, M2.1 security fixes (TOTP replay + PG TLS), non-production Java foundation skeleton (`backend-java/`). | **Node.js** remains active app; Java uses isolated test DB only. | Node.js `npm test` passes (19/19 non-PG); host PostgreSQL M2.1 gate passes; host `mvn clean verify` passes against PostgreSQL. | Zero runtime impact (Node.js unchanged). |
| **Phase 1 (Auth & IAM Strangler Cutover)** | Route `/api/health`, `/api/ready`, `/api/auth/*`, `/api/iam/*` to Java via local reverse proxy; Node.js handles legacy LOS endpoints verifying shared PostgreSQL sessions read-only. | **PostgreSQL** (`users`, `credentials`, `sessions`, `password_resets`, `totp_used_steps`, `authentication_events` owned exclusively by **Java**). | 100% parity on all 20 M2/M2.1 security tests executed against Java + PostgreSQL; session token & password hash interoperability verified; zero audit gaps. | Flip proxy route for `/api/auth/*` and `/api/iam/*` back to Node.js (schema is backward-compatible `V1..V4`). |
| **Phase 2 (M3.1–M3.2 New Capabilities in Java)** | Five-product catalogue & versioned credit policy engine built natively in Java/Spring Boot (never duplicated in Node.js). | **PostgreSQL** (`product_definitions`, `product_versions`, `policy_versions` owned by **Java**). | Five-product acceptance matrix, maker-checker tests, effective-date & historical reproducibility tests pass on PostgreSQL. | Disable Phase 2 routes via proxy; retain PostgreSQL backup snapshot. |
| **Phase 3 (M3.3–M3.6 Workflow, Exceptions & SLA in Java)** | Application state machine, routing, maker-checker deviations/exceptions, SLA/TAT clocks & operational queues in Java. | **PostgreSQL** (`applications`, `application_transitions`, `workflow_tasks`, `deviations`, `sla_clocks` owned by **Java**). | Migration script reconciles 100% of existing applications without history loss; negative & concurrency transition tests pass. | Restore pre-cutover `pg_dump` snapshot + route back to Node.js. |
| **Phase 4 (Origination, Docs, Sanction, Disbursement, MIS)** | Migrate remaining CRUD & calculation endpoints (`leads`, `documents`, `legal`, `technical`, `sanction`, `disbursement`, `reports`, `offline-sync`) to Java. | **PostgreSQL** owned 100% by **Java**. | API parity report (Node.js vs Java response diffs) + `BigDecimal` calculation parity + 11-module regression + M2 security regression pass against Java. | Route individual domains back to Node.js via strangler proxy. |
| **Phase 5 (Node.js Decommission)** | Retire `server.ts` / `server/*.ts`; React Vite frontend serves static assets proxied to Java Spring Boot. | **Java + PostgreSQL** exclusively. | Owner sign-off on parity report, reconciliation report, backup/restore drill, and zero Critical/High defects. | Retain tagged Git release + pre-decommission ZIP archive. |

---

## 5. Parallel-Allowed vs Gated Work Matrix

| Workstream | Status | Parallel with Host PostgreSQL Validation? | Blocking Gate / Condition |
| --- | --- | --- | --- |
| Prompt 1 — Approved M3 Baseline & ADR | **DONE** | Yes | None |
| Prompt 2 — Repository Audit & Migration Plan | **DONE** | Yes | Owner review of this document |
| Prompt 3a — TOTP Replay Protection (`DEF-M2.1-003`) | **DONE (`PASS`)** | Yes | Verified by 8-way concurrent test |
| Prompt 3b — Remote PostgreSQL TLS (`DEF-M2.1-004`) | **DONE (`PASS`)** | Yes | Verified by TLS config unit tests |
| Prompt 3c — Live PostgreSQL Execution (`DEF-M2.1-001`) | **`BLOCKED`** | Running on local host | Requires PostgreSQL Community Edition 15+ daemon |
| Prompt 4 — Java/Spring Boot Foundation Skeleton | **SCAFFOLDED (Build `BLOCKED`)** | Yes (non-production skeleton) | Requires JDK 21 + Maven 3.9+ + PostgreSQL 15+ on local host to execute `mvn clean verify` |
| Prompts 5–10 — Five Products, Policy Engine, Lifecycle, Routing, SLA, Release Cutover | **GATED / ON HOLD** | **NO — Strictly Gated** | Blocked by M2.1 PostgreSQL closure (`DEF-M2.1-001`), host Java foundation verification (`Prompt 4`), and owner approval |

---

## 6. Key Risks, Dependencies & Effort Sizing

| Risk / Dependency | Impact | Mitigation |
| --- | --- | --- |
| **Container lacks PostgreSQL & JDK 21 / Maven** | Blocks live PostgreSQL M2.1 closure and Java `mvn test` execution inside the browser sandbox. | Provide exact local host runbooks (`TEST_POSTGRES_URL=... npm test`, `pg_dump`/`pg_restore`, `mvn clean verify`) and hold Prompts 5–10 until host evidence is captured. |
| **Unapproved Credit Policy & SLA Rules (`OD-002`, `OD-004`, `OD-007`..`OD-010`)** | Hardcoding policy thresholds violates M3 acceptance criteria. | M3.1–M3.6 engines treat missing thresholds as `NOT CONFIGURED / manual hold` until business owners supply and approve parameters. |
| **Password Hash Interoperability During Strangler Transition** | Users created in Node.js (`scrypt` hex format) must authenticate seamlessly in Java during Phase 1. | Java `LoanFacPasswordHasher` supports both legacy Node.js `scrypt` verification (`N=16384, r=8, p=1`) and Argon2id/scrypt hashing with transparent compatibility. |
| **Indicative Effort Sizing (Post-Gate)** | Prompt 4 host verification: 1–2 days; Prompts 5–6 (5-Product + Policy Engine): 1–2 sprints; Prompts 7–9 (State Machine, Routing, Exceptions, SLA): 2 sprints; Prompt 10 (Parity, Regression & Cutover): 1 sprint. | Confirm calendar dates only after team capacity and `OD-001..OD-014` business inputs are finalized. |
