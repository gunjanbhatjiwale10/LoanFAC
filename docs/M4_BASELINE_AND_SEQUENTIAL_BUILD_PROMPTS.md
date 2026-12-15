# LoanFAC LOS — M4 Baseline & Sequential Build Prompts

**Document Version:** `1.0 (Pre-Authorisation Planning Baseline)`  
**Date:** 15 December 2026  
**Authorisation Status:** **`NOT AUTHORISED TO EXECUTE`** — M4 implementation must NOT begin until formal written approvals are recorded on `ADR-M3.0-01` (`DEF-M3.0-03`) and the 54-Endpoint API Migration Matrix (`DEF-M3.0-10`), transitioning M3 from `REJECT M3` to formal acceptance.

---

## 1. M4 Objective
Complete Phase 1 IAM migration parity (closing the remaining 7 IAM routes and `scrypt`→`Argon2id` password-hash transition), authorise and execute Phase 1 IAM cutover to Java/Spring Boot + PostgreSQL 16, and deliver the **Phase 2 Origination Core** in Java/Spring Boot (Five-Product Catalogue, Lead Management, Applicant/Customer Management, and Loan Application Origination) without breaking legacy Node.js modules or inventing unapproved credit policy parameters.

## 2. Business Scope
- **Preserved Five-Product Catalogue (Approved Decision P2 — Immutable):**
  1. `Home Loan`
  2. `Loan for Purchase of Commercial Property`
  3. `Loan Against Property (LAP)`
  4. `Business Loan`
  5. `Personal Loan`
- **Target Scope for M4 (Prioritised by Dependency Order):**
  - **Workstream M4-1 (Phase 1b & Phase 1 Cutover):** Remaining 7 IAM/MFA/Security Settings/Auth Audit routes + `scrypt`→`Argon2id` upgrade + reverse-proxy IAM cutover (`#1–#9, #11–#12, #42–#48`; retire `#10`).
  - **Workstream M4-2 (Five-Product Catalogue & Configuration Shell):** Versioned `loan_products` & `loan_product_versions` tables (`Flyway V2`) supporting all 5 distinct products with configurable structural flags (`collateral_required`, `legal_technical_required`, `product_category`) — zero invented credit policy thresholds.
  - **Workstream M4-3 (Lead Management & Deduplication):** Lead capture, assignment/reassignment, duplicate phone/PAN flag, and single-conversion guard (`#15–#18`).
  - **Workstream M4-4 (Customer / Applicant & Loan Application Origination Core):** Co-applicant/guarantor entities, product-aware origination drafts, optimistic locking, and submission state guard (`#19–#22`).
- **Candidate Workstreams Assessed & Explicitly Deferred Beyond M4:**
  - *M5 (Phase 3 & Phase 4):* Document Management & OCR (`#23–#26`), Simulated Integrations (`#27`), Versioned Credit Policy Configuration (`#39–#41`), Underwriting & Credit Decision Workflow (`#28–#30`), Legal & Technical Processing (`#31–#32`), Sanction & Disbursement (`#33–#37`), SLA / Operational Queues / Exception Handling. *(Reason: Directly blocked on unapproved business rules — `BUSINESS DECISION REQUIRED` for FOIR/LTV/CIBIL thresholds, delegation matrix, SLA clocks, and disbursement conditions.)*
  - *M6 (Phase 5):* MIS & Masked Reporting (`#13–#14`), Android Internal Sales-Executive Offline Sync (`#38`), Admin/Backup/Release Gates (`#49–#54`), and Legacy Node.js Decommission. *(Reason: Depends on Phases 2–4 PostgreSQL tables stabilising first.)*

## 3. Functional Scope (54-Endpoint Inventory Mapping for M4)
- **Phase 1b Completion (7 endpoints):** `#5 POST /api/auth/change-password`, `#7 POST /api/auth/mfa/enroll`, `#8 POST /api/auth/mfa/verify-enroll`, `#9 POST /api/auth/mfa/disable`, `#46 GET /api/iam/security-settings`, `#47 PATCH /api/iam/security-settings`, `#48 GET /api/iam/auth-events`.
- **Phase 1 Cutover (18 endpoints total):** `#1–#9, #11–#12, #42–#48` (+ `/api/ready`); `#10 POST /api/auth/switch-role` retired.
- **Phase 2 Origination Core (8 endpoints + Product Catalogue APIs):** `#15 GET /api/leads`, `#16 POST /api/leads`, `#17 PATCH /api/leads/:id/reassign`, `#18 POST /api/leads/:id/convert`, `#19 GET /api/applications`, `#20 GET /api/applications/:id`, `#21 PUT /api/applications/:id`, `#22 POST /api/applications/:id/submit`, plus versioned `GET/POST/PATCH /api/products` admin configuration routes.

## 4. Non-Functional Requirements
- **Architecture:** Java 21 LTS + Spring Boot 3.4.3 + PostgreSQL 16 Community + React/TypeScript frontend; zero paid services or commercial SDKs.
- **Security:** Constant-time secret comparisons, AES-256-GCM TOTP encryption at rest, Argon2id password hashing (with verified transparent `scrypt` upgrade), SHA-256 hashed sessions/reset tokens, strict TLS (`sslmode=verify-full`) for remote PostgreSQL, server-side `@PreAuthorize` RBAC across all 13 roles, RFC 7807 ProblemDetail error responses (`@Order(HIGHEST_PRECEDENCE)`), zero secret leakage in logs/APIs.
- **Data Integrity:** Forward-only Flyway migrations (`V2`, `V4`), foreign-key integrity, optimistic locking (`version` column returning `409`), idempotent lead conversion and audit append-only logging.
- **Code Quality:** Maven Checkstyle 3.6.0 (`failOnViolation=true`, `0` violations), `tsc --noEmit && eslint .` (`0` errors), `bun audit` (`0` vulnerabilities), and M4 Sprint 0 Prettier housekeeping (`DEF-M3.0-05`).

## 5. Module-Wise Implementation Sequence
1. **M4-S0 (Governance & Housekeeping Gate):** Record `ADR-M3.0-01` & API Matrix approvals; execute Prettier baseline commit (`DEF-M3.0-05`).
2. **M4-S1 (Phase 1b Java IAM Completion):** Implement the 7 remaining IAM endpoints + transparent `scrypt`→`Argon2id` login upgrade; pass full 18-endpoint parity suite.
3. **M4-S2 (Phase 1 IAM Proxy Cutover):** Execute pre-cutover `pg_dump -Fc`, route IAM prefixes to Java, freeze Node IAM writes, verify cross-service session reads by Node lending routes, reconcile PostgreSQL row counts.
4. **M4-S3 (Flyway V2 — Five-Product Catalogue):** Create `loan_products` & `loan_product_versions` seeded cleanly with the 5 approved distinct products (structural metadata only; policy thresholds remain `BUSINESS DECISION REQUIRED`).
5. **M4-S4 (Flyway V4 — Lead & Applicant Core):** Implement Lead capture, deduplication flags, reassignment, and single-conversion guard (`#15–#18`) with branch/region/DSA scoping.
6. **M4-S5 (Loan Application Origination Core):** Implement product-aware Application drafts, co-applicant/guarantor records, PII masking by role, optimistic concurrency (`409`), and submission completeness validation (`#19–#22`).
7. **M4-S6 (Phase 2 Parity, Regression & Cutover Readiness):** Run full Node-vs-Java contract parity suite, 11-module E2E regression, PostgreSQL backup/restore verification, and Phase 2 cutover approval package.

## 6. API Dependencies
- All Phase 2 APIs depend on Phase 1 Java `SessionAuthenticationFilter` and `@PreAuthorize` 13-role authorities.
- `POST /api/leads/{id}/convert` (`#18`) depends on Five-Product Catalogue (`loan_products`) and Application creation service (`#19–#21`).
- React frontend `/src/` calls `/api/*` via reverse proxy; JSON field names and HTTP status semantics (`200`/`201`/`400`/`401`/`403`/`404`/`409`) must remain backward-compatible with existing UI views.

## 7. Data Model Dependencies
- **Depends on `V1__initial_core_and_iam_schema.sql`:** `users`, `credentials`, `sessions`, `password_resets`, `totp_used_steps`, `authentication_events`, `audit_events`, `app_config`.
- **New M4 Forward-Only Flyway Migrations:**
  - `V2__five_product_catalogue.sql`: `loan_products` (`code UNIQUE`, exact 5 P2 products), `loan_product_versions` (effective-dated structural metadata, zero invented credit thresholds).
  - `V4__leads_applicants_and_applications_core.sql`: `leads`, `applicants` (primary/co-applicant/guarantor), `applications` (`product_version_id FK`, `lead_id UNIQUE FK`, `version BIGINT` optimistic lock, `stage`, JSONB extension payload for legacy compatibility during phased cutover).
  - *(Note: `V3__versioned_credit_policy_engine.sql` is reserved for M5 once credit policy business decisions are signed off.)*

## 8. Workflow Dependencies
- Lead lifecycle (`NEW → CONTACTED → QUALIFIED → CONVERTED / DROPPED`) enforces single conversion (`HTTP 409` on duplicate convert).
- Application submission (`DRAFT → SUBMITTED`) verifies required product-specific origination fields and records an immutable `audit_events` entry.
- Downstream underwriting, deviation approval, legal/technical routing, sanction, and disbursement transitions remain owned by Node.js during M4 until M5 (`V5__workflow_and_deviations.sql`).

## 9. Security & Authorisation Requirements
- Enforce server-side `@PreAuthorize` + record-level branch/region/DSA ownership scoping on every Lead and Application endpoint (`#15–#22`).
- Enforce admin password re-authentication on `PATCH /api/iam/security-settings` (`#47`) and self-password verification on `POST /api/auth/change-password` (`#5`) and MFA enrollment/disable (`#7–#9`).
- Mask PAN/Aadhaar/bank identifiers in API responses based on role; write zero raw PII or secrets to application logs.
- Audit all privileged reads (`GET /api/iam/auth-events`) and all lead/application state mutations in append-only tables.

## 10. Test Strategy
- **Unit & Slice Tests (Surefire):** Password policy, `scrypt`→`Argon2id` migration, MFA TOTP enrollment/disable, Lead deduplication, Application completeness validator, and MockMvc RBAC matrix across all 13 roles.
- **Live PostgreSQL 16 Integration Tests (Failsafe):** Clean + reused DB repeatability (`mvn clean verify` + `mvn verify`), concurrent lead conversion race (`1` success / `N-1` `409`), optimistic lock race (`409`), `pg_dump`/`pg_restore` verification.
- **Contract Parity & Regression:** Automated HTTP parity suite comparing Node.js vs Java response contracts across all 26 Phase 1 + Phase 2 routes, plus full 11-module E2E regression and frontend `lint`/`build`/`bun audit`.

## 11. Migration & Rollback Strategy
- Strictly governed by **`ADR-M3.0-01`**: single sole-writer authority per table, zero dual-writes, shared local PostgreSQL 16 instance.
- **Phase 1 Cutover:** Route `/api/auth/*` and `/api/iam/*` to Java; keep lending routes on Node.js reading Java-owned `sessions`. Rollback: switch proxy back to Node.js `:3000`.
- **Phase 2 Cutover:** Route `/api/products*`, `/api/leads*`, and `/api/applications` (core CRUD/submit `#19–#22`) to Java; freeze Node writes on `leads` and core `applications` creation. Rollback: flip proxy back to Node.js and restore pre-cutover `pg_dump -Fc` if needed.

## 12. M4 Acceptance Criteria
1. Formal written approvals recorded for `ADR-M3.0-01` and the 54-Endpoint API Migration Matrix prior to start.
2. All 18 Phase 1 IAM endpoints and 8 Phase 2 Origination endpoints pass live PostgreSQL 16 parity tests (`0` failures, `0` skips) on both clean and reused DBs.
3. Zero regressions in legacy Node.js downstream modules (Documents, Credit, L&T, Sanction, Disbursement, MIS) when reading Java-created sessions, leads, and applications from shared PostgreSQL 16.
4. Zero invented credit policy values, thresholds, or SLA durations in code or Flyway migrations.
5. Checkstyle (`0` violations), `npm run lint` (`0` errors), `bun audit` (`0` vulns), and clean canonical M4 release ZIP extraction verification all `PASS`.

## 13. Risks & Dependencies
- **R-M4-01 (High):** Unapproved `ADR-M3.0-01` or API Matrix blocks M4 start (`DEF-M3.0-03`, `DEF-M3.0-10`).
- **R-M4-02 (High):** Mixed `scrypt` and `Argon2id` credentials during Phase 1 cutover could lock existing users out if the `scrypt` verification adapter is omitted or untested.
- **R-M4-03 (Medium):** Node.js lending routes reading Java-owned `applications` during Phase 2 require strict shared PostgreSQL column/JSON contract alignment.
- **R-M4-04 (Medium):** Downstream M5 modules (Credit Policy, Underwriting, SLA) cannot begin until business owners close the Deferred Business Decisions below.

## 14. Deferred Business Decisions (`BUSINESS DECISION REQUIRED`)
No values are invented in M3.0 or M4 for the following open business governance items:
1. **Product-Wise Credit Policy Thresholds** (Max FOIR %, Max LTV %, Min CIBIL score, Min business vintage, Min/Max loan amount & tenure for each of the 5 products): **`BUSINESS DECISION REQUIRED`**
2. **Product Eligibility & Income Assessment Rules** (Salaried vs Self-Employed/MSME multipliers, banking/GST/ITR norms): **`BUSINESS DECISION REQUIRED`**
3. **Approval Authority & Deviation Delegation Matrix** (Monetary sanction limits per role, maker-checker hierarchy, deviation approver per breach severity): **`BUSINESS DECISION REQUIRED`**
4. **Collateral Legal & Technical Rules** (Valuation haircut, distress value rules, mandatory dual valuation thresholds): **`BUSINESS DECISION REQUIRED`**
5. **SLA / TAT Durations, Escalation Paths & Holiday Calendars** (Stage-wise hours/days and escalation owners): **`BUSINESS DECISION REQUIRED`**
6. **Disbursement Conditions & Tranche Release Controls** (Pre-disbursement mandatory checklist per product, partial tranche caps): **`BUSINESS DECISION REQUIRED`**
7. **MIS / Regulatory Reporting Definitions & Retention Periods**: **`BUSINESS DECISION REQUIRED`**

---

## 15. Sequential M4 Build Prompts (DO NOT EXECUTE UNTIL M3 IS FORMALLY APPROVED)

### Prompt `M4-P1`: Governance Closure Verification & Tooling Baseline
- **Dependencies:** Signed `ADR-M3.0-01` (`DEF-M3.0-03`) & Signed 54-Endpoint API Migration Matrix (`DEF-M3.0-10`).
- **Scope:** Verify written approvals in repo; execute `npm run format` baseline cleanup (`DEF-M3.0-05`); tag M3.0 closed baseline before opening M4 branch.
- **Acceptance Criteria:** Approval fields signed & dated; `npm run lint`, `npm run format:check`, `mvn clean verify` all EXIT `0`.

### Prompt `M4-P2`: Phase 1b Java IAM Completion & `scrypt`→`Argon2id` Transition
- **Dependencies:** `M4-P1`.
- **Scope:** Implement the 7 mapped Phase 1b endpoints (`#5`, `#7`, `#8`, `#9`, `#46`, `#47`, `#48`) in Java/Spring Boot (`MfaController`, `SecuritySettingsController`, `SecurityAuditController`, `AuthController#changePassword`) + transparent `scrypt`-verify-and-rehash-to-`Argon2id` login adapter + audit logging of `GET /api/iam/auth-events`.
- **Acceptance Criteria:** All 18 IAM endpoints (`#1–#9, #11–#12, #42–#48`) reach `PARITY TESTED` on clean & reused PostgreSQL 16; `scrypt` legacy login seamlessly upgrades stored hash to `$argon2id$`; zero plaintext secrets; Checkstyle `0` violations.

### Prompt `M4-P3`: Phase 1 IAM Strangler-Fig Proxy Cutover & Verification
- **Dependencies:** `M4-P2`, Phase 1 `CUTOVER APPROVED` sign-off.
- **Scope:** Capture pre-cutover `pg_dump -Fc`; route `/api/auth/*` and `/api/iam/*` to Java; retire `#10 POST /api/auth/switch-role`; freeze Node.js IAM write handlers; verify Node.js lending endpoints authenticate seamlessly against Java-owned PostgreSQL `sessions`.
- **Acceptance Criteria:** Pre/post PostgreSQL row-count reconciliation matches; rollback switch to Node.js tested; 11-module E2E regression `PASS` with Java serving all auth/IAM traffic.

### Prompt `M4-P4`: Flyway `V2` Five-Product Catalogue Module
- **Dependencies:** `M4-P3`.
- **Scope:** Author `V2__five_product_catalogue.sql` (`loan_products`, `loan_product_versions`) seeding the exact 5 distinct approved P2 products (`Home Loan`, `Loan for Purchase of Commercial Property`, `LAP`, `Business Loan`, `Personal Loan`) with structural metadata only (zero invented thresholds); implement `ProductCatalogueController` with `@PreAuthorize` RBAC.
- **Acceptance Criteria:** Flyway `V2` applies cleanly and idempotently on PG 16; all 5 products queryable and immutable by name/count; zero invented FOIR/LTV/CIBIL/loan-limit values; `pg_dump`/`pg_restore` parity passes.

### Prompt `M4-P5`: Flyway `V4` Lead Management & Deduplication Module (`#15–#18`)
- **Dependencies:** `M4-P4`.
- **Scope:** Author `V4__leads_applicants_and_applications_core.sql`; implement `#15 GET /api/leads`, `#16 POST /api/leads`, `#17 PATCH /api/leads/{id}/reassign`, and `#18 POST /api/leads/{id}/convert` with branch/region/DSA scoping, phone/PAN duplicate flagging, mandatory reassignment reason, and atomic single-conversion guard (`409`).
- **Acceptance Criteria:** Concurrent conversion race allows exactly 1 application (`N-1` `409`); all 13-role RBAC scope tests pass; `#15–#18` reach `PARITY TESTED` on clean & reused PG 16.

### Prompt `M4-P6`: Loan Application Origination & Applicant Core (`#19–#22`)
- **Dependencies:** `M4-P5`.
- **Scope:** Implement `#19 GET /api/applications`, `#20 GET /api/applications/{id}`, `#21 PUT /api/applications/{id}`, and `#22 POST /api/applications/{id}/submit` with applicant/co-applicant/guarantor persistence, role-based PII masking, optimistic locking (`409`), and product-aware submission validation.
- **Acceptance Criteria:** Optimistic lock conflict test returns `409`; PII masking verified per role; `#19–#22` reach `PARITY TESTED`; downstream Node.js underwriting/documents routes read Java-created applications from shared PG 16 without regression.

### Prompt `M4-P7`: M4 Verification, Phase 2 Cutover Package & Canonical M4 Closure
- **Dependencies:** `M4-P6`.
- **Scope:** Execute full repeated Java + Node.js + live PostgreSQL 16 verification suite, `pg_dump`/`pg_restore`, live TLS checks, update 54-endpoint matrix and `ADR-M3.0-01` reconciliation evidence, package clean canonical M4 release ZIP with raw evidence logs, and prepare Phase 2 cutover & M5 readiness decision package.
- **Acceptance Criteria:** `0` P0/P1 defects; clean extraction verification passes across Node.js and Java/Maven; all M5 deferred business decisions explicitly flagged `BUSINESS DECISION REQUIRED`.
