import test, { after } from 'node:test';
import assert from 'node:assert/strict';
import http from 'node:http';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import crypto from 'node:crypto';
import { spawnSync } from 'node:child_process';

import { createApp } from '../server.ts';
import { createLoanFacDatabase, db as defaultDb, LoanFacDatabase } from '../server/db.ts';
import { HASH_ALGORITHM, hashPassword } from '../server/crypto.ts';
import type { UserRole } from '../src/shared/types.ts';

const VALID_BOOTSTRAP_SECRET = 'synth-m2-reg-bootstrap-secret-4299ab';
const VALID_TOTP_KEY_HEX = crypto.randomBytes(32).toString('hex');
const STRONG_ADMIN_PW = 'AdminReg#Synth2026!';
const STRONG_ROLE_PW = 'RoleUser#Synth2026!';
const STRONG_RECOVERED_PW = 'Recovered#Synth2026!';

interface TestHarness {
  db: LoanFacDatabase;
  sqlitePath: string;
  baseUrl: string;
  request: <T = any>(
    endpoint: string,
    options?: { method?: string; token?: string; body?: unknown }
  ) => Promise<{ status: number; data: T }>;
  close: () => Promise<void>;
}

async function createHarness(existingPath?: string): Promise<TestHarness> {
  const sqlitePath =
    existingPath ||
    path.join(os.tmpdir(), `loanfac-m2-reg-${Date.now()}-${crypto.randomBytes(4).toString('hex')}.sqlite`);
  const db = createLoanFacDatabase(`sqlite:${sqlitePath}`);
  await db.ensureReady();
  const app = createApp(db);
  const server = http.createServer(app);
  await new Promise<void>((resolve) => server.listen(0, '127.0.0.1', resolve));
  const address = server.address();
  assert(address && typeof address === 'object', 'Expected ephemeral TCP address');
  const baseUrl = `http://127.0.0.1:${address.port}`;

  const request = async <T = any>(
    endpoint: string,
    options: { method?: string; token?: string; body?: unknown } = {}
  ): Promise<{ status: number; data: T }> => {
    const headers: Record<string, string> = { 'Content-Type': 'application/json' };
    if (options.token) headers['Authorization'] = `Bearer ${options.token}`;
    const res = await fetch(`${baseUrl}${endpoint}`, {
      method: options.method || 'GET',
      headers,
      body: options.body !== undefined ? JSON.stringify(options.body) : undefined,
    });
    const text = await res.text();
    let data: any = null;
    try {
      data = text ? JSON.parse(text) : null;
    } catch {
      data = text;
    }
    return { status: res.status, data };
  };

  return {
    db,
    sqlitePath,
    baseUrl,
    request,
    close: async () => {
      server.closeAllConnections();
      await new Promise<void>((resolve) => server.close(() => resolve()));
      await db.close();
      if (!existingPath) {
        for (const suffix of ['', '-wal', '-shm']) {
          const p = `${sqlitePath}${suffix}`;
          if (fs.existsSync(p)) fs.unlinkSync(p);
        }
      }
    },
  };
}

function withEnv(overrides: Record<string, string | undefined>, fn: () => Promise<void> | void) {
  return async () => {
    const saved: Record<string, string | undefined> = {};
    for (const key of Object.keys(overrides)) {
      saved[key] = process.env[key];
      const val = overrides[key];
      if (val === undefined) delete process.env[key];
      else process.env[key] = val;
    }
    try {
      await fn();
    } finally {
      for (const key of Object.keys(overrides)) {
        const prev = saved[key];
        if (prev === undefined) delete process.env[key];
        else process.env[key] = prev;
      }
    }
  };
}

async function bootstrapAdmin(harness: TestHarness) {
  const res = await harness.request('/api/iam/bootstrap', {
    method: 'POST',
    body: {
      userId: 'ADMIN-001',
      name: 'Synthetic System Admin',
      employeeId: 'EMP-SYNTH-001',
      email: 'admin.synth@loanfac.local',
      branch: 'Head Office',
      password: STRONG_ADMIN_PW,
      bootstrapSecret: VALID_BOOTSTRAP_SECRET,
    },
  });
  assert.equal(res.status, 201, `Expected 201 bootstrap, got ${res.status}: ${JSON.stringify(res.data)}`);
  return res.data.token as string;
}

async function provisionSeedRoleLogin(
  harness: TestHarness,
  userId: string,
  password = STRONG_ROLE_PW
): Promise<string> {
  const { saltHex, hashHex } = hashPassword(password);
  await harness.db.upsertCredential({
    userId,
    passwordHash: hashHex,
    saltHex,
    hashAlgorithm: HASH_ALGORITHM,
    totpSecret: null,
    totpEnrolled: false,
    changedAt: new Date().toISOString(),
  });
  const loginRes = await harness.request('/api/auth/login', {
    method: 'POST',
    body: { identifier: userId, password },
  });
  assert.equal(loginRes.status, 200, `Expected login 200 for ${userId}, got ${loginRes.status}`);
  return loginRes.data.token as string;
}

// ============================================================================
// 1. SEQUENCE 7: VERSION-CONTROLLED MIGRATIONS, FOREIGN KEYS & UNIQUE CONSTRAINTS
// ============================================================================
test('Sequence 7: Version-controlled SQL migrations, foreign-key integrity, and UNIQUE constraints are enforced', async () => {
  const h = await createHarness();
  try {
    const migrations = await h.db.getSchemaMigrations();
    const ids = migrations.map((m) => m.id);
    assert(ids.includes('001_initial_schema.sql'), 'Missing migration 001_initial_schema.sql');
    assert(ids.includes('002_iam_credentials_and_audit.sql'), 'Missing migration 002_iam_credentials_and_audit.sql');
    assert(ids.includes('003_m2_sessions_and_hardening.sql'), 'Missing migration 003_m2_sessions_and_hardening.sql');

    const driver = h.db.getDriver();

    // Foreign-key check on credentials(user_id -> users.id)
    await assert.rejects(
      async () => {
        await driver.run(
          `INSERT INTO credentials (user_id, password_hash, salt_hex, hash_algorithm, totp_secret, totp_enrolled, changed_at)
           VALUES (?, ?, ?, ?, ?, ?, ?)`,
          ['NON-EXISTENT-USER', 'deadbeef', '00112233', HASH_ALGORITHM, null, 0, new Date().toISOString()]
        );
      },
      /FOREIGN KEY/i,
      'Orphan credential insert must fail foreign-key constraint'
    );

    // Foreign-key check on sessions(user_id -> users.id)
    await assert.rejects(
      async () => {
        await driver.run(
          `INSERT INTO sessions (token_hash, user_id, origin_admin_user_id, mfa_verified, created_at, expires_at, source_ip)
           VALUES (?, ?, ?, ?, ?, ?, ?)`,
          [
            crypto.randomBytes(32).toString('hex'),
            'NON-EXISTENT-USER',
            null,
            1,
            new Date().toISOString(),
            new Date(Date.now() + 60000).toISOString(),
            '127.0.0.1',
          ]
        );
      },
      /FOREIGN KEY/i,
      'Orphan session insert must fail foreign-key constraint'
    );

    // UNIQUE constraint on users.email
    await assert.rejects(
      async () => {
        await driver.run(
          `INSERT INTO users (id, name, email, role, branch, region, products_json, status, mfa_enabled, approval_limit_lakhs)
           VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
          [
            'USR-DUP-EMAIL',
            'Duplicate Email User',
            'rohan.kulkarni@loanfac.in',
            'SALES_EXECUTIVE',
            'Mumbai West',
            'West',
            '["LOAN_AGAINST_PROPERTY"]',
            'ACTIVE',
            0,
            0,
          ]
        );
      },
      /UNIQUE/i,
      'Duplicate users.email must fail UNIQUE constraint'
    );

    // UNIQUE constraint on password_resets.token_hash
    const dupHash = crypto.randomBytes(32).toString('hex');
    const nowIso = new Date().toISOString();
    const expIso = new Date(Date.now() + 300000).toISOString();
    await driver.run(
      `INSERT INTO password_resets (id, user_id, token_hash, initiated_by_id, initiated_by_name, expires_at, used_at, created_at)
       VALUES (?, ?, ?, ?, ?, ?, ?, ?)`,
      ['RST-UNIQ-1', 'USR-SALES-01', dupHash, 'ADMIN-001', 'Admin', expIso, null, nowIso]
    );
    await assert.rejects(
      async () => {
        await driver.run(
          `INSERT INTO password_resets (id, user_id, token_hash, initiated_by_id, initiated_by_name, expires_at, used_at, created_at)
           VALUES (?, ?, ?, ?, ?, ?, ?, ?)`,
          ['RST-UNIQ-2', 'USR-SALES-01', dupHash, 'ADMIN-001', 'Admin', expIso, null, nowIso]
        );
      },
      /UNIQUE/i,
      'Duplicate password_resets.token_hash must fail UNIQUE constraint'
    );
  } finally {
    await h.close();
  }
});

// ============================================================================
// 2. SEQUENCE 3 & 5: LOCAL AUDITED ADMIN RECOVERY CLI
// ============================================================================
test(
  'Sequence 3 & 5: Local audited System Administrator recovery CLI unlocks admin, revokes sessions, enforces mustChangePassword, and audits without secret leakage',
  withEnv(
    {
      LOS_BOOTSTRAP_SECRET: VALID_BOOTSTRAP_SECRET,
      LOS_TOTP_ENCRYPTION_KEY: VALID_TOTP_KEY_HEX,
    },
    async () => {
      const h = await createHarness();
      try {
        const adminToken = await bootstrapAdmin(h);

        // Lock out ADMIN-001 via repeated bad logins (which also auto-revokes prior sessions)
        for (let i = 0; i < 6; i += 1) {
          await h.request('/api/auth/login', {
            method: 'POST',
            body: { identifier: 'ADMIN-001', password: 'WrongPassword#999!' },
          });
        }
        const lockedUser = await h.db.getUserById('ADMIN-001');
        assert.equal(lockedUser?.status, 'LOCKED', 'Admin should be LOCKED after failed logins');

        // Insert a pre-existing session record to prove recover-admin.ts directly revokes all remaining sessions too
        const preRecoveryToken = `pre-recovery-tok-${crypto.randomBytes(16).toString('hex')}`;
        await h.db.createSession({
          tokenHash: crypto.createHash('sha256').update(preRecoveryToken).digest('hex'),
          userId: 'ADMIN-001',
          mfaVerified: true,
          createdAt: new Date().toISOString(),
          expiresAt: new Date(Date.now() + 3600_000).toISOString(),
          sourceIp: '127.0.0.1',
        });

        // 1) Refuses without --confirm-local-recovery
        const refusedNoConfirm = spawnSync(
          'node',
          [
            '--import',
            'tsx',
            'scripts/recover-admin.ts',
            '--user-id',
            'ADMIN-001',
            '--password-env',
            'TEST_RECOVERY_PW',
            '--reason',
            'Incident INC-42 locked out admin',
            '--database-url',
            `sqlite:${h.sqlitePath}`,
          ],
          {
            cwd: process.cwd(),
            env: { ...process.env, TEST_RECOVERY_PW: STRONG_RECOVERED_PW },
            encoding: 'utf8',
          }
        );
        assert.notEqual(refusedNoConfirm.status, 0, 'CLI must fail without --confirm-local-recovery');

        // 2) Refuses recovery on non-admin account (no privilege escalation)
        const refusedNonAdmin = spawnSync(
          'node',
          [
            '--import',
            'tsx',
            'scripts/recover-admin.ts',
            '--user-id',
            'USR-SALES-01',
            '--password-env',
            'TEST_RECOVERY_PW',
            '--reason',
            'Attempt non-admin recovery',
            '--confirm-local-recovery',
            '--database-url',
            `sqlite:${h.sqlitePath}`,
          ],
          {
            cwd: process.cwd(),
            env: { ...process.env, TEST_RECOVERY_PW: STRONG_RECOVERED_PW },
            encoding: 'utf8',
          }
        );
        assert.notEqual(refusedNonAdmin.status, 0, 'CLI must refuse non-SYSTEM_ADMIN target');

        // 3) Succeeds with explicit confirmation, env password, and audit reason
        const okRun = spawnSync(
          'node',
          [
            '--import',
            'tsx',
            'scripts/recover-admin.ts',
            '--user-id',
            'ADMIN-001',
            '--password-env',
            'TEST_RECOVERY_PW',
            '--reason',
            'INC-2026-088 verified local admin lockout recovery',
            '--confirm-local-recovery',
            '--reset-mfa',
            '--database-url',
            `sqlite:${h.sqlitePath}`,
          ],
          {
            cwd: process.cwd(),
            env: { ...process.env, TEST_RECOVERY_PW: STRONG_RECOVERED_PW },
            encoding: 'utf8',
          }
        );
        assert.equal(okRun.status, 0, `Expected CLI exit 0, stderr=${okRun.stderr}`);
        assert(!okRun.stdout.includes(STRONG_RECOVERED_PW), 'Recovered password must never be printed to stdout');
        const parsedOut = JSON.parse(okRun.stdout);
        assert.equal(parsedOut.ok, true);
        assert.equal(parsedOut.currentStatus, 'ACTIVE');
        assert.equal(parsedOut.mustChangePassword, true);
        assert.equal(parsedOut.mfaReset, true);
        assert(parsedOut.sessionsRevoked >= 1, 'Prior admin session must be revoked');

        // Prior session tokens (both original and pre-recovery) are now invalid (401)
        const oldMe = await h.request('/api/auth/me', { token: adminToken });
        assert.equal(oldMe.status, 401, 'Old admin session token must be revoked after recovery');
        const preRecMe = await h.request('/api/auth/me', { token: preRecoveryToken });
        assert.equal(preRecMe.status, 401, 'Pre-recovery active session must be revoked by recovery CLI');

        // Admin can now log in with recovered password and sees mustChangePassword=true
        const recoveredLogin = await h.request('/api/auth/login', {
          method: 'POST',
          body: { identifier: 'ADMIN-001', password: STRONG_RECOVERED_PW },
        });
        assert.equal(recoveredLogin.status, 200);
        assert.equal(recoveredLogin.data.user.mustChangePassword, true);

        // Audit events recorded without leaking password
        const authEvents = await h.db.getAuthEvents(50);
        const recAuthEv = authEvents.find((e) => e.eventType === 'ADMIN_RECOVERY' && e.targetUserId === 'ADMIN-001');
        assert(recAuthEv, 'ADMIN_RECOVERY authentication event must be recorded');
        assert(!recAuthEv.summary.includes(STRONG_RECOVERED_PW), 'Auth audit must never contain password');

        const auditEvents = await h.db.getAuditEvents(50);
        const recAuditEv = auditEvents.find((e) => e.action === 'LOCAL_ADMIN_RECOVERY' && e.entityId === 'ADMIN-001');
        assert(recAuditEv, 'LOCAL_ADMIN_RECOVERY audit event must be recorded');
      } finally {
        await h.close();
      }
    }
  )
);

// ============================================================================
// 3. SEQUENCE 5: PASSWORD RESET ENUMERATION PREVENTION & DEVELOPMENT-ONLY LABEL
// ============================================================================
test(
  'Sequence 5: Password reset prevents account enumeration and explicitly labels local delivery as DEVELOPMENT ONLY',
  withEnv(
    {
      LOS_BOOTSTRAP_SECRET: VALID_BOOTSTRAP_SECRET,
      LOS_TOTP_ENCRYPTION_KEY: VALID_TOTP_KEY_HEX,
    },
    async () => {
      const h = await createHarness();
      try {
        const adminToken = await bootstrapAdmin(h);

        // Initiate reset for active user -> check DEVELOPMENT ONLY label
        const initRes = await h.request('/api/iam/users/USR-SALES-01/password-reset', {
          method: 'POST',
          token: adminToken,
          body: { reauthPassword: STRONG_ADMIN_PW },
        });
        assert.equal(initRes.status, 200);
        assert.equal(initRes.data.deliveryChannel, 'LOCAL_DEV_ONLY');
        assert(
          String(initRes.data.localOnlyNotice || '').includes('DEVELOPMENT ONLY'),
          'Local reset notice must include explicit DEVELOPMENT ONLY label'
        );

        // Suspend USR-DSA-01 for enumeration comparison
        const suspRes = await h.request('/api/iam/users/USR-DSA-01', {
          method: 'PATCH',
          token: adminToken,
          body: { status: 'SUSPENDED' },
        });
        assert.equal(suspRes.status, 200);

        // Compare complete-password-reset error responses for (1) non-existent user, (2) suspended user, (3) active user with wrong token
        const rUnknown = await h.request('/api/auth/complete-password-reset', {
          method: 'POST',
          body: { identifier: 'NO-SUCH-USER-999', resetToken: 'invalid-tok-1234', newPassword: STRONG_ROLE_PW },
        });
        const rSuspended = await h.request('/api/auth/complete-password-reset', {
          method: 'POST',
          body: { identifier: 'USR-DSA-01', resetToken: 'invalid-tok-1234', newPassword: STRONG_ROLE_PW },
        });
        const rBadToken = await h.request('/api/auth/complete-password-reset', {
          method: 'POST',
          body: { identifier: 'USR-SALES-01', resetToken: 'invalid-tok-1234', newPassword: STRONG_ROLE_PW },
        });

        assert.equal(rUnknown.status, 400);
        assert.equal(rSuspended.status, 400);
        assert.equal(rBadToken.status, 400);
        assert.equal(rUnknown.data.error, rSuspended.data.error, 'Error for unknown and suspended users must be identical');
        assert.equal(rUnknown.data.error, rBadToken.data.error, 'Error for unknown user and bad token must be identical');
      } finally {
        await h.close();
      }
    }
  )
);

// ============================================================================
// 4. SEQUENCE 6: ALL-13-ROLES DIRECT API RBAC MATRIX (POSITIVE & NEGATIVE)
// ============================================================================
test(
  'Sequence 6: Direct API server-side RBAC enforcement verified across all 13 LoanFAC roles',
  withEnv(
    {
      LOS_BOOTSTRAP_SECRET: VALID_BOOTSTRAP_SECRET,
      LOS_TOTP_ENCRYPTION_KEY: VALID_TOTP_KEY_HEX,
    },
    async () => {
      const h = await createHarness();
      try {
        const adminToken = await bootstrapAdmin(h);

        // Map of all 13 LoanFAC roles to their user IDs
        const roleUserMap: Record<UserRole, string> = {
          SYSTEM_ADMIN: 'ADMIN-001',
          BRANCH_MANAGER: 'USR-BM-01',
          SALES_EXECUTIVE: 'USR-SALES-01',
          DSA_CONNECTOR: 'USR-DSA-01',
          OPERATIONS_EXECUTIVE: 'USR-OPS-01',
          OPERATIONS_MANAGER: 'USR-OPSMGR-01',
          CREDIT_MANAGER: 'USR-CRED-01',
          LEGAL_EXECUTIVE: 'USR-LEG-01',
          TECHNICAL_EXECUTIVE: 'USR-TECH-01',
          REGIONAL_MANAGER: 'USR-REG-01',
          DISBURSEMENT_EXECUTIVE: 'USR-DISB-01',
          FINANCE_MANAGER: 'USR-FIN-01',
          AUDITOR: 'USR-AUD-01',
        };

        const tokens: Record<UserRole, string> = {
          SYSTEM_ADMIN: adminToken,
        } as Record<UserRole, string>;

        for (const [role, userId] of Object.entries(roleUserMap) as Array<[UserRole, string]>) {
          if (role === 'SYSTEM_ADMIN') continue;
          tokens[role] = await provisionSeedRoleLogin(h, userId);
        }

        // Endpoint 1: GET /api/iam/security-settings -> ONLY SYSTEM_ADMIN and AUDITOR
        for (const role of Object.keys(roleUserMap) as UserRole[]) {
          const res = await h.request('/api/iam/security-settings', { token: tokens[role] });
          if (role === 'SYSTEM_ADMIN' || role === 'AUDITOR') {
            assert.equal(res.status, 200, `${role} should be allowed to view security settings`);
          } else {
            assert.equal(res.status, 403, `${role} must receive 403 on /api/iam/security-settings`);
          }
        }

        // Endpoint 2: GET /api/iam/auth-events -> ONLY SYSTEM_ADMIN and AUDITOR
        for (const role of Object.keys(roleUserMap) as UserRole[]) {
          const res = await h.request('/api/iam/auth-events', { token: tokens[role] });
          if (role === 'SYSTEM_ADMIN' || role === 'AUDITOR') {
            assert.equal(res.status, 200, `${role} should be allowed to view auth events`);
          } else {
            assert.equal(res.status, 403, `${role} must receive 403 on /api/iam/auth-events`);
          }
        }

        // Endpoint 3: POST /api/iam/users (privilege escalation prevention) -> ONLY SYSTEM_ADMIN
        for (const role of Object.keys(roleUserMap) as UserRole[]) {
          if (role === 'SYSTEM_ADMIN') continue;
          const res = await h.request('/api/iam/users', {
            method: 'POST',
            token: tokens[role],
            body: {
              id: `ESC-${role}`,
              name: 'Escalation Attempt',
              email: `esc.${role.toLowerCase()}@loanfac.local`,
              role: 'SYSTEM_ADMIN',
              branch: 'Mumbai West',
              region: 'West',
              initialPassword: STRONG_ROLE_PW,
            },
          });
          assert.equal(res.status, 403, `${role} must be blocked (403) from creating users/admins`);
        }

        // Endpoint 4: GET /api/admin/backup -> ONLY SYSTEM_ADMIN
        for (const role of Object.keys(roleUserMap) as UserRole[]) {
          const res = await h.request('/api/admin/backup', { token: tokens[role] });
          if (role === 'SYSTEM_ADMIN') {
            assert.equal(res.status, 200, 'SYSTEM_ADMIN should be allowed to export logical backup');
          } else {
            assert.equal(res.status, 403, `${role} must receive 403 on /api/admin/backup`);
          }
        }

        // Endpoint 5: PATCH /api/applications/LF-LAP-2026-0001/legal -> ONLY LEGAL_EXECUTIVE & OPERATIONS_MANAGER
        for (const role of Object.keys(roleUserMap) as UserRole[]) {
          const res = await h.request('/api/applications/LF-LAP-2026-0001/legal', {
            method: 'PATCH',
            token: tokens[role],
            body: {
              status: 'CLEARED',
              titleSearchClear: true,
              encumbranceChecked: true,
              chainOfTitleYears: 30,
              opinionSummary: 'Verified clear title.',
            },
          });
          if (role === 'LEGAL_EXECUTIVE' || role === 'OPERATIONS_MANAGER') {
            assert.equal(res.status, 200, `${role} should be allowed to update Legal Assessment`);
          } else {
            assert.equal(res.status, 403, `${role} must receive 403 on Legal Assessment`);
          }
        }

        // Endpoint 6: PATCH /api/applications/LF-LAP-2026-0001/technical -> ONLY TECHNICAL_EXECUTIVE & OPERATIONS_MANAGER
        for (const role of Object.keys(roleUserMap) as UserRole[]) {
          const res = await h.request('/api/applications/LF-LAP-2026-0001/technical', {
            method: 'PATCH',
            token: tokens[role],
            body: {
              status: 'CLEARED',
              inspectionDate: '2026-12-10',
              sitePhotographsCount: 12,
              assessedFairMarketValue: 25500000,
              distressSaleValue: 21000000,
              constructionProgressPct: 100,
              valuationRemarks: 'Verified valuation.',
            },
          });
          if (role === 'TECHNICAL_EXECUTIVE' || role === 'OPERATIONS_MANAGER') {
            assert.equal(res.status, 200, `${role} should be allowed to update Technical Assessment`);
          } else {
            assert.equal(res.status, 403, `${role} must receive 403 on Technical Assessment`);
          }
        }

        // Endpoint 7: POST /api/applications/LF-LAP-2026-0001/credit-decision (Segregation of Duties & Role Gate)
        for (const role of ['SYSTEM_ADMIN', 'SALES_EXECUTIVE', 'DSA_CONNECTOR', 'OPERATIONS_EXECUTIVE', 'LEGAL_EXECUTIVE', 'TECHNICAL_EXECUTIVE', 'DISBURSEMENT_EXECUTIVE', 'AUDITOR'] as UserRole[]) {
          const res = await h.request('/api/applications/LF-LAP-2026-0001/credit-decision', {
            method: 'POST',
            token: tokens[role],
            body: { decision: 'APPROVED', reason: 'Unauthorized credit approval test' },
          });
          assert.equal(res.status, 403, `${role} must be denied credit decision authority (403)`);
        }

        // Endpoint 8: GET /api/reports/export -> DSA_CONNECTOR blocked (403); management/ops/auditor allowed (200)
        const dsaExport = await h.request('/api/reports/export', { token: tokens.DSA_CONNECTOR });
        assert.equal(dsaExport.status, 403, 'DSA_CONNECTOR must be blocked from MIS CSV export');
        const audExport = await h.request('/api/reports/export', { token: tokens.AUDITOR });
        assert.equal(audExport.status, 200, 'AUDITOR must be allowed read-only MIS CSV export');
      } finally {
        await h.close();
      }
    }
  )
);

// ============================================================================
// 5. SEQUENCE 8: FULL 11-MODULE LOANFAC BUSINESS REGRESSION
// ============================================================================
test(
  'Sequence 8: Full 11-module LoanFAC business regression (Dashboard, Lead, Application, Parties, Docs/Malware, Credit/Deviation, Legal, Technical, Sanction, Disbursement, MIS)',
  withEnv(
    {
      LOS_BOOTSTRAP_SECRET: VALID_BOOTSTRAP_SECRET,
      LOS_TOTP_ENCRYPTION_KEY: VALID_TOTP_KEY_HEX,
    },
    async () => {
      const h = await createHarness();
      try {
        await bootstrapAdmin(h);

        // Authenticate operational personas
        const salesTok = await provisionSeedRoleLogin(h, 'USR-SALES-01');
        const dsaTok = await provisionSeedRoleLogin(h, 'USR-DSA-01');
        const bmTok = await provisionSeedRoleLogin(h, 'USR-BM-01');
        const opsTok = await provisionSeedRoleLogin(h, 'USR-OPS-01');
        const creditTok = await provisionSeedRoleLogin(h, 'USR-CRED-01');
        const legalTok = await provisionSeedRoleLogin(h, 'USR-LEG-01');
        const techTok = await provisionSeedRoleLogin(h, 'USR-TECH-01');
        const regTok = await provisionSeedRoleLogin(h, 'USR-REG-01');
        const disbTok = await provisionSeedRoleLogin(h, 'USR-DISB-01');
        const finTok = await provisionSeedRoleLogin(h, 'USR-FIN-01');
        const audTok = await provisionSeedRoleLogin(h, 'USR-AUD-01');

        // -------------------------------------------------------------------
        // MODULE 1: Dashboard
        // -------------------------------------------------------------------
        const dashRes = await h.request('/api/dashboard', { token: regTok });
        assert.equal(dashRes.status, 200);
        assert(dashRes.data.kpis.totalApplications >= 3, 'Dashboard should summarize seeded applications');

        // -------------------------------------------------------------------
        // MODULE 2: Lead Management (Create, Duplicate Flag, Reassign, Convert)
        // -------------------------------------------------------------------
        const createLeadRes = await h.request('/api/leads', {
          method: 'POST',
          token: salesTok,
          body: {
            customerName: 'Synthetic Regression Applicant',
            mobile: '9876501234',
            email: 'synth.reg@example.in',
            pan: 'ABCDS1234F',
            product: 'LOAN_AGAINST_PROPERTY',
            requestedAmount: 5000000,
            city: 'Mumbai',
            sourcingChannel: 'Direct',
            sourcingPartnerName: 'Direct Branch',
            sourcingPartnerCode: 'DIR-REG-01',
          },
        });
        assert.equal(createLeadRes.status, 201);
        const leadId = createLeadRes.data.lead.id as string;
        assert.equal(createLeadRes.data.lead.duplicateFlag, false);

        // Duplicate lead detection
        const dupLeadRes = await h.request('/api/leads', {
          method: 'POST',
          token: salesTok,
          body: {
            customerName: 'Synthetic Duplicate Applicant',
            mobile: '9876501234',
            email: 'synth.dup@example.in',
            pan: 'ABCDS1234F',
            product: 'LOAN_AGAINST_PROPERTY',
            requestedAmount: 5000000,
            city: 'Mumbai',
            sourcingChannel: 'Direct',
          },
        });
        assert.equal(dupLeadRes.status, 201);
        assert.equal(dupLeadRes.data.lead.duplicateFlag, true, 'Duplicate mobile/PAN must flag duplicateFlag=true');

        // Reassign lead (Sales blocked 403, Branch Manager succeeds 200)
        const salesReassign = await h.request(`/api/leads/${leadId}/reassign`, {
          method: 'PATCH',
          token: salesTok,
          body: { targetUserId: 'USR-SALES-01', reason: 'Unauthorized self-reassign' },
        });
        assert.equal(salesReassign.status, 403);
        const bmReassign = await h.request(`/api/leads/${leadId}/reassign`, {
          method: 'PATCH',
          token: bmTok,
          body: { targetUserId: 'USR-SALES-01', reason: 'Territory balancing verified by BM' },
        });
        assert.equal(bmReassign.status, 200);
        assert(bmReassign.data.lead.ownershipHistory.length >= 1);

        // Convert lead to LAP Loan Application
        const convertRes = await h.request(`/api/leads/${leadId}/convert`, {
          method: 'POST',
          token: salesTok,
        });
        assert.equal(convertRes.status, 201);
        const appId = convertRes.data.application.id as string;
        assert.equal(convertRes.data.application.leadId, leadId);
        assert.equal(convertRes.data.application.product, 'LOAN_AGAINST_PROPERTY');

        // -------------------------------------------------------------------
        // MODULE 3 & 4: Loan Application Capture & Applicant/Co-applicant Management
        // -------------------------------------------------------------------
        const appGet = await h.request(`/api/applications/${appId}`, { token: salesTok });
        assert.equal(appGet.status, 200);
        const appRecord = appGet.data.application;
        const primaryApplicant = {
          ...appRecord.parties[0],
          dob: '1984-05-10',
          age: 42,
          businessVintageMonths: 72,
          declaredMonthlyIncome: 380000,
          assessedMonthlyIncome: 380000,
          declaredOtherIncome: 20000,
          assessedOtherIncome: 20000,
        };
        const coApplicant = {
          ...primaryApplicant,
          id: 'PTY-CO-REG-01',
          partyType: 'CO_APPLICANT',
          relationshipToApplicant: 'Spouse',
          fullName: 'Synthetic Co-Applicant',
          mobile: '9876509999',
          email: 'coapp.synth@example.in',
          pan: 'XYZPS9999K',
          declaredMonthlyIncome: 120000,
          assessedMonthlyIncome: 120000,
        };
        const updatedProperties = appRecord.properties.map((p: any) => ({
          ...p,
          address: '101, Synthetic Residency, Andheri West',
          declaredMarketValue: 12000000,
        }));

        const saveAppRes = await h.request(`/api/applications/${appId}`, {
          method: 'PUT',
          token: salesTok,
          body: {
            application: {
              ...appRecord,
              parties: [primaryApplicant, coApplicant],
              properties: updatedProperties,
              consent: {
                ...appRecord.consent,
                informationDeclarationAccepted: true,
                bureauConsentAccepted: true,
                kycConsentAccepted: true,
              },
            },
            amendmentReason: 'Captured full applicant, co-applicant, and collateral details',
          },
        });
        assert.equal(saveAppRes.status, 200, `PUT /api/applications failed: ${JSON.stringify(saveAppRes.data)}`);
        assert.equal(saveAppRes.data.application.parties.length, 2, 'Applicant + Co-applicant must persist');
        assert(saveAppRes.data.application.version >= 2, 'Application version must increment on update');

        // -------------------------------------------------------------------
        // MODULE 5: Document Management, Malware Quarantine & Access Control
        // -------------------------------------------------------------------
        const firstDocId = saveAppRes.data.application.documents[0].id as string;

        // Unsafe file quarantined (400)
        const malwareRes = await h.request(`/api/applications/${appId}/documents/${firstDocId}/upload`, {
          method: 'POST',
          token: salesTok,
          body: { fileName: 'eicar_malware.exe', mimeType: 'application/octet-stream', fileSizeBytes: 1024 },
        });
        assert.equal(malwareRes.status, 400);

        // Unauthorized DSA user cannot upload/access another user's Direct application (404)
        const dsaDocAttempt = await h.request(`/api/applications/${appId}/documents/${firstDocId}/upload`, {
          method: 'POST',
          token: dsaTok,
          body: { fileName: 'unauth.pdf', mimeType: 'application/pdf', fileSizeBytes: 2048 },
        });
        assert.equal(dsaDocAttempt.status, 404, 'Out-of-scope DSA user must be denied document upload');

        // Clean PDF upload succeeds (200)
        const uploadRes = await h.request(`/api/applications/${appId}/documents/${firstDocId}/upload`, {
          method: 'POST',
          token: salesTok,
          body: { fileName: 'synth_pan_card.pdf', mimeType: 'application/pdf', fileSizeBytes: 42000 },
        });
        assert.equal(uploadRes.status, 200);
        assert.equal(uploadRes.data.application.documents[0].versions.length, 1);

        // Document verification: Sales & Auditor blocked (403); Operations Executive succeeds (200)
        const salesVerify = await h.request(`/api/applications/${appId}/documents/${firstDocId}/verify`, {
          method: 'PATCH',
          token: salesTok,
          body: { status: 'VERIFIED', remarks: 'Sales cannot verify' },
        });
        assert.equal(salesVerify.status, 403);
        const audVerify = await h.request(`/api/applications/${appId}/documents/${firstDocId}/verify`, {
          method: 'PATCH',
          token: audTok,
          body: { status: 'VERIFIED', remarks: 'Auditor is read-only' },
        });
        assert.equal(audVerify.status, 403);
        const opsVerify = await h.request(`/api/applications/${appId}/documents/${firstDocId}/verify`, {
          method: 'PATCH',
          token: opsTok,
          body: { status: 'VERIFIED', remarks: 'Verified synthetic KYC document.' },
        });
        assert.equal(opsVerify.status, 200);
        assert.equal(opsVerify.data.application.documents[0].status, 'VERIFIED');

        // -------------------------------------------------------------------
        // MODULE 6: Credit Assessment, Simulated Integrations & Deviation Approval
        // -------------------------------------------------------------------
        const bureauCheck = await h.request(`/api/applications/${appId}/integrations`, {
          method: 'POST',
          token: creditTok,
          body: { providerCategory: 'CREDIT_BUREAU', idempotencyKey: `IDEM-REG-${appId}` },
        });
        assert.equal(bureauCheck.status, 200);
        assert(
          /SIMULATED|MOCK/i.test(bureauCheck.data.check.summary),
          'External integration response must be visibly labelled SIMULATED/MOCK'
        );

        // Deviation approval gate on seeded FOIR deviation case LF-BL-2026-0002
        const blBeforeApprove = await h.request('/api/applications/LF-BL-2026-0002/credit-decision', {
          method: 'POST',
          token: regTok,
          body: { decision: 'APPROVED', reason: 'Should be blocked until FOIR deviation approved' },
        });
        assert.equal(blBeforeApprove.status, 403, 'Sanction/approval must remain locked while policy deviation is unapproved');

        // Wrong role (REGIONAL_MANAGER) cannot approve a deviation delegated to CREDIT_MANAGER by active policy_rules
        const blWrongRoleDev = await h.request('/api/applications/LF-BL-2026-0002/deviation-approval', {
          method: 'POST',
          token: regTok,
          body: { mitigant: 'Unauthorized role attempting deviation approval.' },
        });
        assert.equal(blWrongRoleDev.status, 403);

        // Configured deviation_approval_role (CREDIT_MANAGER) logs mitigant and unlocks sanction
        const blDevApprove = await h.request('/api/applications/LF-BL-2026-0002/deviation-approval', {
          method: 'POST',
          token: creditTok,
          body: { mitigant: 'Strong recurring GST inflows and 12-month liquid FD collateral cover.' },
        });
        assert.equal(blDevApprove.status, 200);
        assert.equal(blDevApprove.data.eligibility.sanctionLockedByDeviation, false);

        // -------------------------------------------------------------------
        // MODULE 7 & 8: Independent Legal & Technical Assessments
        // -------------------------------------------------------------------
        const legalRes = await h.request(`/api/applications/${appId}/legal`, {
          method: 'PATCH',
          token: legalTok,
          body: {
            status: 'CLEARED',
            titleSearchClear: true,
            encumbranceChecked: true,
            chainOfTitleYears: 25,
            opinionSummary: 'Clear synthetic freehold title verified.',
          },
        });
        assert.equal(legalRes.status, 200);
        assert.equal(legalRes.data.application.legalAssessment.status, 'CLEARED');

        const techRes = await h.request(`/api/applications/${appId}/technical`, {
          method: 'PATCH',
          token: techTok,
          body: {
            status: 'CLEARED',
            inspectionDate: '2026-12-12',
            sitePhotographsCount: 10,
            assessedFairMarketValue: 12000000,
            distressSaleValue: 9500000,
            constructionProgressPct: 100,
            valuationRemarks: 'Synthetic FMV verified at ₹1.20 Cr (LTV 41.7% within 65% cap).',
          },
        });
        assert.equal(techRes.status, 200);
        assert.equal(techRes.data.application.technicalAssessment.status, 'CLEARED');

        // Credit approval on new LAP application (after Legal + Technical CLEARED)
        const creditApproveRes = await h.request(`/api/applications/${appId}/credit-decision`, {
          method: 'POST',
          token: regTok,
          body: {
            decision: 'APPROVED',
            reason: 'Within all policy thresholds with independent Legal & Technical clearances.',
          },
        });
        assert.equal(creditApproveRes.status, 200);
        assert.equal(creditApproveRes.data.application.status, 'APPROVED');

        // -------------------------------------------------------------------
        // MODULE 9: Sanction & Conditions Precedent
        // -------------------------------------------------------------------
        const sanctionRes = await h.request(`/api/applications/${appId}/sanction`, {
          method: 'POST',
          token: creditTok,
          body: { sanctionedAmount: 5000000, interestRatePct: 9.75, tenureMonths: 144 },
        });
        assert.equal(sanctionRes.status, 200);
        assert.equal(sanctionRes.data.application.status, 'SANCTIONED');
        const conditions = sanctionRes.data.application.sanction.conditions as Array<{ id: string; type: string }>;
        assert(conditions.length >= 2);

        // -------------------------------------------------------------------
        // MODULE 10: Disbursement (Blocked when CP open, succeeds when CP completed + Finance release)
        // -------------------------------------------------------------------
        const blockedDisb = await h.request(`/api/applications/${appId}/disbursements`, {
          method: 'POST',
          token: disbTok,
          body: {
            amount: 2500000,
            beneficiaryName: 'Synthetic Beneficiary',
            beneficiaryBank: 'HDFC Bank',
            beneficiaryAccountNumber: '50100012345678',
            ifscCode: 'HDFC0000123',
            paymentMode: 'RTGS',
          },
        });
        assert.equal(blockedDisb.status, 400, 'Disbursement must be blocked while Conditions Precedent are OPEN');

        // Complete all PRECEDENT conditions
        for (const cond of conditions.filter((c) => c.type === 'PRECEDENT')) {
          const condRes = await h.request(`/api/applications/${appId}/sanction/conditions/${cond.id}`, {
            method: 'PATCH',
            token: opsTok,
            body: { status: 'COMPLETED' },
          });
          assert.equal(condRes.status, 200);
        }

        // Disbursement tranche creation succeeds (201)
        const createDisb = await h.request(`/api/applications/${appId}/disbursements`, {
          method: 'POST',
          token: disbTok,
          body: {
            amount: 2500000,
            beneficiaryName: 'Synthetic Beneficiary',
            beneficiaryBank: 'HDFC Bank',
            beneficiaryAccountNumber: '50100012345678',
            ifscCode: 'HDFC0000123',
            paymentMode: 'RTGS',
          },
        });
        assert.equal(createDisb.status, 201);
        const trancheId = createDisb.data.application.disbursements[0].id as string;

        // Finance Manager releases disbursement (maker-checker)
        const approveDisb = await h.request(`/api/applications/${appId}/disbursements/${trancheId}/approve`, {
          method: 'PATCH',
          token: finTok,
          body: { action: 'APPROVE', remarks: 'Bank account & RTGS mandate verified.' },
        });
        assert.equal(approveDisb.status, 200);
        assert.equal(approveDisb.data.application.status, 'PARTIALLY_DISBURSED');

        // -------------------------------------------------------------------
        // MODULE 11: MIS & Reporting
        // -------------------------------------------------------------------
        const misRes = await h.request('/api/reports/export', { token: regTok });
        assert.equal(misRes.status, 200);
        assert(typeof misRes.data === 'string' && misRes.data.includes(appId), 'MIS CSV export must include new application');
      } finally {
        await h.close();
      }
    }
  )
);

after(async () => {
  await defaultDb.close();
});
