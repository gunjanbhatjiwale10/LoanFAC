import test, { after } from 'node:test';
import assert from 'node:assert/strict';
import http from 'node:http';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import crypto from 'node:crypto';
import tls from 'node:tls';
import { execFileSync } from 'node:child_process';
import { DatabaseSync } from 'node:sqlite';

import { createApp } from '../server.ts';
import {
  createLoanFacDatabase,
  db as defaultDb,
  LoanFacDatabase,
  PostgresTlsConfigError,
  resolvePostgresSslConfig,
  toPostgresPlaceholders,
  type SqlDriver,
  type SqlExecutor,
} from '../server/db.ts';
import {
  constantTimeSecretEqual,
  decryptTotpSecret,
  encryptTotpSecret,
  HASH_ALGORITHM,
  hashPassword,
  sha256Hex,
  TOTP_CIPHER_PREFIX,
  TotpEncryptionConfigError,
  validateBootstrapSecretConfig,
  verifyPassword,
} from '../server/crypto.ts';
import { generateTotpCode, generateTotpSecret } from '../server/totp.ts';

const VALID_BOOTSTRAP_SECRET = 'synth-bootstrap-secret-9f8e7d6c5b4a3210';
const VALID_TOTP_KEY_HEX = crypto.randomBytes(32).toString('hex');
const STRONG_ADMIN_PW = 'Admin#Synth2026!';
const STRONG_USER_PW = 'Credit#Synth2026!';
const STRONG_NEW_PW = 'Rotated#Synth2026!';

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
    path.join(os.tmpdir(), `loanfac-m2-test-${Date.now()}-${crypto.randomBytes(4).toString('hex')}.sqlite`);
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

async function bootstrapAdmin(harness: TestHarness, overrides: Record<string, unknown> = {}) {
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
      ...overrides,
    },
  });
  return res;
}

// ============================================================================
// 1. FIRST-ADMIN BOOTSTRAP: FAILURE, SUCCESS, PERMANENT DISABLE & AUDIT
// ============================================================================
test(
  'Workstream 1: First-admin bootstrap enforces mandatory LOS_BOOTSTRAP_SECRET, constant-time check, permanent disable, and audit logging',
  withEnv(
    {
      LOS_BOOTSTRAP_SECRET: undefined,
      LOS_TOTP_ENCRYPTION_KEY: VALID_TOTP_KEY_HEX,
      LOS_RELEASE_BUILD: undefined,
    },
    async () => {
      const h = await createHarness();
      try {
        // Missing secret -> config reports unconfigured & POST returns 503
        const cfgMissing = await h.request('/api/auth/config');
        assert.equal(cfgMissing.status, 200);
        assert.equal(cfgMissing.data.bootstrapped, false);
        assert.equal(cfgMissing.data.bootstrapSecretRequired, true);
        assert.equal(cfgMissing.data.bootstrapSecretConfigured, false);

        const missingRes = await bootstrapAdmin(h);
        assert.equal(missingRes.status, 503);

        // Short secret -> rejected
        process.env.LOS_BOOTSTRAP_SECRET = 'too-short';
        const shortCheck = validateBootstrapSecretConfig();
        assert.equal(shortCheck.configured, false);
        const shortRes = await bootstrapAdmin(h, { bootstrapSecret: 'too-short' });
        assert.equal(shortRes.status, 503);

        // Placeholder secret -> rejected
        process.env.LOS_BOOTSTRAP_SECRET = 'CHANGE_ME_GENERATE_A_STRONG_BOOTSTRAP_SECRET_MIN_32_CHARS';
        const placeholderRes = await bootstrapAdmin(h, {
          bootstrapSecret: 'CHANGE_ME_GENERATE_A_STRONG_BOOTSTRAP_SECRET_MIN_32_CHARS',
        });
        assert.equal(placeholderRes.status, 503);

        // Valid configured secret, wrong supplied secret -> 403
        process.env.LOS_BOOTSTRAP_SECRET = VALID_BOOTSTRAP_SECRET;
        assert.equal(constantTimeSecretEqual(VALID_BOOTSTRAP_SECRET, VALID_BOOTSTRAP_SECRET), true);
        assert.equal(constantTimeSecretEqual(VALID_BOOTSTRAP_SECRET, 'wrong-secret-value-0000'), false);

        const wrongRes = await bootstrapAdmin(h, { bootstrapSecret: 'wrong-secret-candidate-123456' });
        assert.equal(wrongRes.status, 403);

        // Weak password -> 400
        const weakPwRes = await bootstrapAdmin(h, { password: 'password' });
        assert.equal(weakPwRes.status, 400);

        // Valid bootstrap -> 201
        const okRes = await bootstrapAdmin(h);
        assert.equal(okRes.status, 201);
        assert.equal(okRes.data.user.role, 'SYSTEM_ADMIN');
        assert.ok(okRes.data.token);

        // Subsequent bootstrap -> permanently disabled (410)
        const replayRes = await bootstrapAdmin(h, {
          userId: 'ADMIN-002',
          email: 'admin2.synth@loanfac.local',
        });
        assert.equal(replayRes.status, 410);

        // Config now reports bootstrapped: true
        const cfgDone = await h.request('/api/auth/config');
        assert.equal(cfgDone.data.bootstrapped, true);

        // Reset synthetic data cannot re-enable bootstrap
        const resetRes = await h.request('/api/admin/reset-synthetic', {
          method: 'POST',
          token: okRes.data.token,
          body: { reauthPassword: STRONG_ADMIN_PW },
        });
        assert.equal(resetRes.status, 200);
        const cfgAfterReset = await h.request('/api/auth/config');
        assert.equal(cfgAfterReset.data.bootstrapped, true);

        // Verify both rejected and succeeded bootstrap attempts appear in audit & auth events without leaking secret
        const authEvRes = await h.request('/api/iam/auth-events', { token: okRes.data.token });
        assert.equal(authEvRes.status, 200);
        const events = authEvRes.data.events as Array<{ eventType: string; outcome: string; summary: string }>;
        assert.ok(events.some((e) => e.eventType === 'BOOTSTRAP_REJECTED' && e.outcome === 'BLOCKED'));
        assert.ok(events.some((e) => e.eventType === 'BOOTSTRAP_REJECTED' && e.outcome === 'FAILURE'));
        assert.ok(events.some((e) => e.eventType === 'BOOTSTRAP_COMPLETED' && e.outcome === 'SUCCESS'));

        const serializedEvents = JSON.stringify(events);
        assert.equal(serializedEvents.includes(VALID_BOOTSTRAP_SECRET), false);
        assert.equal(serializedEvents.includes('wrong-secret-candidate-123456'), false);

        const audits = await h.db.getAuditEvents();
        assert.ok(audits.some((a) => a.action === 'BOOTSTRAP_REJECTED'));
        assert.ok(audits.some((a) => a.action === 'FIRST_ADMIN_BOOTSTRAPPED'));
        assert.equal(JSON.stringify(audits).includes(VALID_BOOTSTRAP_SECRET), false);
      } finally {
        await h.close();
      }
    }
  )
);

// ============================================================================
// 2. CONCURRENT BOOTSTRAP ATTEMPTS
// ============================================================================
test(
  'Workstream 1: Concurrent first-admin bootstrap attempts allow exactly one administrator atomically',
  withEnv(
    {
      LOS_BOOTSTRAP_SECRET: VALID_BOOTSTRAP_SECRET,
      LOS_TOTP_ENCRYPTION_KEY: VALID_TOTP_KEY_HEX,
    },
    async () => {
      const h = await createHarness();
      try {
        const attempts = Array.from({ length: 8 }, (_, idx) =>
          bootstrapAdmin(h, {
            userId: `ADMIN-RACE-0${idx + 1}`,
            employeeId: `EMP-RACE-0${idx + 1}`,
            email: `race${idx + 1}@loanfac.local`,
          })
        );
        const results = await Promise.all(attempts);
        const created = results.filter((r) => r.status === 201);
        const rejected = results.filter((r) => r.status === 410);

        assert.equal(created.length, 1, 'Exactly one concurrent bootstrap must succeed');
        assert.equal(rejected.length, 7, 'All other 7 concurrent bootstrap calls must receive 410 Gone');

        const activeAdmins = await h.db.countActiveSystemAdmins();
        assert.equal(activeAdmins, 1);
      } finally {
        await h.close();
      }
    }
  )
);

// ============================================================================
// 3. PASSWORD HASHING, VERIFICATION & CREDENTIAL NON-EXPOSURE
// ============================================================================
test(
  'Workstream 2: Salted scrypt password hashing works and credentials are never exposed in APIs or backups',
  withEnv(
    {
      LOS_BOOTSTRAP_SECRET: VALID_BOOTSTRAP_SECRET,
      LOS_TOTP_ENCRYPTION_KEY: VALID_TOTP_KEY_HEX,
    },
    async () => {
      const h1 = hashPassword(STRONG_ADMIN_PW);
      const h2 = hashPassword(STRONG_ADMIN_PW);
      assert.equal(HASH_ALGORITHM, 'scrypt-n16384-r8-p1');
      assert.notEqual(h1.saltHex, h2.saltHex, 'Per-user random salts must differ');
      assert.notEqual(h1.hashHex, h2.hashHex);
      assert.equal(verifyPassword(STRONG_ADMIN_PW, h1.saltHex, h1.hashHex), true);
      assert.equal(verifyPassword('WrongPassword#99', h1.saltHex, h1.hashHex), false);
      assert.equal(verifyPassword(STRONG_ADMIN_PW, h1.saltHex, 'not-hex'), false);

      const h = await createHarness();
      try {
        const boot = await bootstrapAdmin(h);
        assert.equal(boot.status, 201);
        const token = boot.data.token as string;

        const [usersRes, meRes, govRes, backupRes] = await Promise.all([
          h.request('/api/iam/users', { token }),
          h.request('/api/auth/me', { token }),
          h.request('/api/governance', { token }),
          h.request('/api/admin/backup', { token }),
        ]);

        for (const payload of [usersRes.data, meRes.data, govRes.data, backupRes.data]) {
          const raw = JSON.stringify(payload);
          assert.equal(raw.includes('passwordHash'), false);
          assert.equal(raw.includes('saltHex'), false);
          assert.equal(raw.includes('totpSecret'), false);
          assert.equal(raw.includes(STRONG_ADMIN_PW), false);
        }

        // Verify stored DB record holds hash, never plaintext
        const cred = await h.db.getCredential('ADMIN-001');
        assert.ok(cred);
        assert.equal(cred.hashAlgorithm, HASH_ALGORITHM);
        assert.notEqual(cred.passwordHash, STRONG_ADMIN_PW);
        assert.equal(verifyPassword(STRONG_ADMIN_PW, cred.saltHex, cred.passwordHash), true);
      } finally {
        await h.close();
      }
    }
  )
);

// ============================================================================
// 4. TOTP ENCRYPTION AT REST & FAIL-CLOSED KEY HANDLING
// ============================================================================
test(
  'Workstream 2: TOTP secrets are encrypted at rest with AES-256-GCM and fail closed on missing/invalid/wrong keys',
  withEnv(
    {
      LOS_BOOTSTRAP_SECRET: VALID_BOOTSTRAP_SECRET,
      LOS_TOTP_ENCRYPTION_KEY: VALID_TOTP_KEY_HEX,
    },
    async () => {
      const secret = generateTotpSecret();
      const enc = encryptTotpSecret(secret, 'USR-TEST-01');
      assert.ok(enc.startsWith(TOTP_CIPHER_PREFIX));
      assert.equal(enc.includes(secret), false);
      assert.equal(decryptTotpSecret(enc, 'USR-TEST-01'), secret);

      // Cross-user AAD tampering must fail
      assert.throws(() => decryptTotpSecret(enc, 'USR-OTHER-99'));

      // Tampered auth tag must fail
      const parts = enc.slice(TOTP_CIPHER_PREFIX.length).split(':');
      assert.equal(parts.length, 3);
      const tamperedTag = parts[1].endsWith('aa') ? `${parts[1].slice(0, -2)}bb` : `${parts[1].slice(0, -2)}aa`;
      const tampered = `${TOTP_CIPHER_PREFIX}${parts[0]}:${tamperedTag}:${parts[2]}`;
      assert.throws(() => decryptTotpSecret(tampered, 'USR-TEST-01'));

      // Missing key fails closed
      const h = await createHarness();
      try {
        const boot = await bootstrapAdmin(h);
        const token = boot.data.token as string;

        delete process.env.LOS_TOTP_ENCRYPTION_KEY;
        assert.throws(() => encryptTotpSecret(secret, 'ADMIN-001'), TotpEncryptionConfigError);

        const failEnroll = await h.request('/api/auth/mfa/enroll', { method: 'POST', token });
        assert.equal(failEnroll.status, 503);

        const failPolicy = await h.request('/api/iam/security-settings', {
          method: 'PATCH',
          token,
          body: { mfaPolicy: 'PRIVILEGED_ROLES', reauthPassword: STRONG_ADMIN_PW },
        });
        assert.equal(failPolicy.status, 400);

        // Configure valid key -> enroll & verify TOTP
        process.env.LOS_TOTP_ENCRYPTION_KEY = VALID_TOTP_KEY_HEX;
        const enrollRes = await h.request('/api/auth/mfa/enroll', { method: 'POST', token });
        assert.equal(enrollRes.status, 200);
        const enrolledSecret = enrollRes.data.secret as string;

        // Inspect raw SQLite row directly to verify ciphertext at rest
        const rawDb = new DatabaseSync(h.sqlitePath);
        const row = rawDb.prepare('SELECT totp_secret FROM credentials WHERE user_id = ?').get('ADMIN-001') as {
          totp_secret: string;
        };
        rawDb.close();
        assert.ok(row.totp_secret.startsWith(TOTP_CIPHER_PREFIX));
        assert.equal(row.totp_secret.includes(enrolledSecret), false);

        const verifyRes = await h.request('/api/auth/mfa/verify-enroll', {
          method: 'POST',
          token,
          body: { totpCode: generateTotpCode(enrolledSecret) },
        });
        assert.equal(verifyRes.status, 200);

        // Swap to a different key -> login must fail closed with 503 and log MFA_DECRYPT_FAILED
        process.env.LOS_TOTP_ENCRYPTION_KEY = crypto.randomBytes(32).toString('hex');
        const badKeyLogin = await h.request('/api/auth/login', {
          method: 'POST',
          body: {
            identifier: 'ADMIN-001',
            password: STRONG_ADMIN_PW,
            totpCode: generateTotpCode(enrolledSecret),
          },
        });
        assert.equal(badKeyLogin.status, 503);

        const events = await h.db.getAuthEvents();
        assert.ok(events.some((e) => e.eventType === 'MFA_DECRYPT_FAILED' && e.outcome === 'BLOCKED'));
      } finally {
        await h.close();
      }
    }
  )
);

// ============================================================================
// 5. INVALID LOGIN, ACCOUNT LOCKOUT & SESSION REVOCATION ON LOCKOUT
// ============================================================================
test(
  'Workstream 4: Invalid logins trigger temporary lockout and revoke active sessions',
  withEnv(
    {
      LOS_BOOTSTRAP_SECRET: VALID_BOOTSTRAP_SECRET,
      LOS_TOTP_ENCRYPTION_KEY: VALID_TOTP_KEY_HEX,
    },
    async () => {
      const h = await createHarness();
      try {
        const boot = await bootstrapAdmin(h);
        const adminToken = boot.data.token as string;

        // Lower lockout threshold to 3 for fast deterministic test
        const secRes = await h.request('/api/iam/security-settings', {
          method: 'PATCH',
          token: adminToken,
          body: { maxFailedLoginAttempts: 3, lockoutDurationMinutes: 15, reauthPassword: STRONG_ADMIN_PW },
        });
        assert.equal(secRes.status, 200);

        const createRes = await h.request('/api/iam/users', {
          method: 'POST',
          token: adminToken,
          body: {
            id: 'USR-LOCK-01',
            name: 'Synthetic Lockout User',
            email: 'lock.synth@loanfac.local',
            role: 'CREDIT_MANAGER',
            branch: 'Mumbai West',
            region: 'West',
            initialPassword: STRONG_USER_PW,
            mustChangePassword: false,
          },
        });
        assert.equal(createRes.status, 201);

        // User signs in -> active session S1 works
        const loginOk = await h.request('/api/auth/login', {
          method: 'POST',
          body: { identifier: 'USR-LOCK-01', password: STRONG_USER_PW },
        });
        assert.equal(loginOk.status, 200);
        const userToken = loginOk.data.token as string;
        assert.equal((await h.request('/api/auth/me', { token: userToken })).status, 200);

        // 2 failed attempts -> 401; 3rd failed attempt -> 403 LOCKED
        for (let i = 1; i <= 2; i++) {
          const bad = await h.request('/api/auth/login', {
            method: 'POST',
            body: { identifier: 'USR-LOCK-01', password: 'Wrong#Password99' },
          });
          assert.equal(bad.status, 401);
        }
        const thirdBad = await h.request('/api/auth/login', {
          method: 'POST',
          body: { identifier: 'USR-LOCK-01', password: 'Wrong#Password99' },
        });
        assert.equal(thirdBad.status, 403);

        // Prior active session S1 must now be revoked
        const afterLockMe = await h.request('/api/auth/me', { token: userToken });
        assert.equal(afterLockMe.status, 401);

        // Even correct password is blocked while locked
        const correctWhileLocked = await h.request('/api/auth/login', {
          method: 'POST',
          body: { identifier: 'USR-LOCK-01', password: STRONG_USER_PW },
        });
        assert.equal(correctWhileLocked.status, 403);

        // Admin unlocks account -> login works again
        const unlockRes = await h.request('/api/iam/users/USR-LOCK-01', {
          method: 'PATCH',
          token: adminToken,
          body: { status: 'ACTIVE' },
        });
        assert.equal(unlockRes.status, 200);

        const loginAfterUnlock = await h.request('/api/auth/login', {
          method: 'POST',
          body: { identifier: 'USR-LOCK-01', password: STRONG_USER_PW },
        });
        assert.equal(loginAfterUnlock.status, 200);
      } finally {
        await h.close();
      }
    }
  )
);

// ============================================================================
// 6. PASSWORD RESET: RE-AUTH, HASH-ONLY, NO LOG LEAK, EXPIRY & REPLAY BLOCK
// ============================================================================
test(
  'Workstream 3: Password reset enforces admin re-auth, local-only label, zero log leaks, expiry, and atomic single-use',
  withEnv(
    {
      LOS_BOOTSTRAP_SECRET: VALID_BOOTSTRAP_SECRET,
      LOS_TOTP_ENCRYPTION_KEY: VALID_TOTP_KEY_HEX,
    },
    async () => {
      const h = await createHarness();
      try {
        const boot = await bootstrapAdmin(h);
        const adminToken = boot.data.token as string;

        await h.request('/api/iam/users', {
          method: 'POST',
          token: adminToken,
          body: {
            id: 'USR-RST-01',
            name: 'Synthetic Reset User',
            email: 'reset.synth@loanfac.local',
            role: 'OPERATIONS_EXECUTIVE',
            branch: 'Pune',
            region: 'West',
            initialPassword: STRONG_USER_PW,
            mustChangePassword: false,
          },
        });

        const userLogin = await h.request('/api/auth/login', {
          method: 'POST',
          body: { identifier: 'USR-RST-01', password: STRONG_USER_PW },
        });
        const userToken = userLogin.data.token as string;

        // Wrong re-auth password -> 401
        const badReauth = await h.request('/api/iam/users/USR-RST-01/password-reset', {
          method: 'POST',
          token: adminToken,
          body: { reauthPassword: 'Wrong#AdminPassword' },
        });
        assert.equal(badReauth.status, 401);

        // Valid admin re-auth -> issues token with LOCAL_DEV_ONLY delivery notice and revokes user session
        const initRes = await h.request('/api/iam/users/USR-RST-01/password-reset', {
          method: 'POST',
          token: adminToken,
          body: { reauthPassword: STRONG_ADMIN_PW },
        });
        assert.equal(initRes.status, 200);
        assert.equal(initRes.data.deliveryChannel, 'LOCAL_DEV_ONLY');
        assert.ok(String(initRes.data.localOnlyNotice).includes('Local development delivery only'));
        const rawToken1 = initRes.data.resetToken as string;
        assert.ok(rawToken1.startsWith('LFRST-'));

        // Target's active session was revoked immediately
        assert.equal((await h.request('/api/auth/me', { token: userToken })).status, 401);

        // DB stores only SHA-256 hash, never raw token; logs never contain raw token
        const rawDb = new DatabaseSync(h.sqlitePath);
        const resetRow = rawDb
          .prepare('SELECT token_hash FROM password_resets WHERE id = ?')
          .get(initRes.data.resetId) as { token_hash: string };
        assert.equal(resetRow.token_hash, sha256Hex(rawToken1));

        const authEventsJson = JSON.stringify(await h.db.getAuthEvents());
        const auditEventsJson = JSON.stringify(await h.db.getAuditEvents());
        assert.equal(authEventsJson.includes(rawToken1), false);
        assert.equal(auditEventsJson.includes(rawToken1), false);

        // Force expiry in DB -> completion rejected
        rawDb
          .prepare('UPDATE password_resets SET expires_at = ? WHERE id = ?')
          .run(new Date(Date.now() - 60_000).toISOString(), initRes.data.resetId);
        rawDb.close();

        const expiredRes = await h.request('/api/auth/complete-password-reset', {
          method: 'POST',
          body: { identifier: 'USR-RST-01', resetToken: rawToken1, newPassword: STRONG_NEW_PW },
        });
        assert.equal(expiredRes.status, 400);

        // Issue fresh token and fire 2 concurrent redemption attempts -> exactly 1 succeeds, 1 fails
        const initRes2 = await h.request('/api/iam/users/USR-RST-01/password-reset', {
          method: 'POST',
          token: adminToken,
          body: { reauthPassword: STRONG_ADMIN_PW },
        });
        const rawToken2 = initRes2.data.resetToken as string;

        const [c1, c2] = await Promise.all([
          h.request('/api/auth/complete-password-reset', {
            method: 'POST',
            body: { identifier: 'USR-RST-01', resetToken: rawToken2, newPassword: STRONG_NEW_PW },
          }),
          h.request('/api/auth/complete-password-reset', {
            method: 'POST',
            body: { identifier: 'USR-RST-01', resetToken: rawToken2, newPassword: 'Another#Strong2026!' },
          }),
        ]);
        const statuses = [c1.status, c2.status].sort((a, b) => a - b);
        assert.deepEqual(statuses, [200, 400], 'Concurrent reset redemption must allow only a single use');

        // Replay after use fails
        const replayRes = await h.request('/api/auth/complete-password-reset', {
          method: 'POST',
          body: { identifier: 'USR-RST-01', resetToken: rawToken2, newPassword: 'Replay#Strong2026!' },
        });
        assert.equal(replayRes.status, 400);

        // Old password no longer works
        const oldPwLogin = await h.request('/api/auth/login', {
          method: 'POST',
          body: { identifier: 'USR-RST-01', password: STRONG_USER_PW },
        });
        assert.equal(oldPwLogin.status, 401);
      } finally {
        await h.close();
      }
    }
  )
);

// ============================================================================
// 7. TOTP ENROLLMENT, VERIFICATION & SERVER-SIDE MFA POLICY ENFORCEMENT
// ============================================================================
test(
  'Workstream 4: TOTP enrollment validates real RFC 6238 codes and server enforces MFA policy',
  withEnv(
    {
      LOS_BOOTSTRAP_SECRET: VALID_BOOTSTRAP_SECRET,
      LOS_TOTP_ENCRYPTION_KEY: VALID_TOTP_KEY_HEX,
    },
    async () => {
      const h = await createHarness();
      try {
        const boot = await bootstrapAdmin(h);
        let adminToken = boot.data.token as string;

        // Admin enrolls TOTP first
        const adminEnroll = await h.request('/api/auth/mfa/enroll', { method: 'POST', token: adminToken });
        assert.equal(adminEnroll.status, 200);
        const adminSecret = adminEnroll.data.secret as string;

        // Fake 6-digit code rejected
        const wrongCode = generateTotpCode(adminSecret) === '123456' ? '654321' : '123456';
        const badVerify = await h.request('/api/auth/mfa/verify-enroll', {
          method: 'POST',
          token: adminToken,
          body: { totpCode: wrongCode },
        });
        assert.equal(badVerify.status, 401);

        // Valid RFC 6238 code succeeds and rotates session token
        const enrollCode = generateTotpCode(adminSecret, 0);
        const okVerify = await h.request('/api/auth/mfa/verify-enroll', {
          method: 'POST',
          token: adminToken,
          body: { totpCode: enrollCode },
        });
        assert.equal(okVerify.status, 200);
        assert.ok(okVerify.data.token);
        const oldAdminToken = adminToken;
        adminToken = okVerify.data.token;

        // Old token revoked on MFA verification
        assert.equal((await h.request('/api/auth/me', { token: oldAdminToken })).status, 401);

        // Admin login now requires real TOTP code
        const loginNoCode = await h.request('/api/auth/login', {
          method: 'POST',
          body: { identifier: 'ADMIN-001', password: STRONG_ADMIN_PW },
        });
        assert.equal(loginNoCode.status, 401);
        assert.equal(loginNoCode.data.mfaRequired, true);

        // Replaying the exact enrollment step must be rejected (DEF-M2.1-003)
        const loginReplayedCode = await h.request('/api/auth/login', {
          method: 'POST',
          body: {
            identifier: 'ADMIN-001',
            password: STRONG_ADMIN_PW,
            totpCode: enrollCode,
          },
        });
        assert.equal(loginReplayedCode.status, 401);
        assert.equal(loginReplayedCode.data.mfaRequired, true);

        // Next valid time-step succeeds
        const loginValidCode = await h.request('/api/auth/login', {
          method: 'POST',
          body: {
            identifier: 'ADMIN-001',
            password: STRONG_ADMIN_PW,
            totpCode: generateTotpCode(adminSecret, 1),
          },
        });
        assert.equal(loginValidCode.status, 200);
        adminToken = loginValidCode.data.token;

        // Enforce MFA for PRIVILEGED_ROLES
        const policyRes = await h.request('/api/iam/security-settings', {
          method: 'PATCH',
          token: adminToken,
          body: { mfaPolicy: 'PRIVILEGED_ROLES', reauthPassword: STRONG_ADMIN_PW },
        });
        assert.equal(policyRes.status, 200);

        // Disabling MFA while required by policy must be blocked (403)
        const disableBlocked = await h.request('/api/auth/mfa/disable', {
          method: 'POST',
          token: adminToken,
          body: { reauthPassword: STRONG_ADMIN_PW },
        });
        assert.equal(disableBlocked.status, 403);

        // Create unenrolled CREDIT_MANAGER (privileged role)
        await h.request('/api/iam/users', {
          method: 'POST',
          token: adminToken,
          body: {
            id: 'USR-CRED-MFA',
            name: 'Synthetic Credit MFA',
            email: 'cred.mfa@loanfac.local',
            role: 'CREDIT_MANAGER',
            branch: 'Mumbai West',
            region: 'West',
            initialPassword: STRONG_USER_PW,
            mustChangePassword: false,
          },
        });

        const credLogin = await h.request('/api/auth/login', {
          method: 'POST',
          body: { identifier: 'USR-CRED-MFA', password: STRONG_USER_PW },
        });
        assert.equal(credLogin.status, 200);
        assert.equal(credLogin.data.mfaEnrollmentRequired, true);
        let credToken = credLogin.data.token as string;

        // Protected business APIs blocked with 403 until TOTP enrolled
        const blockedApps = await h.request('/api/applications', { token: credToken });
        assert.equal(blockedApps.status, 403);
        assert.equal(blockedApps.data.mfaEnrollmentRequired, true);

        // MFA enrollment endpoint remains accessible
        const credEnroll = await h.request('/api/auth/mfa/enroll', { method: 'POST', token: credToken });
        assert.equal(credEnroll.status, 200);
        const credVerify = await h.request('/api/auth/mfa/verify-enroll', {
          method: 'POST',
          token: credToken,
          body: { totpCode: generateTotpCode(credEnroll.data.secret) },
        });
        assert.equal(credVerify.status, 200);
        credToken = credVerify.data.token;

        // Once enrolled, protected APIs succeed
        const okApps = await h.request('/api/applications', { token: credToken });
        assert.equal(okApps.status, 200);
      } finally {
        await h.close();
      }
    }
  )
);

// ============================================================================
// 8. RBAC RESTRICTIONS & RELEASE-BUILD ROLE SIMULATION DISABLEMENT
// ============================================================================
test(
  'Workstream 4: Server-side RBAC restricts privileged APIs and release builds disable role simulation',
  withEnv(
    {
      LOS_BOOTSTRAP_SECRET: VALID_BOOTSTRAP_SECRET,
      LOS_TOTP_ENCRYPTION_KEY: VALID_TOTP_KEY_HEX,
      LOS_RELEASE_BUILD: 'true',
    },
    async () => {
      const h = await createHarness();
      try {
        const boot = await bootstrapAdmin(h);
        const adminToken = boot.data.token as string;

        // Release build config check & role simulation blocked
        const cfg = await h.request('/api/auth/config');
        assert.equal(cfg.data.releaseBuild, true);

        const tryEnableSim = await h.request('/api/iam/security-settings', {
          method: 'PATCH',
          token: adminToken,
          body: { allowTestRoleSimulation: true, reauthPassword: STRONG_ADMIN_PW },
        });
        assert.equal(tryEnableSim.status, 200);
        assert.equal(tryEnableSim.data.settings.allowTestRoleSimulation, false);

        const switchBlocked = await h.request('/api/auth/switch-role', {
          method: 'POST',
          token: adminToken,
          body: { userId: 'USR-SALES-01' },
        });
        assert.equal(switchBlocked.status, 403);

        // Create Sales Executive & Auditor accounts
        await h.request('/api/iam/users', {
          method: 'POST',
          token: adminToken,
          body: {
            id: 'USR-SALES-RBAC',
            name: 'Synthetic Sales User',
            email: 'sales.rbac@loanfac.local',
            role: 'SALES_EXECUTIVE',
            branch: 'Mumbai West',
            region: 'West',
            initialPassword: STRONG_USER_PW,
            mustChangePassword: false,
          },
        });
        await h.request('/api/iam/users', {
          method: 'POST',
          token: adminToken,
          body: {
            id: 'USR-AUD-RBAC',
            name: 'Synthetic Auditor User',
            email: 'auditor.rbac@loanfac.local',
            role: 'AUDITOR',
            branch: 'Head Office',
            region: 'All Regions',
            initialPassword: STRONG_USER_PW,
            mustChangePassword: false,
          },
        });

        const salesToken = (
          await h.request('/api/auth/login', {
            method: 'POST',
            body: { identifier: 'USR-SALES-RBAC', password: STRONG_USER_PW },
          })
        ).data.token as string;
        const auditorToken = (
          await h.request('/api/auth/login', {
            method: 'POST',
            body: { identifier: 'USR-AUD-RBAC', password: STRONG_USER_PW },
          })
        ).data.token as string;

        // Sales cannot create users, edit security settings, view auth-events, export backup, or reassign leads
        assert.equal(
          (
            await h.request('/api/iam/users', {
              method: 'POST',
              token: salesToken,
              body: { id: 'USR-ESC', name: 'Esc', email: 'esc@loanfac.local', role: 'SYSTEM_ADMIN', initialPassword: STRONG_USER_PW },
            })
          ).status,
          403
        );
        assert.equal(
          (
            await h.request('/api/iam/security-settings', {
              method: 'PATCH',
              token: salesToken,
              body: { minPasswordLength: 8, reauthPassword: STRONG_USER_PW },
            })
          ).status,
          403
        );
        assert.equal((await h.request('/api/iam/auth-events', { token: salesToken })).status, 403);
        assert.equal((await h.request('/api/admin/backup', { token: salesToken })).status, 403);

        const leadsRes = await h.request('/api/leads', { token: adminToken });
        const leadId = leadsRes.data.leads[0].id as string;
        assert.equal(
          (
            await h.request(`/api/leads/${leadId}/reassign`, {
              method: 'PATCH',
              token: salesToken,
              body: { assignedUserId: 'USR-SALES-RBAC', reason: 'Self-reassign attempt' },
            })
          ).status,
          403
        );

        // Sales governance response scrubs internal user directory & audit logs
        const salesGov = await h.request('/api/governance', { token: salesToken });
        assert.equal(salesGov.status, 200);
        assert.equal(salesGov.data.users.length, 0);
        assert.equal(salesGov.data.auditEvents.length, 0);

        // Workflow segregation of duties & jump guard:
        // System Administrator has no business approval/workflow authority (403)
        const appsRes = await h.request('/api/applications', { token: adminToken });
        const appId = appsRes.data.applications[0].id as string;
        const adminWorkflowBlocked = await h.request(`/api/applications/${appId}/workflow`, {
          method: 'POST',
          token: adminToken,
          body: { targetStatus: 'SANCTIONED', remarks: 'Admin should not execute lending workflow' },
        });
        assert.equal(adminWorkflowBlocked.status, 403);

        // Credit Manager cannot bypass credit decision to jump directly to SANCTIONED (400)
        await h.request('/api/iam/users', {
          method: 'POST',
          token: adminToken,
          body: {
            id: 'USR-CRED-RBAC',
            name: 'Synthetic Credit RBAC',
            email: 'credit.rbac@loanfac.local',
            role: 'CREDIT_MANAGER',
            branch: 'Mumbai West',
            region: 'West',
            initialPassword: STRONG_USER_PW,
            mustChangePassword: false,
          },
        });
        const creditToken = (
          await h.request('/api/auth/login', {
            method: 'POST',
            body: { identifier: 'USR-CRED-RBAC', password: STRONG_USER_PW },
          })
        ).data.token as string;
        const jumpRes = await h.request(`/api/applications/${appId}/workflow`, {
          method: 'POST',
          token: creditToken,
          body: { targetStatus: 'SANCTIONED', remarks: 'Unauthorized jump' },
        });
        assert.equal(jumpRes.status, 400);

        // Auditor has read access to auth-events but is blocked from mutations
        assert.equal((await h.request('/api/iam/auth-events', { token: auditorToken })).status, 200);
        assert.equal(
          (
            await h.request('/api/iam/security-settings', {
              method: 'PATCH',
              token: auditorToken,
              body: { minPasswordLength: 10, reauthPassword: STRONG_USER_PW },
            })
          ).status,
          403
        );
      } finally {
        await h.close();
      }
    }
  )
);

// ============================================================================
// 9. LAST ACTIVE SYSTEM ADMINISTRATOR PROTECTION
// ============================================================================
test(
  'Workstream 4: Last active System Administrator cannot be deactivated, suspended, archived, locked, or demoted',
  withEnv(
    {
      LOS_BOOTSTRAP_SECRET: VALID_BOOTSTRAP_SECRET,
      LOS_TOTP_ENCRYPTION_KEY: VALID_TOTP_KEY_HEX,
    },
    async () => {
      const h = await createHarness();
      try {
        const boot = await bootstrapAdmin(h);
        const admin1Token = boot.data.token as string;

        for (const blockedStatus of ['INACTIVE', 'SUSPENDED', 'LOCKED', 'ARCHIVED']) {
          const res = await h.request('/api/iam/users/ADMIN-001', {
            method: 'PATCH',
            token: admin1Token,
            body: { status: blockedStatus },
          });
          assert.equal(res.status, 409, `Expected 409 when setting sole admin status to ${blockedStatus}`);
        }

        const demoteRes = await h.request('/api/iam/users/ADMIN-001', {
          method: 'PATCH',
          token: admin1Token,
          body: { role: 'CREDIT_MANAGER', reauthPassword: STRONG_ADMIN_PW },
        });
        assert.equal(demoteRes.status, 409);

        // Create second active System Administrator
        const createAdmin2 = await h.request('/api/iam/users', {
          method: 'POST',
          token: admin1Token,
          body: {
            id: 'ADMIN-002',
            name: 'Synthetic Backup Admin',
            email: 'admin2.synth@loanfac.local',
            role: 'SYSTEM_ADMIN',
            branch: 'Head Office',
            region: 'All Regions',
            initialPassword: STRONG_USER_PW,
            mustChangePassword: false,
            reauthPassword: STRONG_ADMIN_PW,
          },
        });
        assert.equal(createAdmin2.status, 201);

        const admin2Token = (
          await h.request('/api/auth/login', {
            method: 'POST',
            body: { identifier: 'ADMIN-002', password: STRONG_USER_PW },
          })
        ).data.token as string;

        // Now suspending ADMIN-001 succeeds and revokes ADMIN-001's active session
        const suspend1 = await h.request('/api/iam/users/ADMIN-001', {
          method: 'PATCH',
          token: admin2Token,
          body: { status: 'SUSPENDED' },
        });
        assert.equal(suspend1.status, 200);
        assert.equal((await h.request('/api/auth/me', { token: admin1Token })).status, 401);
      } finally {
        await h.close();
      }
    }
  )
);

// ============================================================================
// 10. SESSION EXPIRY, LOGOUT & REVOCATION ON CREDENTIAL CHANGES
// ============================================================================
test(
  'Workstream 2 & 4: Session expiry, logout, password change, and role change revoke prior sessions',
  withEnv(
    {
      LOS_BOOTSTRAP_SECRET: VALID_BOOTSTRAP_SECRET,
      LOS_TOTP_ENCRYPTION_KEY: VALID_TOTP_KEY_HEX,
    },
    async () => {
      const h = await createHarness();
      try {
        const boot = await bootstrapAdmin(h);
        const adminToken = boot.data.token as string;

        // Create two concurrent sessions for ADMIN-001
        const login2 = await h.request('/api/auth/login', {
          method: 'POST',
          body: { identifier: 'ADMIN-001', password: STRONG_ADMIN_PW },
        });
        const session2 = login2.data.token as string;

        // Change password using session2 -> revokes adminToken (session 1) and returns rotated session 3
        const pwChange = await h.request('/api/auth/change-password', {
          method: 'POST',
          token: session2,
          body: { currentPassword: STRONG_ADMIN_PW, newPassword: STRONG_NEW_PW },
        });
        assert.equal(pwChange.status, 200);
        assert.ok(pwChange.data.token);
        const session3 = pwChange.data.token as string;

        assert.equal((await h.request('/api/auth/me', { token: adminToken })).status, 401);
        assert.equal((await h.request('/api/auth/me', { token: session2 })).status, 401);
        assert.equal((await h.request('/api/auth/me', { token: session3 })).status, 200);

        // Logout invalidates session3 immediately
        assert.equal((await h.request('/api/auth/logout', { method: 'POST', token: session3 })).status, 200);
        assert.equal((await h.request('/api/auth/me', { token: session3 })).status, 401);

        // Sign in again and backdate session expiry in SQLite -> rejected with 401
        const login4 = await h.request('/api/auth/login', {
          method: 'POST',
          body: { identifier: 'ADMIN-001', password: STRONG_NEW_PW },
        });
        const session4 = login4.data.token as string;
        const rawDb = new DatabaseSync(h.sqlitePath);
        rawDb
          .prepare('UPDATE sessions SET expires_at = ? WHERE token_hash = ?')
          .run(new Date(Date.now() - 10_000).toISOString(), sha256Hex(session4));
        rawDb.close();

        assert.equal((await h.request('/api/auth/me', { token: session4 })).status, 401);
      } finally {
        await h.close();
      }
    }
  )
);

// ============================================================================
// 11. DATABASE FOUNDATION: MIGRATIONS, TRANSACTIONS, PERSISTENCE, BACKUP/RESTORE & POSTGRES COMPAT
// ============================================================================
test(
  'Workstream 5: SQLite schema, legacy v1.0 upgrade migration, rollback, concurrent writes, restart persistence, and backup/restore',
  withEnv(
    {
      LOS_BOOTSTRAP_SECRET: VALID_BOOTSTRAP_SECRET,
      LOS_TOTP_ENCRYPTION_KEY: VALID_TOTP_KEY_HEX,
    },
    async () => {
      // 11a. Legacy v1.0 schema upgrade migration test
      const legacyPath = path.join(os.tmpdir(), `loanfac-legacy-${Date.now()}-${crypto.randomBytes(3).toString('hex')}.sqlite`);
      const legacyRaw = new DatabaseSync(legacyPath);
      legacyRaw.exec(`
        CREATE TABLE users (
          id TEXT PRIMARY KEY,
          name TEXT NOT NULL,
          email TEXT NOT NULL,
          role TEXT NOT NULL,
          branch TEXT NOT NULL,
          region TEXT NOT NULL,
          approval_limit_lakhs REAL NOT NULL DEFAULT 0,
          products_json TEXT NOT NULL,
          active INTEGER NOT NULL DEFAULT 1
        );
        INSERT INTO users (id, name, email, role, branch, region, approval_limit_lakhs, products_json, active)
        VALUES ('USR-LEGACY-01', 'Legacy Synthetic User', 'legacy@loanfac.local', 'SALES_EXECUTIVE', 'Delhi', 'North', 0, '["HOME_LOAN"]', 1);
      `);
      legacyRaw.close();

      const upgradedDb = createLoanFacDatabase(`sqlite:${legacyPath}`);
      try {
        await upgradedDb.ensureReady();
        const legacyUser = await upgradedDb.getUserById('USR-LEGACY-01');
        assert.ok(legacyUser, 'Legacy user row must survive upgrade migration');
        assert.equal(legacyUser.status, 'ACTIVE');
        const migrations = await upgradedDb.getSchemaMigrations();
        assert.ok(migrations.some((m) => m.id === '2026-12-m1-iam-baseline'));
        assert.ok(migrations.some((m) => m.id === '2026-12-m2-hardening'));
      } finally {
        await upgradedDb.close();
        for (const suffix of ['', '-wal', '-shm']) {
          if (fs.existsSync(`${legacyPath}${suffix}`)) fs.unlinkSync(`${legacyPath}${suffix}`);
        }
      }

      // 11b. Persistence across restart, transaction rollback, concurrent writes, and backup/restore
      const persistPath = path.join(os.tmpdir(), `loanfac-persist-${Date.now()}-${crypto.randomBytes(3).toString('hex')}.sqlite`);
      const h1 = await createHarness(persistPath);
      let adminToken = '';
      let originalBackup: any = null;
      let originalLeadCount = 0;

      try {
        const boot = await bootstrapAdmin(h1);
        assert.equal(boot.status, 201);
        adminToken = boot.data.token;

        // Transaction rollback test
        await assert.rejects(async () => {
          await h1.db.getDriver().transaction(async (tx) => {
            await tx.run(
              `INSERT INTO app_config (key, value_json, updated_at) VALUES (?, ?, ?)`,
              ['rollback_probe', '{"ok":true}', new Date().toISOString()]
            );
            throw new Error('Simulated transaction abort');
          });
        });
        const probe = await h1.db.getDriver().get<{ key: string }>(
          'SELECT key FROM app_config WHERE key = ?',
          ['rollback_probe']
        );
        assert.equal(probe, undefined, 'Rolled-back write must not persist');

        // Concurrent writes test (10 parallel leads)
        const parallelLeads = Array.from({ length: 10 }, (_, idx) =>
          h1.request('/api/leads', {
            method: 'POST',
            token: adminToken,
            body: {
              customerName: `Synthetic Concurrent Lead ${idx + 1}`,
              mobile: `98000000${String(idx + 10)}`,
              email: `lead${idx + 1}@loanfac.local`,
              product: 'LOAN_AGAINST_PROPERTY',
              requestedAmount: (45 + idx) * 100000,
              branch: 'Mumbai West',
              region: 'West',
              sourcingChannel: 'Direct',
            },
          })
        );
        const leadResults = await Promise.all(parallelLeads);
        assert.equal(leadResults.filter((r) => r.status === 201).length, 10);

        // Export logical backup snapshot
        const backupRes = await h1.request('/api/admin/backup', { token: adminToken });
        assert.equal(backupRes.status, 200);
        originalBackup = backupRes.data;
        originalLeadCount = originalBackup.counts.leads;
        assert.ok(originalLeadCount >= 10);

        // Tampered backup must be rejected on verify and restore
        const tamperedBackup = { ...originalBackup, sha256Checksum: '0'.repeat(64) };
        assert.equal(
          (await h1.request('/api/admin/restore-verify', { method: 'POST', token: adminToken, body: tamperedBackup }))
            .status,
          400
        );
        assert.equal(
          (
            await h1.request('/api/admin/restore', {
              method: 'POST',
              token: adminToken,
              body: { reauthPassword: STRONG_ADMIN_PW, snapshot: tamperedBackup },
            })
          ).status,
          400
        );

        // Mutate state by creating an extra lead after backup
        const postBackupRes = await h1.request('/api/leads', {
          method: 'POST',
          token: adminToken,
          body: {
            customerName: 'Post-Backup Synthetic Lead',
            mobile: '9899999999',
            email: 'postbackup@loanfac.local',
            product: 'BUSINESS_LOAN',
            requestedAmount: 8000000,
            branch: 'Mumbai West',
            region: 'West',
            sourcingChannel: 'Direct',
          },
        });
        assert.equal(postBackupRes.status, 201);
        assert.equal((await h1.db.getLeads()).length, originalLeadCount + 1);

        // Close server + DB to simulate full application restart
        await h1.close();

        // Reopen on the same SQLite file -> persisted admin, session, and leads survive restart
        const h2 = await createHarness(persistPath);
        try {
          const meAfterRestart = await h2.request('/api/auth/me', { token: adminToken });
          assert.equal(meAfterRestart.status, 200, 'SQL-backed session must survive application restart');
          assert.equal((await h2.db.getLeads()).length, originalLeadCount + 1);

          // Restore original backup snapshot via /api/admin/restore
          const restoreRes = await h2.request('/api/admin/restore', {
            method: 'POST',
            token: adminToken,
            body: { reauthPassword: STRONG_ADMIN_PW, snapshot: originalBackup },
          });
          assert.equal(restoreRes.status, 200);
          assert.equal(restoreRes.data.leadsRestored, originalLeadCount);
          assert.equal((await h2.db.getLeads()).length, originalLeadCount);

          // Verify IAM admin credential, active session, and bootstrap lock remained intact
          assert.equal((await h2.request('/api/auth/me', { token: adminToken })).status, 200);
          assert.equal((await h2.request('/api/auth/config')).data.bootstrapped, true);
        } finally {
          await h2.close();
        }
      } finally {
        for (const suffix of ['', '-wal', '-shm']) {
          if (fs.existsSync(`${persistPath}${suffix}`)) fs.unlinkSync(`${persistPath}${suffix}`);
        }
      }
    }
  )
);

test('Workstream 5: PostgreSQL SQL placeholder translation & transaction contract verification', async () => {
  // Verify `?` placeholder rewriting to `$1, $2, ...` including quoted literals
  const translated = toPostgresPlaceholders(
    `UPDATE password_resets SET used_at = ? WHERE id = ? AND note != 'why?' AND expires_at > ?`
  );
  assert.equal(
    translated,
    `UPDATE password_resets SET used_at = $1 WHERE id = $2 AND note != 'why?' AND expires_at > $3`
  );

  // Verify transaction contract against a mock PostgreSQL driver implementation
  const executedSql: string[] = [];
  const mockPgDriver: SqlDriver = {
    kind: 'postgres',
    exec: async (sql) => {
      executedSql.push(sql);
    },
    run: async (sql) => {
      executedSql.push(toPostgresPlaceholders(sql));
      return { changes: 1 };
    },
    get: async () => undefined,
    all: async () => [],
    transaction: async <T>(fn: (tx: SqlExecutor) => Promise<T>): Promise<T> => {
      executedSql.push('BEGIN');
      try {
        const result = await fn({
          kind: 'postgres',
          exec: async (sql) => {
            executedSql.push(sql);
          },
          run: async (sql) => {
            executedSql.push(toPostgresPlaceholders(sql));
            return { changes: 1 };
          },
          get: async () => undefined,
          all: async () => [],
        });
        executedSql.push('COMMIT');
        return result;
      } catch (err) {
        executedSql.push('ROLLBACK');
        throw err;
      }
    },
    close: async () => {},
  };

  await mockPgDriver.transaction(async (tx) => {
    await tx.run('INSERT INTO sessions (token_hash, user_id) VALUES (?, ?)', ['h1', 'ADMIN-001']);
  });
  assert.deepEqual(executedSql, [
    'BEGIN',
    'INSERT INTO sessions (token_hash, user_id) VALUES ($1, $2)',
    'COMMIT',
  ]);
});

// ============================================================================
// 13. M2.1 GATE CLOSURE: CONCURRENCY-SAFE TOTP TIME-STEP REPLAY PROTECTION
// ============================================================================
test(
  'M2.1 Gate Closure (DEF-M2.1-003): Single-use TOTP time-step acceptance and concurrent replay rejection without secret leakage',
  withEnv(
    {
      LOS_BOOTSTRAP_SECRET: VALID_BOOTSTRAP_SECRET,
      LOS_TOTP_ENCRYPTION_KEY: VALID_TOTP_KEY_HEX,
    },
    async () => {
      // Avoid straddling a 30-second UTC window boundary mid-test
      const msIntoWindow = Date.now() % 30_000;
      if (msIntoWindow > 27_500) {
        await new Promise((resolve) => setTimeout(resolve, 30_050 - msIntoWindow));
      }

      const h = await createHarness();
      const capturedLogs: string[] = [];
      const origLog = console.log;
      const origWarn = console.warn;
      const origError = console.error;
      console.log = (...args: unknown[]) => capturedLogs.push(args.map(String).join(' '));
      console.warn = (...args: unknown[]) => capturedLogs.push(args.map(String).join(' '));
      console.error = (...args: unknown[]) => capturedLogs.push(args.map(String).join(' '));

      try {
        const boot = await bootstrapAdmin(h);
        const adminToken = boot.data.token as string;

        const enrollRes = await h.request('/api/auth/mfa/enroll', { method: 'POST', token: adminToken });
        assert.equal(enrollRes.status, 200);
        const secret = enrollRes.data.secret as string;

        // Enroll using time-step -1
        const stepMinus1Code = generateTotpCode(secret, -1);
        const verifyRes = await h.request('/api/auth/mfa/verify-enroll', {
          method: 'POST',
          token: adminToken,
          body: { totpCode: stepMinus1Code },
        });
        assert.equal(verifyRes.status, 200);

        // Fire 8 concurrent sign-in requests with the exact same valid time-step 0 code
        const step0Code = generateTotpCode(secret, 0);
        const concurrentAttempts = await Promise.all(
          Array.from({ length: 8 }, () =>
            h.request('/api/auth/login', {
              method: 'POST',
              body: {
                identifier: 'ADMIN-001',
                password: STRONG_ADMIN_PW,
                totpCode: step0Code,
              },
            })
          )
        );
        const successes = concurrentAttempts.filter((r) => r.status === 200);
        const rejected = concurrentAttempts.filter((r) => r.status === 401);
        assert.equal(successes.length, 1, 'Exactly one concurrent attempt may consume a valid TOTP time step');
        assert.equal(rejected.length, 7, 'All 7 concurrent replay attempts must be rejected with 401');

        // Sequential replay of step 0 and older step -1 must also fail
        const sequentialReplay0 = await h.request('/api/auth/login', {
          method: 'POST',
          body: { identifier: 'ADMIN-001', password: STRONG_ADMIN_PW, totpCode: step0Code },
        });
        assert.equal(sequentialReplay0.status, 401);

        const olderStepReplay = await h.request('/api/auth/login', {
          method: 'POST',
          body: { identifier: 'ADMIN-001', password: STRONG_ADMIN_PW, totpCode: stepMinus1Code },
        });
        assert.equal(olderStepReplay.status, 401);

        // Advancing to strictly newer time-step +1 succeeds exactly once
        const stepPlus1Code = generateTotpCode(secret, 1);
        const nextStepLogin = await h.request('/api/auth/login', {
          method: 'POST',
          body: { identifier: 'ADMIN-001', password: STRONG_ADMIN_PW, totpCode: stepPlus1Code },
        });
        assert.equal(nextStepLogin.status, 200);

        // Replaying step +1 fails
        const replayPlus1 = await h.request('/api/auth/login', {
          method: 'POST',
          body: { identifier: 'ADMIN-001', password: STRONG_ADMIN_PW, totpCode: stepPlus1Code },
        });
        assert.equal(replayPlus1.status, 401);

        // Verify MFA_REPLAY_BLOCKED audit events were recorded and zero codes/secrets leaked to audit or logs
        const authEvents = await h.db.getAuthEvents(100);
        const replayEvents = authEvents.filter((e) => e.eventType === 'MFA_REPLAY_BLOCKED');
        assert.ok(replayEvents.length >= 9, `Expected >= 9 MFA_REPLAY_BLOCKED events, got ${replayEvents.length}`);

        const serializedAudit = JSON.stringify(authEvents);
        const serializedLogs = capturedLogs.join('\n');
        for (const sensitive of [secret, stepMinus1Code, step0Code, stepPlus1Code]) {
          assert.ok(!serializedAudit.includes(sensitive), 'Audit events must never leak TOTP secrets or codes');
          assert.ok(!serializedLogs.includes(sensitive), 'Application logs must never leak TOTP secrets or codes');
        }
      } finally {
        console.log = origLog;
        console.warn = origWarn;
        console.error = origError;
        await h.close();
      }
    }
  )
);

// ============================================================================
// 14. M2.1 GATE CLOSURE: REMOTE POSTGRESQL TLS CERT & HOSTNAME VERIFICATION
// ============================================================================
test('M2.1 Gate Closure (DEF-M2.1-004): Remote PostgreSQL connections enforce strict TLS certificate & hostname verification', () => {
  // Local loopback allows unencrypted local PostgreSQL Community Edition by default
  assert.equal(resolvePostgresSslConfig('postgresql://loanfac:pass@localhost:5432/loanfac_los', {}), undefined);
  assert.equal(resolvePostgresSslConfig('postgres://loanfac:pass@127.0.0.1:5432/loanfac_los', {}), undefined);
  assert.equal(resolvePostgresSslConfig('postgres://loanfac:pass@[::1]:5432/loanfac_los', {}), undefined);

  // Remote host MUST enforce rejectUnauthorized: true, TLSv1.2+, and hostname verification
  const remoteSsl = resolvePostgresSslConfig('postgresql://loanfac:pass@pg-prod.internal.example:5432/loanfac_los', {});
  assert.ok(remoteSsl && typeof remoteSsl === 'object');
  assert.equal(remoteSsl.rejectUnauthorized, true);
  assert.equal(remoteSsl.minVersion, 'TLSv1.2');
  assert.equal(remoteSsl.checkServerIdentity, tls.checkServerIdentity);

  // Insecure sslmode values on remote hosts MUST fail closed
  for (const insecureMode of ['disable', 'allow', 'prefer', 'no-verify']) {
    assert.throws(
      () =>
        resolvePostgresSslConfig(
          `postgresql://loanfac:pass@pg-prod.internal.example:5432/loanfac_los?sslmode=${insecureMode}`,
          {}
        ),
      PostgresTlsConfigError
    );
  }
  assert.throws(
    () =>
      resolvePostgresSslConfig('postgresql://loanfac:pass@pg-prod.internal.example:5432/loanfac_los', {
        PGSSLMODE: 'disable',
      }),
    PostgresTlsConfigError
  );

  // Custom CA certificate via PGSSLROOTCERT loads PEM and preserves strict verification
  const tmpCaPath = path.join(os.tmpdir(), `loanfac-test-ca-${crypto.randomBytes(4).toString('hex')}.pem`);
  const syntheticCaPem = '-----BEGIN CERTIFICATE-----\nSYNTHETIC_CA_TEST_DATA\n-----END CERTIFICATE-----\n';
  fs.writeFileSync(tmpCaPath, syntheticCaPem, 'utf8');
  try {
    const customCaSsl = resolvePostgresSslConfig(
      'postgresql://loanfac:pass@pg-prod.internal.example:5432/loanfac_los?sslmode=verify-full',
      { PGSSLROOTCERT: tmpCaPath }
    );
    assert.ok(customCaSsl && typeof customCaSsl === 'object');
    assert.equal(customCaSsl.rejectUnauthorized, true);
    assert.equal(customCaSsl.ca, syntheticCaPem);
    assert.equal(customCaSsl.checkServerIdentity, tls.checkServerIdentity);
  } finally {
    if (fs.existsSync(tmpCaPath)) fs.unlinkSync(tmpCaPath);
  }

  // Missing custom CA file fails closed
  assert.throws(
    () =>
      resolvePostgresSslConfig('postgresql://loanfac:pass@pg-prod.internal.example:5432/loanfac_los', {
        PGSSLROOTCERT: '/tmp/non-existent-loanfac-ca.pem',
      }),
    PostgresTlsConfigError
  );
});

// ============================================================================
// 15. M3.0-04: TOTP REPLAY TEST REPEATABILITY ON CLEAN & REUSED DATABASES
// ============================================================================
test(
  'M3.0-04: TOTP replay protection is deterministic, isolated, and repeatable across clean and reused databases',
  withEnv(
    {
      LOS_BOOTSTRAP_SECRET: VALID_BOOTSTRAP_SECRET,
      LOS_TOTP_ENCRYPTION_KEY: VALID_TOTP_KEY_HEX,
    },
    async () => {
      const msIntoWindow = Date.now() % 30_000;
      if (msIntoWindow > 26_500) {
        await new Promise((resolve) => setTimeout(resolve, 30_050 - msIntoWindow));
      }

      const reusedDbPath = path.join(os.tmpdir(), `loanfac-m30-reused-${crypto.randomBytes(6).toString('hex')}.sqlite`);
      const user1Id = `USR-RPT-${crypto.randomBytes(3).toString('hex').toUpperCase()}`;
      const user2Id = `USR-RPT-${crypto.randomBytes(3).toString('hex').toUpperCase()}`;
      let user1Secret = '';
      let user1Step0Code = '';

      try {
        // PASS 1 — Fresh clean database
        const h1 = await createHarness(reusedDbPath);
        try {
          const boot = await bootstrapAdmin(h1);
          const adminToken = boot.data.token as string;

          const createU1 = await h1.request('/api/iam/users', {
            method: 'POST',
            token: adminToken,
            body: {
              id: user1Id,
              name: 'Synthetic Repeatability User 1',
              email: `${user1Id.toLowerCase()}@loanfac.local`,
              role: 'OPERATIONS_EXECUTIVE',
              branch: 'Mumbai West',
              region: 'West',
              initialPassword: STRONG_USER_PW,
              mustChangePassword: false,
            },
          });
          assert.equal(createU1.status, 201);

          const u1Login = await h1.request('/api/auth/login', {
            method: 'POST',
            body: { identifier: user1Id, password: STRONG_USER_PW },
          });
          assert.equal(u1Login.status, 200);
          const u1Enroll = await h1.request('/api/auth/mfa/enroll', {
            method: 'POST',
            token: u1Login.data.token,
          });
          assert.equal(u1Enroll.status, 200);
          user1Secret = u1Enroll.data.secret as string;

          const u1Verify = await h1.request('/api/auth/mfa/verify-enroll', {
            method: 'POST',
            token: u1Login.data.token,
            body: { totpCode: generateTotpCode(user1Secret, -1) },
          });
          assert.equal(u1Verify.status, 200);

          user1Step0Code = generateTotpCode(user1Secret, 0);
          const u1FirstUse = await h1.request('/api/auth/login', {
            method: 'POST',
            body: { identifier: user1Id, password: STRONG_USER_PW, totpCode: user1Step0Code },
          });
          assert.equal(u1FirstUse.status, 200);

          const u1Replay = await h1.request('/api/auth/login', {
            method: 'POST',
            body: { identifier: user1Id, password: STRONG_USER_PW, totpCode: user1Step0Code },
          });
          assert.equal(u1Replay.status, 401);
        } finally {
          await h1.close();
        }

        // PASS 2 — Exact same REUSED database after full server/DB restart
        const h2 = await createHarness(reusedDbPath);
        try {
          // Replay of user1's consumed step MUST remain rejected after restart on reused DB
          const u1PostRestartReplay = await h2.request('/api/auth/login', {
            method: 'POST',
            body: { identifier: user1Id, password: STRONG_USER_PW, totpCode: user1Step0Code },
          });
          assert.equal(u1PostRestartReplay.status, 401);

          // Admin signs in on reused DB and provisions freshly isolated user2
          const adminLogin = await h2.request('/api/auth/login', {
            method: 'POST',
            body: { identifier: 'ADMIN-001', password: STRONG_ADMIN_PW },
          });
          assert.equal(adminLogin.status, 200);

          const createU2 = await h2.request('/api/iam/users', {
            method: 'POST',
            token: adminLogin.data.token,
            body: {
              id: user2Id,
              name: 'Synthetic Repeatability User 2',
              email: `${user2Id.toLowerCase()}@loanfac.local`,
              role: 'SALES_EXECUTIVE',
              branch: 'Mumbai West',
              region: 'West',
              initialPassword: STRONG_USER_PW,
              mustChangePassword: false,
            },
          });
          assert.equal(createU2.status, 201);

          const u2Login = await h2.request('/api/auth/login', {
            method: 'POST',
            body: { identifier: user2Id, password: STRONG_USER_PW },
          });
          const u2Enroll = await h2.request('/api/auth/mfa/enroll', {
            method: 'POST',
            token: u2Login.data.token,
          });
          const user2Secret = u2Enroll.data.secret as string;
          assert.equal(
            (
              await h2.request('/api/auth/mfa/verify-enroll', {
                method: 'POST',
                token: u2Login.data.token,
                body: { totpCode: generateTotpCode(user2Secret, -1) },
              })
            ).status,
            200
          );

          const u2Step0Code = generateTotpCode(user2Secret, 0);
          const u2FirstUse = await h2.request('/api/auth/login', {
            method: 'POST',
            body: { identifier: user2Id, password: STRONG_USER_PW, totpCode: u2Step0Code },
          });
          assert.equal(u2FirstUse.status, 200);

          const u2Replay = await h2.request('/api/auth/login', {
            method: 'POST',
            body: { identifier: user2Id, password: STRONG_USER_PW, totpCode: u2Step0Code },
          });
          assert.equal(u2Replay.status, 401);
        } finally {
          await h2.close();
        }
      } finally {
        for (const suffix of ['', '-wal', '-shm']) {
          if (fs.existsSync(`${reusedDbPath}${suffix}`)) fs.unlinkSync(`${reusedDbPath}${suffix}`);
        }
      }
    }
  )
);

// ============================================================================
// 16. M3.0-05: LIVE NEGATIVE TLS HANDSHAKE VERIFICATION FOR REMOTE POSTGRESQL
// ============================================================================
test('M3.0-05: Remote PostgreSQL TLS config rejects untrusted, hostname-mismatched, and expired certificates in live TLS handshakes', async () => {
  const workDir = fs.mkdtempSync(path.join(os.tmpdir(), 'loanfac-tls-neg-'));
  const runSsl = (args: string[]) => execFileSync('openssl', args, { cwd: workDir, stdio: 'pipe' });

  try {
    // Prepare a tiny local OpenSSL CA database for signing valid, mismatched, and expired certs
    fs.writeFileSync(path.join(workDir, 'index.txt'), '');
    fs.writeFileSync(path.join(workDir, 'serial'), '1000\n');
    const caConf = path.join(workDir, 'ca.cnf');
    fs.writeFileSync(
      caConf,
      [
        '[ca]',
        'default_ca = CA_default',
        '[CA_default]',
        `dir = ${workDir}`,
        'database = $dir/index.txt',
        'new_certs_dir = $dir',
        'serial = $dir/serial',
        'private_key = $dir/ca.key',
        'certificate = $dir/ca.crt',
        'default_md = sha256',
        'unique_subject = no',
        'policy = policy_loose',
        'copy_extensions = copy',
        '[policy_loose]',
        'commonName = supplied',
        '[req]',
        'distinguished_name = req_dn',
        '[req_dn]',
      ].join('\n')
    );

    // 1. Root CA
    runSsl([
      'req', '-x509', '-newkey', 'rsa:2048', '-nodes',
      '-keyout', 'ca.key', '-out', 'ca.crt', '-days', '365',
      '-subj', '/CN=LoanFAC-Synthetic-Test-CA',
    ]);

    const issueSignedCert = (prefix: string, sanHost: string, startDate: string, endDate: string) => {
      const extFile = path.join(workDir, `${prefix}.ext`);
      fs.writeFileSync(
        extFile,
        `[req]\ndistinguished_name=dn\nreq_extensions=v3\n[dn]\nCN=${sanHost}\n[v3]\nsubjectAltName=DNS:${sanHost}\n`
      );
      runSsl(['req', '-newkey', 'rsa:2048', '-nodes', '-keyout', `${prefix}.key`, '-out', `${prefix}.csr`, '-subj', `/CN=${sanHost}`, '-config', extFile]);
      runSsl([
        'ca', '-batch', '-config', caConf,
        '-startdate', startDate, '-enddate', endDate,
        '-in', `${prefix}.csr`, '-out', `${prefix}.crt`,
        '-extensions', 'v3', '-extfile', extFile,
      ]);
    };

    // Valid cert (2025..2030), matching SAN
    issueSignedCert('valid', 'pg-prod.loanfac.test', '250101000000Z', '300101000000Z');
    // Hostname-mismatched cert (valid CA & dates, wrong SAN)
    issueSignedCert('mismatch', 'wrong-host.loanfac.test', '250101000000Z', '300101000000Z');
    // Expired cert (signed by trusted CA, matching SAN, expired in 2021)
    issueSignedCert('expired', 'pg-prod.loanfac.test', '200101000000Z', '210101000000Z');
    // Untrusted self-signed cert (not signed by our CA)
    runSsl([
      'req', '-x509', '-newkey', 'rsa:2048', '-nodes',
      '-keyout', 'untrusted.key', '-out', 'untrusted.crt', '-days', '365',
      '-subj', '/CN=pg-prod.loanfac.test',
      '-addext', 'subjectAltName=DNS:pg-prod.loanfac.test',
    ]);

    const sslOptions = resolvePostgresSslConfig(
      'postgresql://loanfac:pass@pg-prod.loanfac.test:5432/loanfac_los?sslmode=verify-full',
      { PGSSLROOTCERT: path.join(workDir, 'ca.crt') }
    );
    assert.ok(sslOptions && typeof sslOptions === 'object');

    const probeHandshake = async (certPrefix: string): Promise<{ ok: boolean; errorCode?: string }> => {
      const server = tls.createServer({
        key: fs.readFileSync(path.join(workDir, `${certPrefix}.key`)),
        cert: fs.readFileSync(path.join(workDir, `${certPrefix}.crt`)),
      });
      await new Promise<void>((resolve) => server.listen(0, '127.0.0.1', () => resolve()));
      const addr = server.address();
      const port = typeof addr === 'object' && addr ? addr.port : 0;
      try {
        return await new Promise<{ ok: boolean; errorCode?: string }>((resolve) => {
          const sock = tls.connect(
            {
              host: '127.0.0.1',
              port,
              servername: 'pg-prod.loanfac.test',
              ...sslOptions,
            },
            () => {
              const authorized = sock.authorized;
              sock.end();
              resolve({ ok: authorized });
            }
          );
          sock.on('error', (err: NodeJS.ErrnoException) => {
            resolve({ ok: false, errorCode: err.code || err.message });
          });
        });
      } finally {
        await new Promise<void>((resolve) => server.close(() => resolve()));
      }
    };

    const validRes = await probeHandshake('valid');
    assert.equal(validRes.ok, true, 'Trusted CA-signed cert with matching SAN must succeed');

    const untrustedRes = await probeHandshake('untrusted');
    assert.equal(untrustedRes.ok, false, 'Untrusted self-signed cert must fail closed');
    assert.ok(untrustedRes.errorCode, 'Expected TLS error code for untrusted cert');

    const mismatchRes = await probeHandshake('mismatch');
    assert.equal(mismatchRes.ok, false, 'Hostname-mismatched cert must fail closed');
    assert.equal(mismatchRes.errorCode, 'ERR_TLS_CERT_ALTNAME_INVALID');

    const expiredRes = await probeHandshake('expired');
    assert.equal(expiredRes.ok, false, 'Expired certificate must fail closed');
    assert.equal(expiredRes.errorCode, 'CERT_HAS_EXPIRED');
  } finally {
    fs.rmSync(workDir, { recursive: true, force: true });
  }
});

test(
  'Workstream 5 (Live PostgreSQL): Schema creation, bootstrap, persistence, and backup/restore against TEST_POSTGRES_URL',
  { skip: !process.env.TEST_POSTGRES_URL ? 'Live PostgreSQL daemon not available (set TEST_POSTGRES_URL to execute)' : false },
  async () => {
    const pgUrl = process.env.TEST_POSTGRES_URL!;
    const db = createLoanFacDatabase(pgUrl);
    try {
      await db.ensureReady();
      assert.equal(db.getEngineKind(), 'postgres');
      const migrations = await db.getSchemaMigrations();
      assert.ok(migrations.some((m) => m.id === '2026-12-m2-hardening'));
      assert.ok(migrations.some((m) => m.id === '2026-12-m2.1-totp-replay-protection'));
      const snapshot = await db.exportLogicalBackup();
      assert.equal(snapshot.dbEngine, 'postgres');
      assert.equal(snapshot.secretsExcluded, true);
    } finally {
      await db.close();
    }
  }
);

after(async () => {
  await defaultDb.close();
});
