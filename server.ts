import 'dotenv/config';
import express, { type Request, type Response, type NextFunction } from 'express';
import crypto from 'crypto';
import path from 'path';
import fs from 'fs';
import { fileURLToPath } from 'url';
import { createServer as createViteServer } from 'vite';
import {
  AlreadyBootstrappedError,
  db as defaultDb,
  LastSystemAdminError,
  LoanFacDatabase,
  ResetTokenInvalidOrExpiredError,
  ZERO_COST_TOOL_REGISTER,
} from './server/db.ts';
import {
  constantTimeSecretEqual,
  decryptTotpSecret,
  encryptTotpSecret,
  HASH_ALGORITHM,
  hashPassword,
  isTotpEncryptionKeyConfigured,
  sha256Hex,
  TotpEncryptionConfigError,
  validateBootstrapSecretConfig,
  verifyPassword,
} from './server/crypto.ts';
import { buildOtpAuthUri, generateTotpSecret, verifyTotpCodeWithStep } from './server/totp.ts';
import {
  calculateCompleteness,
  calculateEMI,
  evaluateEligibility,
  generateDynamicChecklist,
  maskAadhaar,
  maskAccountNumber,
  maskPAN,
} from './src/shared/calculations.ts';
import {
  ALL_LOAN_PRODUCTS,
  DEVIATION_APPROVER_ROLES,
  USER_ROLE_LABELS,
  type ApplicationStatus,
  type DisbursementTranche,
  type DocumentItem,
  type EmploymentStatus,
  type ExternalCheckRecord,
  type Lead,
  type LoanApplication,
  type LoanProduct,
  type MockIntegrationTestMode,
  type OcrFieldExtraction,
  type SecuritySettings,
  type UserAccount,
  type UserAccountStatus,
  type UserRole,
  type WorkflowStageId,
} from './src/shared/types.ts';

interface SessionRecord {
  token?: string;
  tokenHash: string;
  userId: string;
  originAdminUserId?: string;
  createdAt: number;
  expiresAt: number;
  mfaVerified: boolean;
}

interface AuthedRequest extends Request {
  user?: UserAccount;
  session?: SessionRecord;
}

const COMMON_WEAK_PASSWORDS = new Set([
  'password',
  'password123',
  'password@123',
  'admin123',
  'admin@123',
  'administrator',
  '12345678',
  '123456789',
  '1234567890',
  'qwerty123',
  'qwerty@123',
  'welcome123',
  'welcome@123',
  'letmein123',
  'changeme123',
  'loanfac123',
  'loanfac@123',
  'p@ssw0rd',
  'p@ssword1',
  'pass@1234',
  'test@1234',
]);

const VALID_ROLES = Object.keys(USER_ROLE_LABELS) as UserRole[];
const VALID_USER_STATUSES: UserAccountStatus[] = ['ACTIVE', 'INACTIVE', 'SUSPENDED', 'LOCKED', 'ARCHIVED'];
const PRIVILEGED_MFA_ROLES: UserRole[] = [
  'SYSTEM_ADMIN',
  'CREDIT_MANAGER',
  'REGIONAL_MANAGER',
  'FINANCE_MANAGER',
  'AUDITOR',
];
const VALID_APPLICATION_STATUSES: ApplicationStatus[] = [
  'DRAFT',
  'SUBMITTED',
  'PENDING_KYC',
  'PENDING_DOCUMENTS',
  'OPERATIONS_REVIEW',
  'PENDING_CREDIT',
  'CREDIT_ASSESSMENT',
  'PENDING_LEGAL',
  'PENDING_TECHNICAL',
  'REFERRED_REWORK',
  'APPROVED',
  'CONDITIONAL_APPROVAL',
  'REJECTED',
  'SANCTIONED',
  'PENDING_DOCUMENTATION',
  'PENDING_DISBURSEMENT',
  'PARTIALLY_DISBURSED',
  'DISBURSED',
  'CANCELLED',
];
const RESTRICTED_WORKFLOW_JUMP_STATUSES: ApplicationStatus[] = [
  'APPROVED',
  'CONDITIONAL_APPROVAL',
  'SANCTIONED',
  'PARTIALLY_DISBURSED',
  'DISBURSED',
];
const MFA_POLICY_EXEMPT_PATHS = new Set([
  '/api/auth/me',
  '/api/auth/logout',
  '/api/auth/change-password',
  '/api/auth/mfa/enroll',
  '/api/auth/mfa/verify-enroll',
]);

function isReleaseBuild(): boolean {
  return process.env.NODE_ENV === 'production' || process.env.LOS_RELEASE_BUILD === 'true';
}

function isMfaRequiredForUser(user: UserAccount, settings: SecuritySettings): boolean {
  if (settings.mfaPolicy === 'ALL_USERS') return true;
  if (settings.mfaPolicy === 'PRIVILEGED_ROLES') {
    return PRIVILEGED_MFA_ROLES.includes(user.role);
  }
  return false;
}

function productPrefix(product: LoanProduct): string {
  if (product === 'LOAN_AGAINST_PROPERTY') return 'LAP';
  if (product === 'BUSINESS_LOAN') return 'BL';
  return 'PL';
}

function getRequestIp(req: Request): string {
  const fwd = req.headers['x-forwarded-for'];
  if (typeof fwd === 'string' && fwd.trim()) return fwd.split(',')[0].trim();
  return req.socket?.remoteAddress || '127.0.0.1';
}

function asyncHandler(
  fn: (req: AuthedRequest, res: Response, next: NextFunction) => Promise<void>
) {
  return (req: Request, res: Response, next: NextFunction): void => {
    Promise.resolve(fn(req as AuthedRequest, res, next)).catch((err) => {
      console.error('[LoanFAC API Error]', err instanceof Error ? err.message : 'Unexpected error');
      if (!res.headersSent) {
        res.status(500).json({ error: 'An unexpected server error occurred while processing the request.' });
      }
    });
  };
}

function validatePasswordPolicy(password: string, settings: SecuritySettings): string | null {
  if (typeof password !== 'string' || password.length < settings.minPasswordLength) {
    return `Password must be at least ${settings.minPasswordLength} characters long.`;
  }
  if (password.length > 128) {
    return 'Password must not exceed 128 characters.';
  }
  if (settings.requireUppercase && !/[A-Z]/.test(password)) {
    return 'Password must include at least one uppercase letter.';
  }
  if (settings.requireNumber && !/\d/.test(password)) {
    return 'Password must include at least one numeric digit.';
  }
  if (settings.requireSpecialChar && !/[^A-Za-z0-9]/.test(password)) {
    return 'Password must include at least one special character.';
  }
  if (settings.rejectCommonPasswords) {
    const lower = password.toLowerCase();
    const stripped = lower.replace(/[^a-z0-9]/g, '');
    if (COMMON_WEAK_PASSWORDS.has(lower) || COMMON_WEAK_PASSWORDS.has(stripped)) {
      return 'This password appears on the blocked common-password list. Choose a stronger passphrase.';
    }
  }
  return null;
}

function blockReadOnlyAuditor(req: AuthedRequest, res: Response, next: NextFunction): void {
  if (req.user?.role === 'AUDITOR') {
    res.status(403).json({ error: 'Auditor role is strictly read-only and cannot modify records.' });
    return;
  }
  next();
}

function canAccessApplication(user: UserAccount, app: LoanApplication): boolean {
  if (
    user.role === 'SYSTEM_ADMIN' ||
    user.role === 'AUDITOR' ||
    user.role === 'REGIONAL_MANAGER' ||
    user.role === 'FINANCE_MANAGER'
  ) {
    return true;
  }
  if (user.role === 'DSA_CONNECTOR') {
    return Boolean(user.dsaCode && app.sourcingPartnerCode === user.dsaCode);
  }
  if (!user.products.includes(app.product)) return false;
  if (user.region !== 'All' && user.region !== app.region) return false;
  return true;
}

function canAccessLead(user: UserAccount, lead: Lead): boolean {
  if (
    user.role === 'SYSTEM_ADMIN' ||
    user.role === 'AUDITOR' ||
    user.role === 'REGIONAL_MANAGER' ||
    user.role === 'BRANCH_MANAGER'
  ) {
    return true;
  }
  if (user.role === 'DSA_CONNECTOR') {
    return Boolean(user.dsaCode && lead.sourcingPartnerCode === user.dsaCode);
  }
  return user.products.includes(lead.product);
}

function maskApplicationForRole(app: LoanApplication, role: UserRole): LoanApplication {
  return {
    ...app,
    parties: app.parties.map((p) => ({
      ...p,
      pan: maskPAN(p.pan, role),
      aadhaar: maskAadhaar(p.aadhaar),
    })),
    bankAccounts: app.bankAccounts.map((b) => ({
      ...b,
      accountNumber: maskAccountNumber(b.accountNumber, role),
    })),
    disbursements: app.disbursements.map((d) => ({
      ...d,
      beneficiaryAccountNumber: maskAccountNumber(d.beneficiaryAccountNumber, role),
    })),
  };
}

function sanitizeCsvCell(val: unknown): string {
  let str = String(val ?? '');
  if (/^[=+\-@\t\r]/.test(str)) {
    str = `'${str}`;
  }
  return `"${str.replace(/"/g, '""')}"`;
}

export function createApp(database: LoanFacDatabase = defaultDb): express.Express {
  const db = database;
  const app = express();
  app.use(express.json({ limit: '5mb' }));

  async function issueSession(
    user: UserAccount,
    mfaVerified: boolean,
    originAdminUserId?: string,
    sourceIp?: string
  ): Promise<SessionRecord & { token: string }> {
    const settings = await db.getSecuritySettings();
    const ttlMs = Math.max(1, settings.sessionDurationMinutes) * 60 * 1000;
    const token = crypto.randomBytes(32).toString('hex');
    const tokenHash = sha256Hex(token);
    const now = Date.now();
    const expiresAt = now + ttlMs;
    await db.createSession({
      tokenHash,
      userId: user.id,
      originAdminUserId,
      mfaVerified,
      createdAt: new Date(now).toISOString(),
      expiresAt: new Date(expiresAt).toISOString(),
      sourceIp,
    });
    return {
      token,
      tokenHash,
      userId: user.id,
      originAdminUserId,
      createdAt: now,
      expiresAt,
      mfaVerified,
    };
  }

  async function revokeUserSessionsAndLog(
    userId: string,
    actor: { id: string; name: string; role: string },
    sourceIp: string,
    reason: string,
    targetIdentifier?: string
  ): Promise<number> {
    const count = await db.revokeAllSessionsForUser(userId);
    if (count > 0) {
      await db.addAuthEvent({
        eventType: 'SESSION_REVOKED',
        outcome: 'SUCCESS',
        actorId: actor.id,
        actorName: actor.name,
        actorRole: actor.role,
        targetUserId: userId,
        targetIdentifier,
        sourceIp,
        summary: `Revoked ${count} active session(s) for ${userId}: ${reason}`,
      });
    }
    return count;
  }

  async function verifyReauth(
    req: AuthedRequest,
    reauthPassword: string,
    actionLabel: string
  ): Promise<boolean> {
    const actor = req.user!;
    const cred = await db.getCredential(actor.id);
    if (!cred || !reauthPassword || !verifyPassword(reauthPassword, cred.saltHex, cred.passwordHash)) {
      await db.addAuthEvent({
        eventType: 'REAUTH_FAILED',
        outcome: 'FAILURE',
        actorId: actor.id,
        actorName: actor.name,
        actorRole: actor.role,
        targetUserId: actor.id,
        targetIdentifier: actor.email,
        sourceIp: getRequestIp(req),
        summary: `Re-authentication failed before sensitive action: ${actionLabel}.`,
      });
      return false;
    }
    await db.addAuthEvent({
      eventType: 'REAUTH_SUCCESS',
      outcome: 'SUCCESS',
      actorId: actor.id,
      actorName: actor.name,
      actorRole: actor.role,
      targetUserId: actor.id,
      targetIdentifier: actor.email,
      sourceIp: getRequestIp(req),
      summary: `Re-authentication verified for sensitive action: ${actionLabel}.`,
    });
    return true;
  }

  const requireAuth = asyncHandler(async (req: AuthedRequest, res: Response, next: NextFunction) => {
    const authHeader = req.headers.authorization;
    if (!authHeader || !authHeader.startsWith('Bearer ')) {
      res.status(401).json({ error: 'Authentication required. Unauthenticated requests are denied.' });
      return;
    }
    const rawToken = authHeader.slice(7).trim();
    if (!rawToken) {
      res.status(401).json({ error: 'Authentication required. Unauthenticated requests are denied.' });
      return;
    }
    const tokenHash = sha256Hex(rawToken);
    const dbSession = await db.getSessionByTokenHash(tokenHash);
    if (!dbSession || new Date(dbSession.expiresAt).getTime() <= Date.now()) {
      if (dbSession) {
        await db.deleteSessionByTokenHash(tokenHash);
      }
      res.status(401).json({ error: 'Session expired or invalid. Please sign in again.' });
      return;
    }
    const user = await db.getUserById(dbSession.userId);
    if (!user || user.status !== 'ACTIVE') {
      await db.deleteSessionByTokenHash(tokenHash);
      res.status(403).json({ error: 'Account is inactive, suspended, archived, or locked.' });
      return;
    }

    req.user = user;
    req.session = {
      tokenHash: dbSession.tokenHash,
      userId: dbSession.userId,
      originAdminUserId: dbSession.originAdminUserId,
      createdAt: new Date(dbSession.createdAt).getTime(),
      expiresAt: new Date(dbSession.expiresAt).getTime(),
      mfaVerified: dbSession.mfaVerified,
    };

    // Workstream 4.7: Server-side MFA policy enforcement on protected non-self-service endpoints
    if (!MFA_POLICY_EXEMPT_PATHS.has(req.path)) {
      const settings = await db.getSecuritySettings();
      if (isMfaRequiredForUser(user, settings) && (!user.mfaEnrolled || !dbSession.mfaVerified)) {
        res.status(403).json({
          error:
            'MFA enrollment and server-side verification are required by active Security Settings before accessing this resource.',
          mfaEnrollmentRequired: true,
        });
        return;
      }
    }

    next();
  });

  async function recordBootstrapRejection(
    ip: string,
    outcome: 'FAILURE' | 'BLOCKED',
    summary: string,
    targetIdentifier?: string
  ): Promise<void> {
    await db.addAuthEvent({
      eventType: 'BOOTSTRAP_REJECTED',
      outcome,
      actorId: 'ANONYMOUS',
      actorName: 'Unauthenticated Caller',
      actorRole: 'ANONYMOUS',
      targetIdentifier,
      sourceIp: ip,
      summary,
    });
    await db.addAudit({
      actorId: 'ANONYMOUS',
      actorName: 'Unauthenticated Caller',
      actorRole: 'SYSTEM_ADMIN',
      action: 'BOOTSTRAP_REJECTED',
      entityType: 'SECURITY',
      entityId: 'IAM_BOOTSTRAP',
      summary,
    });
  }

  // Health endpoint
  app.get('/api/health', (_req, res) => {
    res.json({ ok: true, service: 'LoanFAC LOS Server' });
  });

  // ==========================================
  // PUBLIC AUTH CONFIGURATION & ONE-TIME FIRST-ADMIN BOOTSTRAP (WORKSTREAM 1 / SECTION 25.1)
  // ==========================================
  app.get(
    '/api/auth/config',
    asyncHandler(async (_req, res) => {
      const [bootstrapped, securitySettings] = await Promise.all([
        db.isBootstrapped(),
        db.getSecuritySettings(),
      ]);
      const bootstrapCheck = validateBootstrapSecretConfig();
      // Never expose the user directory or credential metadata to unauthenticated callers
      res.json({
        bootstrapped,
        bootstrapSecretRequired: true,
        bootstrapSecretConfigured: bootstrapCheck.configured,
        bootstrapConfigError: bootstrapped ? undefined : bootstrapCheck.reason,
        totpEncryptionKeyConfigured: isTotpEncryptionKeyConfigured(),
        releaseBuild: isReleaseBuild(),
        dbEngine: db.getEngineKind(),
        environmentMode: 'LOCAL_ZERO_COST_DEV',
        securitySettings,
      });
    })
  );

  // IAM-BOOT-001..006 + Workstream 1: Mandatory secret, constant-time compare, atomic concurrency-safe bootstrap
  app.post(
    '/api/iam/bootstrap',
    asyncHandler(async (req, res) => {
      const ip = getRequestIp(req);
      const requestedEmail = typeof req.body?.email === 'string' ? req.body.email.trim().toLowerCase() : undefined;

      if (await db.isBootstrapped()) {
        await recordBootstrapRejection(
          ip,
          'BLOCKED',
          'Attempted to invoke initial administrator bootstrap after setup was permanently disabled.',
          requestedEmail
        );
        res.status(410).json({
          error:
            'Initial System Administrator bootstrap is permanently disabled. Additional administrators must be provisioned via System Administration -> User Management.',
        });
        return;
      }

      const bootstrapCheck = validateBootstrapSecretConfig();
      if (!bootstrapCheck.configured || !bootstrapCheck.secret) {
        await recordBootstrapRejection(
          ip,
          'BLOCKED',
          `First-administrator bootstrap blocked: ${bootstrapCheck.reason || 'LOS_BOOTSTRAP_SECRET not validly configured.'}`,
          requestedEmail
        );
        res.status(503).json({
          error: bootstrapCheck.reason || 'LOS_BOOTSTRAP_SECRET must be securely configured before bootstrap.',
        });
        return;
      }

      const candidateSecret = typeof req.body?.bootstrapSecret === 'string' ? req.body.bootstrapSecret.trim() : '';
      if (!candidateSecret || !constantTimeSecretEqual(candidateSecret, bootstrapCheck.secret)) {
        await recordBootstrapRejection(
          ip,
          'FAILURE',
          'First-administrator bootstrap rejected due to missing or invalid external bootstrap secret.',
          requestedEmail
        );
        res.status(403).json({ error: 'Invalid one-time bootstrap secret.' });
        return;
      }

      const userId = String(req.body?.userId || '').trim().toUpperCase();
      const name = String(req.body?.name || '').trim();
      const email = String(req.body?.email || '').trim().toLowerCase();
      const employeeId = String(req.body?.employeeId || '').trim() || 'EMP-ADMIN-001';
      const phone = String(req.body?.phone || '').trim();
      const branch = String(req.body?.branch || '').trim() || 'Head Office';
      const password = typeof req.body?.password === 'string' ? req.body.password : '';

      if (!/^[A-Z0-9][A-Z0-9_-]{2,31}$/.test(userId)) {
        await recordBootstrapRejection(ip, 'FAILURE', 'First-administrator bootstrap rejected: invalid User ID format.', email);
        res.status(400).json({
          error: 'User ID must be 3 to 32 characters using letters, numbers, hyphens, or underscores (e.g. ADMIN-001).',
        });
        return;
      }
      if (name.length < 2) {
        await recordBootstrapRejection(ip, 'FAILURE', 'First-administrator bootstrap rejected: missing administrator name.', email);
        res.status(400).json({ error: 'Full name is required.' });
        return;
      }
      if (!/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(email)) {
        await recordBootstrapRejection(ip, 'FAILURE', 'First-administrator bootstrap rejected: invalid email address.', email);
        res.status(400).json({ error: 'A valid corporate email address is required.' });
        return;
      }

      const settings = await db.getSecuritySettings();
      const policyError = validatePasswordPolicy(password, settings);
      if (policyError) {
        await recordBootstrapRejection(
          ip,
          'FAILURE',
          'First-administrator bootstrap rejected: password failed server-side complexity policy.',
          email
        );
        res.status(400).json({ error: policyError });
        return;
      }

      const now = new Date().toISOString();
      const adminUser: UserAccount = {
        id: userId,
        name,
        email,
        role: 'SYSTEM_ADMIN',
        employeeId,
        phone: phone || undefined,
        employmentStatus: 'ACTIVE_EMPLOYEE',
        location: branch,
        businessUnit: 'Information Security & System Administration',
        reportingManager: 'Governance Board',
        branch,
        region: 'All',
        products: [...ALL_LOAN_PRODUCTS],
        status: 'ACTIVE',
        mfaEnabled: false,
        mfaEnrolled: false,
        mustChangePassword: false,
        lastLoginAt: now,
        failedLoginCount: 0,
        isSynthetic: false,
        createdAt: now,
        updatedAt: now,
        approvalLimitLakhs: 0,
      };

      const { saltHex, hashHex } = hashPassword(password);
      try {
        await db.bootstrapFirstAdminAtomic(
          adminUser,
          {
            userId: adminUser.id,
            passwordHash: hashHex,
            saltHex,
            hashAlgorithm: HASH_ALGORITHM,
            totpSecret: null,
            totpEnrolled: false,
            changedAt: now,
          },
          {
            completed: true,
            completedAt: now,
            adminUserId: adminUser.id,
            bootstrapSecretUsed: true,
          }
        );
      } catch (err) {
        if (err instanceof AlreadyBootstrappedError) {
          await recordBootstrapRejection(
            ip,
            'BLOCKED',
            'Concurrent or duplicate first-administrator bootstrap attempt rejected atomically.',
            email
          );
          res.status(410).json({
            error:
              'Initial System Administrator bootstrap is permanently disabled. Additional administrators must be provisioned via System Administration -> User Management.',
          });
          return;
        }
        if (err instanceof Error && err.message.startsWith('DUPLICATE_ID:')) {
          res.status(409).json({ error: `User ID ${userId} already exists.` });
          return;
        }
        if (err instanceof Error && err.message.startsWith('DUPLICATE_EMAIL:')) {
          res.status(409).json({ error: `Email ${email} is already assigned to another account.` });
          return;
        }
        throw err;
      }

      await db.addAuthEvent({
        eventType: 'BOOTSTRAP_COMPLETED',
        outcome: 'SUCCESS',
        actorId: adminUser.id,
        actorName: adminUser.name,
        actorRole: adminUser.role,
        targetUserId: adminUser.id,
        targetIdentifier: adminUser.email,
        sourceIp: ip,
        summary: `First System Administrator (${adminUser.id}) provisioned atomically using external bootstrap secret. Bootstrap route permanently disabled.`,
      });
      await db.addAudit({
        actorId: adminUser.id,
        actorName: adminUser.name,
        actorRole: adminUser.role,
        action: 'FIRST_ADMIN_BOOTSTRAPPED',
        entityType: 'IAM',
        entityId: adminUser.id,
        summary: `Provisioned initial System Administrator ${adminUser.name} (${adminUser.id}) and permanently disabled bootstrap route.`,
      });

      const session = await issueSession(adminUser, !isMfaRequiredForUser(adminUser, settings), undefined, ip);
      res.status(201).json({
        token: session.token,
        user: adminUser,
        securitySettings: settings,
        bootstrapped: true,
        sessionExpiresAt: new Date(session.expiresAt).toISOString(),
      });
    })
  );

  // ==========================================
  // CREDENTIAL AUTHENTICATION, LOCKOUT & ENCRYPTED RFC 6238 TOTP MFA (WORKSTREAM 2 & 4)
  // ==========================================
  app.post(
    '/api/auth/login',
    asyncHandler(async (req, res) => {
      const ip = getRequestIp(req);
      if (!(await db.isBootstrapped())) {
        res.status(403).json({
          error: 'Initial System Administrator setup has not been completed. Complete bootstrap setup first.',
          bootstrapRequired: true,
        });
        return;
      }

      const identifier = String(req.body?.identifier || req.body?.email || '').trim();
      const password = typeof req.body?.password === 'string' ? req.body.password : '';
      const totpCode = typeof req.body?.totpCode === 'string' ? req.body.totpCode.trim() : '';

      if (!identifier || !password) {
        res.status(400).json({ error: 'User ID (or email) and password are required.' });
        return;
      }

      const settings = await db.getSecuritySettings();
      const user = await db.getUserByIdentifier(identifier);
      if (!user) {
        await db.addAuthEvent({
          eventType: 'LOGIN_FAILED',
          outcome: 'FAILURE',
          actorId: 'UNKNOWN',
          actorName: identifier,
          actorRole: 'UNKNOWN',
          targetIdentifier: identifier,
          sourceIp: ip,
          summary: 'Sign-in rejected: invalid user identifier or password.',
        });
        res.status(401).json({ error: 'Invalid credentials.' });
        return;
      }

      // Auto-release expired temporary lockout
      if (user.status === 'LOCKED' && user.lockedUntil && new Date(user.lockedUntil).getTime() <= Date.now()) {
        user.status = 'ACTIVE';
        user.lockedUntil = undefined;
        user.failedLoginCount = 0;
        await db.upsertUser(user);
      }

      if (user.status === 'LOCKED') {
        const untilNote = user.lockedUntil
          ? ` Lock expires at ${new Date(user.lockedUntil).toLocaleTimeString()}.`
          : '';
        await db.addAuthEvent({
          eventType: 'LOGIN_BLOCKED',
          outcome: 'BLOCKED',
          actorId: user.id,
          actorName: user.name,
          actorRole: user.role,
          targetUserId: user.id,
          targetIdentifier: user.email,
          sourceIp: ip,
          summary: 'Sign-in blocked because account is locked.',
        });
        res.status(403).json({
          error: `Account is locked due to failed sign-in attempts or administrative action.${untilNote} Contact System Administrator to unlock.`,
        });
        return;
      }

      if (user.status !== 'ACTIVE') {
        await db.addAuthEvent({
          eventType: 'LOGIN_BLOCKED',
          outcome: 'BLOCKED',
          actorId: user.id,
          actorName: user.name,
          actorRole: user.role,
          targetUserId: user.id,
          targetIdentifier: user.email,
          sourceIp: ip,
          summary: `Sign-in blocked: account status is ${user.status}.`,
        });
        res.status(403).json({ error: `Account is ${user.status.toLowerCase()} and cannot authenticate.` });
        return;
      }

      const cred = await db.getCredential(user.id);
      if (!cred || !verifyPassword(password, cred.saltHex, cred.passwordHash)) {
        const attempts = (user.failedLoginCount || 0) + 1;
        user.failedLoginCount = attempts;
        const maxAttempts = Math.max(3, settings.maxFailedLoginAttempts);
        if (attempts >= maxAttempts) {
          user.status = 'LOCKED';
          user.lockedUntil = new Date(Date.now() + settings.lockoutDurationMinutes * 60 * 1000).toISOString();
          await db.upsertUser(user);
          await revokeUserSessionsAndLog(
            user.id,
            { id: user.id, name: user.name, role: user.role },
            ip,
            `Automatic account lockout after ${attempts} consecutive failed password attempts.`,
            user.email
          );
          await db.addAuthEvent({
            eventType: 'ACCOUNT_LOCKED',
            outcome: 'BLOCKED',
            actorId: user.id,
            actorName: user.name,
            actorRole: user.role,
            targetUserId: user.id,
            targetIdentifier: user.email,
            sourceIp: ip,
            summary: `Account locked for ${settings.lockoutDurationMinutes} minutes after ${attempts} consecutive failed password attempts.`,
          });
          await db.addAudit({
            actorId: user.id,
            actorName: user.name,
            actorRole: user.role,
            action: 'ACCOUNT_LOCKED',
            entityType: 'SECURITY',
            entityId: user.id,
            summary: `Automatic lockout after ${attempts} failed authentication attempts.`,
          });
          res.status(403).json({
            error: `Account locked for ${settings.lockoutDurationMinutes} minutes after ${attempts} failed attempts.`,
          });
          return;
        }
        await db.upsertUser(user);
        await db.addAuthEvent({
          eventType: 'LOGIN_FAILED',
          outcome: 'FAILURE',
          actorId: user.id,
          actorName: user.name,
          actorRole: user.role,
          targetUserId: user.id,
          targetIdentifier: user.email,
          sourceIp: ip,
          summary: `Invalid credential attempt (${attempts}/${maxAttempts}).`,
        });
        res.status(401).json({ error: `Invalid credentials. (${attempts}/${maxAttempts} failed attempts)` });
        return;
      }

      // Real RFC 6238 TOTP MFA verification with AES-256-GCM decrypted secret at rest
      let mfaVerified = false;
      if (cred.totpEnrolled && cred.totpSecret) {
        if (!totpCode) {
          res.status(401).json({
            error: 'Enter the 6-digit verification code from your enrolled authenticator app.',
            mfaRequired: true,
          });
          return;
        }
        let decryptedTotpSecret: string;
        try {
          decryptedTotpSecret = decryptTotpSecret(cred.totpSecret, user.id);
        } catch (err) {
          await db.addAuthEvent({
            eventType: 'MFA_DECRYPT_FAILED',
            outcome: 'BLOCKED',
            actorId: user.id,
            actorName: user.name,
            actorRole: user.role,
            targetUserId: user.id,
            targetIdentifier: user.email,
            sourceIp: ip,
            summary: 'MFA verification failed securely: TOTP encryption key missing/invalid or stored ciphertext failed authentication.',
          });
          res.status(503).json({
            error:
              err instanceof TotpEncryptionConfigError
                ? err.message
                : 'TOTP MFA verification unavailable due to encryption key configuration error.',
          });
          return;
        }

        const totpResult = verifyTotpCodeWithStep(decryptedTotpSecret, totpCode);
        if (!totpResult.valid || totpResult.matchedStep === null) {
          await db.addAuthEvent({
            eventType: 'MFA_FAILED',
            outcome: 'FAILURE',
            actorId: user.id,
            actorName: user.name,
            actorRole: user.role,
            targetUserId: user.id,
            targetIdentifier: user.email,
            sourceIp: ip,
            summary: 'RFC 6238 TOTP MFA verification failed during sign-in.',
          });
          res.status(401).json({
            error: 'Invalid or expired 6-digit authenticator code.',
            mfaRequired: true,
          });
          return;
        }
        const claimed = await db.consumeTotpTimeStepAtomic(user.id, totpResult.matchedStep);
        if (!claimed) {
          await db.addAuthEvent({
            eventType: 'MFA_REPLAY_BLOCKED',
            outcome: 'BLOCKED',
            actorId: user.id,
            actorName: user.name,
            actorRole: user.role,
            targetUserId: user.id,
            targetIdentifier: user.email,
            sourceIp: ip,
            summary: 'Blocked replayed RFC 6238 TOTP time-step during sign-in.',
          });
          res.status(401).json({
            error: 'This 6-digit authenticator code has already been used. Wait for the next 30-second code and try again.',
            mfaRequired: true,
          });
          return;
        }
        mfaVerified = true;
        await db.addAuthEvent({
          eventType: 'MFA_VERIFIED',
          outcome: 'SUCCESS',
          actorId: user.id,
          actorName: user.name,
          actorRole: user.role,
          targetUserId: user.id,
          targetIdentifier: user.email,
          sourceIp: ip,
          summary: 'RFC 6238 TOTP factor verified on server during sign-in.',
        });
      }

      const now = new Date().toISOString();
      user.failedLoginCount = 0;
      user.lockedUntil = undefined;
      user.lastLoginAt = now;
      user.mfaEnrolled = Boolean(cred.totpEnrolled);
      user.mfaEnabled = Boolean(cred.totpEnrolled);
      await db.upsertUser(user);

      const mfaRequiredByPolicy = isMfaRequiredForUser(user, settings);
      const session = await issueSession(user, cred.totpEnrolled ? mfaVerified : !mfaRequiredByPolicy, undefined, ip);
      await db.addAuthEvent({
        eventType: 'LOGIN_SUCCESS',
        outcome: 'SUCCESS',
        actorId: user.id,
        actorName: user.name,
        actorRole: user.role,
        targetUserId: user.id,
        targetIdentifier: user.email,
        sourceIp: ip,
        summary: `Authenticated as ${USER_ROLE_LABELS[user.role]} (${user.branch})${cred.totpEnrolled ? ' with TOTP MFA' : ''}.`,
      });
      await db.addAudit({
        actorId: user.id,
        actorName: user.name,
        actorRole: user.role,
        action: 'USER_SIGN_IN',
        entityType: 'AUTH',
        entityId: user.id,
        summary: `Authenticated as ${user.role} (${user.branch}).`,
      });

      const mfaEnrollmentRequired = mfaRequiredByPolicy && !cred.totpEnrolled;

      res.json({
        token: session.token,
        user,
        securitySettings: settings,
        mustChangePassword: Boolean(user.mustChangePassword),
        mfaRecommendedByPolicy: mfaEnrollmentRequired,
        mfaEnrollmentRequired,
        sessionExpiresAt: new Date(session.expiresAt).toISOString(),
      });
    })
  );

  app.post(
    '/api/auth/change-password',
    requireAuth,
    asyncHandler(async (req: AuthedRequest, res) => {
      const user = req.user!;
      const ip = getRequestIp(req);
      const currentPassword = typeof req.body?.currentPassword === 'string' ? req.body.currentPassword : '';
      const newPassword = typeof req.body?.newPassword === 'string' ? req.body.newPassword : '';

      const cred = await db.getCredential(user.id);
      if (!cred || !verifyPassword(currentPassword, cred.saltHex, cred.passwordHash)) {
        res.status(401).json({ error: 'Current password verification failed.' });
        return;
      }

      const settings = await db.getSecuritySettings();
      const policyError = validatePasswordPolicy(newPassword, settings);
      if (policyError) {
        res.status(400).json({ error: policyError });
        return;
      }
      if (verifyPassword(newPassword, cred.saltHex, cred.passwordHash)) {
        res.status(400).json({ error: 'New password must be different from your current password.' });
        return;
      }

      const now = new Date().toISOString();
      const { saltHex, hashHex } = hashPassword(newPassword);
      await db.upsertCredential({
        userId: user.id,
        passwordHash: hashHex,
        saltHex,
        hashAlgorithm: HASH_ALGORITHM,
        totpSecret: cred.totpSecret,
        totpEnrolled: cred.totpEnrolled,
        changedAt: now,
      });

      user.mustChangePassword = false;
      await db.upsertUser(user);

      // Workstream 2.7: Revoke all existing sessions and rotate caller session token
      const sessionsRevoked = await revokeUserSessionsAndLog(
        user.id,
        { id: user.id, name: user.name, role: user.role },
        ip,
        'Password changed by user; all prior sessions revoked.',
        user.email
      );
      const rotatedSession = await issueSession(
        user,
        Boolean(req.session?.mfaVerified),
        req.session?.originAdminUserId,
        ip
      );

      await db.addAuthEvent({
        eventType: 'PASSWORD_CHANGED',
        outcome: 'SUCCESS',
        actorId: user.id,
        actorName: user.name,
        actorRole: user.role,
        targetUserId: user.id,
        targetIdentifier: user.email,
        sourceIp: ip,
        summary: `User changed own account password (hash replaced; ${sessionsRevoked} prior session(s) revoked).`,
      });
      await db.addAudit({
        actorId: user.id,
        actorName: user.name,
        actorRole: user.role,
        action: 'PASSWORD_CHANGED',
        entityType: 'SECURITY',
        entityId: user.id,
        summary: `Account password updated by ${user.name}; existing sessions revoked and token rotated.`,
      });

      res.json({
        ok: true,
        user,
        token: rotatedSession.token,
        sessionExpiresAt: new Date(rotatedSession.expiresAt).toISOString(),
        sessionsRevoked,
      });
    })
  );

  // IAM-CRED-004 + Workstream 3: Atomic single-use expiring password reset redemption
  app.post(
    '/api/auth/complete-password-reset',
    asyncHandler(async (req, res) => {
      const ip = getRequestIp(req);
      const identifier = String(req.body?.identifier || '').trim();
      const resetToken = String(req.body?.resetToken || '').trim();
      const newPassword = typeof req.body?.newPassword === 'string' ? req.body.newPassword : '';

      if (!identifier || !resetToken || !newPassword) {
        res.status(400).json({ error: 'User ID/email, reset token, and new password are required.' });
        return;
      }

      const UNIFORM_RESET_ERROR = 'Password reset token is invalid, expired, or has already been used.';

      const settings = await db.getSecuritySettings();
      const policyError = validatePasswordPolicy(newPassword, settings);
      if (policyError) {
        res.status(400).json({ error: policyError });
        return;
      }

      const user = await db.getUserByIdentifier(identifier);
      if (!user || user.status === 'INACTIVE' || user.status === 'SUSPENDED' || user.status === 'ARCHIVED') {
        await db.addAuthEvent({
          eventType: 'PASSWORD_RESET_COMPLETED',
          outcome: 'BLOCKED',
          actorId: user?.id || 'UNKNOWN',
          actorName: user?.name || 'Unknown Caller',
          actorRole: user?.role || 'UNKNOWN',
          targetUserId: user?.id,
          targetIdentifier: identifier,
          sourceIp: ip,
          summary: 'Rejected password reset completion attempt (invalid identifier or ineligible account status).',
        });
        res.status(400).json({ error: UNIFORM_RESET_ERROR });
        return;
      }

      const tokenHash = sha256Hex(resetToken);
      const nowIso = new Date().toISOString();
      const { saltHex, hashHex } = hashPassword(newPassword);

      let result: { resetRecord: { initiatedByName: string }; user: UserAccount; revokedSessions: number };
      try {
        result = await db.consumePasswordResetAtomic({
          userId: user.id,
          tokenHash,
          nowIso,
          passwordHash: hashHex,
          saltHex,
          hashAlgorithm: HASH_ALGORITHM,
        });
      } catch (err) {
        if (err instanceof ResetTokenInvalidOrExpiredError) {
          await db.addAuthEvent({
            eventType: 'PASSWORD_RESET_COMPLETED',
            outcome: 'FAILURE',
            actorId: user.id,
            actorName: user.name,
            actorRole: user.role,
            targetUserId: user.id,
            targetIdentifier: user.email,
            sourceIp: ip,
            summary: 'Rejected password reset completion (token invalid, expired, or already redeemed).',
          });
          res.status(400).json({ error: UNIFORM_RESET_ERROR });
          return;
        }
        throw err;
      }

      if (result.revokedSessions > 0) {
        await db.addAuthEvent({
          eventType: 'SESSION_REVOKED',
          outcome: 'SUCCESS',
          actorId: result.user.id,
          actorName: result.user.name,
          actorRole: result.user.role,
          targetUserId: result.user.id,
          targetIdentifier: result.user.email,
          sourceIp: ip,
          summary: `Revoked ${result.revokedSessions} existing session(s) upon password reset completion.`,
        });
      }

      await db.addAuthEvent({
        eventType: 'PASSWORD_RESET_COMPLETED',
        outcome: 'SUCCESS',
        actorId: result.user.id,
        actorName: result.user.name,
        actorRole: result.user.role,
        targetUserId: result.user.id,
        targetIdentifier: result.user.email,
        sourceIp: ip,
        summary: `Completed single-use password reset (initiated by ${result.resetRecord.initiatedByName}). Prior hash replaced and sessions revoked.`,
      });
      await db.addAudit({
        actorId: result.user.id,
        actorName: result.user.name,
        actorRole: result.user.role,
        action: 'PASSWORD_RESET_COMPLETED',
        entityType: 'SECURITY',
        entityId: result.user.id,
        summary: `Completed single-use password reset for ${result.user.id}.`,
      });

      res.json({ ok: true, message: 'Password updated successfully. You may now sign in with your new password.' });
    })
  );

  // IAM-AUTH-003 + Workstream 2: AES-256-GCM Encrypted RFC 6238 TOTP MFA Enrollment, Verification & Disable
  app.post(
    '/api/auth/mfa/enroll',
    requireAuth,
    asyncHandler(async (req: AuthedRequest, res) => {
      const user = req.user!;
      const cred = await db.getCredential(user.id);
      if (!cred) {
        res.status(400).json({ error: 'Account must have a password credential before enrolling TOTP MFA.' });
        return;
      }
      const secret = generateTotpSecret();
      let encryptedSecret: string;
      try {
        encryptedSecret = encryptTotpSecret(secret, user.id);
      } catch (err) {
        res.status(503).json({
          error:
            err instanceof TotpEncryptionConfigError
              ? err.message
              : 'TOTP enrollment unavailable: encryption key is not validly configured.',
        });
        return;
      }

      await db.updateTotp(user.id, encryptedSecret, false);
      const otpauthUri = buildOtpAuthUri(user.email, secret, 'LoanFAC LOS');
      res.json({
        secret,
        otpauthUri,
        issuer: 'LoanFAC LOS',
        accountLabel: user.email,
        digits: 6,
        periodSeconds: 30,
      });
    })
  );

  app.post(
    '/api/auth/mfa/verify-enroll',
    requireAuth,
    asyncHandler(async (req: AuthedRequest, res) => {
      const user = req.user!;
      const ip = getRequestIp(req);
      const totpCode = String(req.body?.totpCode || '').trim();
      const cred = await db.getCredential(user.id);
      if (!cred || !cred.totpSecret) {
        res.status(400).json({ error: 'No pending TOTP enrollment secret found. Start enrollment first.' });
        return;
      }

      let decryptedSecret: string;
      try {
        decryptedSecret = decryptTotpSecret(cred.totpSecret, user.id);
      } catch (err) {
        await db.addAuthEvent({
          eventType: 'MFA_DECRYPT_FAILED',
          outcome: 'BLOCKED',
          actorId: user.id,
          actorName: user.name,
          actorRole: user.role,
          targetUserId: user.id,
          targetIdentifier: user.email,
          sourceIp: ip,
          summary: 'TOTP enrollment verification failed securely due to encryption key or ciphertext authentication error.',
        });
        res.status(503).json({
          error:
            err instanceof TotpEncryptionConfigError
              ? err.message
              : 'TOTP enrollment verification unavailable due to encryption key configuration error.',
        });
        return;
      }

      const totpResult = verifyTotpCodeWithStep(decryptedSecret, totpCode);
      if (!totpResult.valid || totpResult.matchedStep === null) {
        await db.addAuthEvent({
          eventType: 'MFA_FAILED',
          outcome: 'FAILURE',
          actorId: user.id,
          actorName: user.name,
          actorRole: user.role,
          targetUserId: user.id,
          targetIdentifier: user.email,
          sourceIp: ip,
          summary: 'TOTP enrollment confirmation rejected due to invalid 6-digit authenticator code.',
        });
        res.status(401).json({ error: 'Invalid 6-digit authenticator code. Verify your device clock and try again.' });
        return;
      }

      const claimed = await db.consumeTotpTimeStepAtomic(user.id, totpResult.matchedStep);
      if (!claimed) {
        await db.addAuthEvent({
          eventType: 'MFA_REPLAY_BLOCKED',
          outcome: 'BLOCKED',
          actorId: user.id,
          actorName: user.name,
          actorRole: user.role,
          targetUserId: user.id,
          targetIdentifier: user.email,
          sourceIp: ip,
          summary: 'Blocked replayed RFC 6238 TOTP time-step during MFA enrollment confirmation.',
        });
        res.status(401).json({
          error: 'This 6-digit authenticator code has already been used. Wait for the next 30-second code and try again.',
        });
        return;
      }

      await db.updateTotp(user.id, cred.totpSecret, true);
      const updatedUser = (await db.getUserById(user.id))!;

      // Revoke older pre-MFA sessions and issue a fresh MFA-verified session
      await revokeUserSessionsAndLog(
        user.id,
        { id: user.id, name: user.name, role: user.role },
        ip,
        'TOTP MFA enrolled; pre-MFA sessions revoked.',
        user.email
      );
      const nextSession = await issueSession(updatedUser, true, req.session?.originAdminUserId, ip);

      await db.addAuthEvent({
        eventType: 'MFA_ENROLLED',
        outcome: 'SUCCESS',
        actorId: user.id,
        actorName: user.name,
        actorRole: user.role,
        targetUserId: user.id,
        targetIdentifier: user.email,
        sourceIp: ip,
        summary: 'Enrolled and verified RFC 6238 TOTP authenticator factor (AES-256-GCM encrypted at rest).',
      });
      await db.addAudit({
        actorId: user.id,
        actorName: user.name,
        actorRole: user.role,
        action: 'TOTP_MFA_ENROLLED',
        entityType: 'SECURITY',
        entityId: user.id,
        summary: `Activated RFC 6238 TOTP MFA for ${user.name} (${user.id}).`,
      });

      res.json({
        ok: true,
        user: updatedUser,
        token: nextSession.token,
        sessionExpiresAt: new Date(nextSession.expiresAt).toISOString(),
      });
    })
  );

  app.post(
    '/api/auth/mfa/disable',
    requireAuth,
    asyncHandler(async (req: AuthedRequest, res) => {
      const user = req.user!;
      const ip = getRequestIp(req);
      const settings = await db.getSecuritySettings();
      if (isMfaRequiredForUser(user, settings)) {
        res.status(403).json({
          error: `MFA cannot be disabled because active Security Settings (${settings.mfaPolicy}) mandate MFA for your role.`,
        });
        return;
      }

      const reauthPassword = typeof req.body?.reauthPassword === 'string' ? req.body.reauthPassword : '';
      if (!(await verifyReauth(req, reauthPassword, 'Disable TOTP MFA'))) {
        res.status(401).json({ error: 'Re-authentication failed. Confirm your current password to disable MFA.' });
        return;
      }

      await db.updateTotp(user.id, null, false);
      const updatedUser = (await db.getUserById(user.id))!;

      await revokeUserSessionsAndLog(
        user.id,
        { id: user.id, name: user.name, role: user.role },
        ip,
        'TOTP MFA disabled; existing sessions revoked and token rotated.',
        user.email
      );
      const nextSession = await issueSession(updatedUser, true, req.session?.originAdminUserId, ip);

      await db.addAuthEvent({
        eventType: 'MFA_DISABLED',
        outcome: 'SUCCESS',
        actorId: user.id,
        actorName: user.name,
        actorRole: user.role,
        targetUserId: user.id,
        targetIdentifier: user.email,
        sourceIp: ip,
        summary: 'Disabled RFC 6238 TOTP MFA after password re-authentication.',
      });
      await db.addAudit({
        actorId: user.id,
        actorName: user.name,
        actorRole: user.role,
        action: 'TOTP_MFA_DISABLED',
        entityType: 'SECURITY',
        entityId: user.id,
        summary: `Disabled TOTP MFA for ${user.name} (${user.id}).`,
      });

      res.json({
        ok: true,
        user: updatedUser,
        token: nextSession.token,
        sessionExpiresAt: new Date(nextSession.expiresAt).toISOString(),
      });
    })
  );

  // IAM-AUTH-005 + Workstream 4.5: Strictly gated local-test-only role simulation (disabled in release builds)
  app.post(
    '/api/auth/switch-role',
    requireAuth,
    asyncHandler(async (req: AuthedRequest, res) => {
      const settings = await db.getSecuritySettings();
      if (isReleaseBuild() || !settings.allowTestRoleSimulation) {
        res.status(403).json({
          error: isReleaseBuild()
            ? 'Role simulation is permanently disabled in release/production builds.'
            : 'Unrestricted role switching is disabled. Enable Local Test Role Simulation in System Administration -> Security Settings (local non-release builds only).',
        });
        return;
      }

      const originAdminId = req.session?.originAdminUserId || (req.user?.role === 'SYSTEM_ADMIN' ? req.user.id : undefined);
      if (!originAdminId) {
        res.status(403).json({ error: 'Only an authenticated System Administrator may invoke local test role simulation.' });
        return;
      }

      const targetUserId = typeof req.body?.userId === 'string' ? req.body.userId : '';
      const targetUser = await db.getUserById(targetUserId);
      if (!targetUser) {
        res.status(404).json({ error: 'Target user not found.' });
        return;
      }
      if (targetUser.status !== 'ACTIVE') {
        res.status(403).json({ error: `Cannot simulate ${targetUser.name}: account is ${targetUser.status}.` });
        return;
      }

      if (req.session) {
        await db.deleteSessionByTokenHash(req.session.tokenHash);
      }
      const nextSession = await issueSession(
        targetUser,
        Boolean(req.session?.mfaVerified),
        targetUser.id === originAdminId ? undefined : originAdminId,
        getRequestIp(req)
      );

      await db.addAuthEvent({
        eventType: 'ROLE_SIMULATION_SWITCH',
        outcome: 'SUCCESS',
        actorId: originAdminId,
        actorName: req.user!.name,
        actorRole: req.user!.role,
        targetUserId: targetUser.id,
        targetIdentifier: targetUser.email,
        sourceIp: getRequestIp(req),
        summary: `Local test role simulation switched active persona to ${targetUser.name} (${targetUser.role}).`,
      });
      await db.addAudit({
        actorId: originAdminId,
        actorName: req.user!.name,
        actorRole: req.user!.role,
        action: 'ROLE_SIMULATION_SWITCH',
        entityType: 'SECURITY',
        entityId: targetUser.id,
        summary: `Local test role simulation to ${targetUser.name} (${targetUser.role}).`,
      });

      res.json({
        token: nextSession.token,
        user: targetUser,
        simulatingFromAdmin: targetUser.id !== originAdminId,
        originAdminUserId: targetUser.id !== originAdminId ? originAdminId : undefined,
        sessionExpiresAt: new Date(nextSession.expiresAt).toISOString(),
      });
    })
  );

  app.post(
    '/api/auth/logout',
    requireAuth,
    asyncHandler(async (req: AuthedRequest, res) => {
      const user = req.user!;
      if (req.session) {
        await db.deleteSessionByTokenHash(req.session.tokenHash);
      }
      await db.addAuthEvent({
        eventType: 'LOGOUT',
        outcome: 'SUCCESS',
        actorId: user.id,
        actorName: user.name,
        actorRole: user.role,
        targetUserId: user.id,
        targetIdentifier: user.email,
        sourceIp: getRequestIp(req),
        summary: 'User signed out and server session was invalidated.',
      });
      res.json({ ok: true });
    })
  );

  app.get(
    '/api/auth/me',
    requireAuth,
    asyncHandler(async (req: AuthedRequest, res) => {
      const settings = await db.getSecuritySettings();
      const canSimulate =
        !isReleaseBuild() &&
        settings.allowTestRoleSimulation &&
        Boolean(req.user?.role === 'SYSTEM_ADMIN' || req.session?.originAdminUserId);
      const simulationUsers = canSimulate
        ? (await db.getUsers())
            .filter((u) => u.status === 'ACTIVE')
            .map((u) => ({
              id: u.id,
              name: u.name,
              email: u.email,
              role: u.role,
              branch: u.branch,
              isSynthetic: u.isSynthetic,
            }))
        : [];
      const mfaEnrollmentRequired =
        isMfaRequiredForUser(req.user!, settings) && (!req.user!.mfaEnrolled || !req.session?.mfaVerified);
      res.json({
        user: req.user,
        securitySettings: settings,
        simulatingFromAdmin: Boolean(req.session?.originAdminUserId),
        originAdminUserId: req.session?.originAdminUserId,
        simulationUsers,
        mfaEnrollmentRequired,
        releaseBuild: isReleaseBuild(),
        totpEncryptionKeyConfigured: isTotpEncryptionKeyConfigured(),
        sessionExpiresAt: req.session ? new Date(req.session.expiresAt).toISOString() : undefined,
      });
    })
  );

  // ==========================================
  // DASHBOARD & MIS
  // ==========================================
  app.get(
    '/api/dashboard',
    requireAuth,
    asyncHandler(async (req: AuthedRequest, res) => {
      const user = req.user!;
      const [allLeads, allApps, allPolicies, allOpenDecisions] = await Promise.all([
        db.getLeads(),
        db.getApplications(),
        db.getPolicies(),
        db.getOpenDecisions(),
      ]);

      const policyMap = new Map(allPolicies.map((p) => [p.product, p]));
      const scopedLeads = allLeads.filter((l) => canAccessLead(user, l));
      const scopedApps = allApps.filter((a) => canAccessApplication(user, a));

      const totalSanctionedAmount = scopedApps.reduce((s, a) => s + (a.sanction?.sanctionedAmount || 0), 0);
      const totalDisbursedAmount = scopedApps.reduce(
        (s, a) =>
          s +
          a.disbursements
            .filter((d) => d.status === 'DISBURSED')
            .reduce((ds, d) => ds + d.amount, 0),
        0
      );
      const totalRequestedVolume = scopedApps.reduce((s, a) => s + a.requestedAmount, 0);

      const now = Date.now();
      const slaBreaches = scopedApps.filter(
        (a) =>
          !['DISBURSED', 'REJECTED', 'CANCELLED'].includes(a.status) &&
          new Date(a.slaDueAt).getTime() < now
      ).length;

      const pendingDocsCount = scopedApps.reduce(
        (s, a) => s + a.documents.filter((d) => d.status === 'DEFICIENT' || d.status === 'PENDING').length,
        0
      );

      const ocrMismatchesOpen = scopedApps.reduce(
        (s, a) =>
          s +
          a.documents.reduce(
            (ds, doc) => ds + doc.ocrExtractions.filter((e) => e.mismatch && !e.resolved).length,
            0
          ),
        0
      );

      const pendingLegal = scopedApps.filter((a) => {
        const pol = policyMap.get(a.product);
        if (pol && !pol.requireLegalTechnical) return false;
        return a.legalAssessment.status === 'PENDING' || a.legalAssessment.status === 'IN_PROGRESS';
      }).length;

      const pendingTechnical = scopedApps.filter((a) => {
        const pol = policyMap.get(a.product);
        if (pol && !pol.requireLegalTechnical) return false;
        return a.technicalAssessment.status === 'PENDING' || a.technicalAssessment.status === 'IN_PROGRESS';
      }).length;

      const pendingDisbursementApproval = scopedApps.reduce(
        (s, a) => s + a.disbursements.filter((d) => d.status === 'PENDING_FINANCE_APPROVAL').length,
        0
      );

      const openDeviationsCount = scopedApps.filter((a) => {
        const pol = policyMap.get(a.product);
        if (!pol) return false;
        const ev = evaluateEligibility(a, pol);
        return ev.sanctionLockedByDeviation && a.status !== 'REJECTED' && a.status !== 'CANCELLED';
      }).length;

      const byProduct = ALL_LOAN_PRODUCTS.map((prod) => {
        const items = scopedApps.filter((a) => a.product === prod);
        return {
          product: prod,
          count: items.length,
          requestedVolume: items.reduce((s, a) => s + a.requestedAmount, 0),
          sanctionedVolume: items.reduce((s, a) => s + (a.sanction?.sanctionedAmount || 0), 0),
        };
      });

      const channelMap = new Map<string, { channel: string; leads: number; applications: number; volume: number }>();
      for (const ch of ['DSA', 'DST', 'Direct', 'Connector', 'Others']) {
        channelMap.set(ch, { channel: ch, leads: 0, applications: 0, volume: 0 });
      }
      scopedLeads.forEach((l) => {
        const row = channelMap.get(l.sourcingChannel);
        if (row) row.leads += 1;
      });
      scopedApps.forEach((a) => {
        const row = channelMap.get(a.sourcingChannel);
        if (row) {
          row.applications += 1;
          row.volume += a.requestedAmount;
        }
      });

      const funnel = [
        { stage: 'Leads Captured', count: scopedLeads.length },
        { stage: 'Applications Created', count: scopedApps.length },
        { stage: 'Ops & KYC Verified', count: scopedApps.filter((a) => a.currentStage >= 5).length },
        { stage: 'Credit Underwriting', count: scopedApps.filter((a) => a.currentStage >= 6).length },
        { stage: 'Sanctioned', count: scopedApps.filter((a) => Boolean(a.sanction)).length },
        {
          stage: 'Disbursed / Partial',
          count: scopedApps.filter((a) => a.status === 'PARTIALLY_DISBURSED' || a.status === 'DISBURSED').length,
        },
      ];

      const openDecisionsPending = allOpenDecisions.filter((d) => d.status === 'PENDING_SIGN_OFF').length;

      res.json({
        kpis: {
          totalLeads: scopedLeads.length,
          convertedLeads: scopedLeads.filter((l) => l.status === 'CONVERTED').length,
          totalApplications: scopedApps.length,
          totalRequestedVolume,
          totalSanctionedAmount,
          totalDisbursedAmount,
          slaBreaches,
          pendingDocsCount,
          ocrMismatchesOpen,
          pendingLegal,
          pendingTechnical,
          pendingDisbursementApproval,
          openDeviationsCount,
          openDecisionsPending,
        },
        byProduct,
        byChannel: Array.from(channelMap.values()),
        funnel,
        recentApplications: scopedApps.slice(0, 8).map((a) => maskApplicationForRole(a, user.role)),
      });
    })
  );

  // Audited CSV Report Export with PII Masking
  app.get(
    '/api/reports/export',
    requireAuth,
    asyncHandler(async (req: AuthedRequest, res) => {
      const user = req.user!;
      if (user.role === 'DSA_CONNECTOR') {
        res.status(403).json({ error: 'External DSA/Connector accounts are not authorised to export MIS reports.' });
        return;
      }
      const allApps = await db.getApplications();
      const scopedApps = allApps
        .filter((a) => canAccessApplication(user, a))
        .map((a) => maskApplicationForRole(a, user.role));

      const headers = [
        'Application ID',
        'Product',
        'Applicant Name',
        'PAN (Masked)',
        'Branch',
        'Sourcing Channel',
        'Status',
        'Requested Amount (INR)',
        'Sanctioned Amount (INR)',
        'Disbursed Amount (INR)',
        'Legal Status',
        'Technical Status',
        'SLA Due',
      ];

      const rows = scopedApps.map((a) => {
        const disbursed = a.disbursements
          .filter((d) => d.status === 'DISBURSED')
          .reduce((s, d) => s + d.amount, 0);
        return [
          a.id,
          a.product,
          a.parties[0]?.fullName || '',
          a.parties[0]?.pan || '',
          a.branch,
          a.sourcingChannel,
          a.status,
          a.requestedAmount,
          a.sanction?.sanctionedAmount || 0,
          disbursed,
          a.legalAssessment.status,
          a.technicalAssessment.status,
          a.slaDueAt,
        ]
          .map(sanitizeCsvCell)
          .join(',');
      });

      const csv = [headers.map(sanitizeCsvCell).join(','), ...rows].join('\n');

      await db.addAudit({
        actorId: user.id,
        actorName: user.name,
        actorRole: user.role,
        action: 'MIS_REPORT_EXPORTED',
        entityType: 'REPORT',
        entityId: 'MIS-PORTFOLIO-CSV',
        summary: `Exported ${scopedApps.length} role-scoped records to CSV with PII masking applied.`,
      });

      res.setHeader('Content-Type', 'text/csv; charset=utf-8');
      res.setHeader('Content-Disposition', 'attachment; filename="loanfac_mis_portfolio.csv"');
      res.send(csv);
    })
  );

  // ==========================================
  // LEADS & SOURCING
  // ==========================================
  app.get(
    '/api/leads',
    requireAuth,
    asyncHandler(async (req: AuthedRequest, res) => {
      const user = req.user!;
      const allLeads = await db.getLeads();
      const leads = allLeads
        .filter((l) => canAccessLead(user, l))
        .map((l) => ({
          ...l,
          pan: l.pan ? maskPAN(l.pan, user.role) : '',
        }));
      res.json({ leads });
    })
  );

  app.post(
    '/api/leads',
    requireAuth,
    blockReadOnlyAuditor,
    asyncHandler(async (req: AuthedRequest, res) => {
      const user = req.user!;
      const body = req.body || {};
      const customerName = String(body.customerName || '').trim();
      const mobile = String(body.mobile || '').replace(/\D/g, '');
      const email = String(body.email || '').trim();
      const pan = String(body.pan || '').trim().toUpperCase();
      const product = body.product as LoanProduct;
      const requestedAmount = Number(body.requestedAmount || 0);

      if (!customerName || mobile.length < 10 || !ALL_LOAN_PRODUCTS.includes(product) || requestedAmount <= 0) {
        res.status(400).json({
          error: 'Customer name, 10-digit mobile, valid loan product, and positive loan amount are required.',
        });
        return;
      }

      const existingLeads = await db.getLeads();
      const matches = existingLeads.filter(
        (l) =>
          l.mobile === mobile ||
          (pan && l.pan && l.pan.toUpperCase() === pan) ||
          (email && l.email && l.email.toLowerCase() === email.toLowerCase())
      );

      const newLead: Lead = {
        id: `LD-2026-${String(1001 + existingLeads.length).padStart(4, '0')}-${crypto.randomBytes(2).toString('hex').toUpperCase()}`,
        customerName,
        mobile,
        email,
        pan,
        product,
        requestedAmount,
        city: String(body.city || 'Mumbai').trim(),
        branch: user.branch === 'Head Office' ? 'Mumbai West' : user.branch,
        region: user.region === 'All' ? 'West' : user.region,
        sourcingChannel: user.role === 'DSA_CONNECTOR' ? 'DSA' : body.sourcingChannel || 'Direct',
        sourcingPartnerName:
          user.role === 'DSA_CONNECTOR'
            ? user.name
            : String(body.sourcingPartnerName || 'Direct Branch').trim(),
        sourcingPartnerCode:
          user.role === 'DSA_CONNECTOR'
            ? user.dsaCode || 'DSA-EXT'
            : String(body.sourcingPartnerCode || 'DIR-01').trim(),
        assignedUserId: user.id,
        assignedUserName: user.name,
        status: 'NEW',
        duplicateFlag: matches.length > 0,
        duplicateMatchIds: matches.map((m) => m.id),
        createdAt: new Date().toISOString(),
        updatedAt: new Date().toISOString(),
        ownershipHistory: [],
      };

      await db.upsertLead(newLead);
      await db.addAudit({
        actorId: user.id,
        actorName: user.name,
        actorRole: user.role,
        action: 'LEAD_CREATED',
        entityType: 'LEAD',
        entityId: newLead.id,
        summary: `Created ${product} lead for ${customerName} (${newLead.duplicateFlag ? 'Duplicate flagged: ' + newLead.duplicateMatchIds.join(', ') : 'No duplicates'}).`,
      });

      res.status(201).json({ lead: newLead });
    })
  );

  app.patch(
    '/api/leads/:id/reassign',
    requireAuth,
    blockReadOnlyAuditor,
    asyncHandler(async (req: AuthedRequest, res) => {
      const user = req.user!;
      if (!['SYSTEM_ADMIN', 'BRANCH_MANAGER', 'REGIONAL_MANAGER', 'OPERATIONS_MANAGER'].includes(user.role)) {
        res.status(403).json({
          error: 'Only Branch Manager, Regional Manager, Operations Manager, or System Administrator can reassign leads.',
        });
        return;
      }
      const lead = await db.getLeadById(req.params.id);
      if (!lead || !canAccessLead(user, lead)) {
        res.status(404).json({ error: 'Lead not found or outside your scope.' });
        return;
      }
      const targetUserId = String(req.body?.targetUserId || '');
      const reason = String(req.body?.reason || '').trim();
      const targetUser = await db.getUserById(targetUserId);
      if (!targetUser || targetUser.status !== 'ACTIVE' || !reason) {
        res.status(400).json({ error: 'Valid active target user and reassignment reason are mandatory.' });
        return;
      }

      const previous = lead.assignedUserName;
      lead.ownershipHistory.unshift({
        fromUser: previous,
        toUser: targetUser.name,
        reason,
        changedBy: user.name,
        changedAt: new Date().toISOString(),
      });
      lead.assignedUserId = targetUser.id;
      lead.assignedUserName = targetUser.name;
      lead.updatedAt = new Date().toISOString();
      await db.upsertLead(lead);

      await db.addAudit({
        actorId: user.id,
        actorName: user.name,
        actorRole: user.role,
        action: 'LEAD_REASSIGNED',
        entityType: 'LEAD',
        entityId: lead.id,
        summary: `Reassigned lead from ${previous} to ${targetUser.name}. Reason: ${reason}`,
        before: previous,
        after: targetUser.name,
      });

      res.json({ lead });
    })
  );

  // Convert lead to Loan Application (reads product policy_rules for Legal/Tech bypass & defaults)
  app.post(
    '/api/leads/:id/convert',
    requireAuth,
    blockReadOnlyAuditor,
    asyncHandler(async (req: AuthedRequest, res) => {
      const user = req.user!;
      const lead = await db.getLeadById(req.params.id);
      if (!lead || !canAccessLead(user, lead)) {
        res.status(404).json({ error: 'Lead not found or outside your scope.' });
        return;
      }
      if (lead.linkedApplicationId) {
        res.status(400).json({ error: `Lead already converted to ${lead.linkedApplicationId}.` });
        return;
      }

      const policy = await db.getPolicy(lead.product);
      if (!policy) {
        res.status(400).json({ error: `No active policy_rules found for product ${lead.product}.` });
        return;
      }

      const appCount = await db.countApplications();
      const seq = String(appCount + 1).padStart(4, '0');
      const appId = `LF-${productPrefix(lead.product)}-2026-${seq}`;
      const now = new Date().toISOString();
      const defaultTenure = lead.product === 'LOAN_AGAINST_PROPERTY' ? 144 : 48;
      const defaultOccupation = lead.product === 'PERSONAL_LOAN' ? 'Salaried' : 'Self-Employed Business';

      const newApp: LoanApplication = {
        id: appId,
        leadId: lead.id,
        product: lead.product,
        status: 'DRAFT',
        currentStage: 2,
        branch: lead.branch,
        region: lead.region,
        sourcingChannel: lead.sourcingChannel,
        sourcingPartnerName: lead.sourcingPartnerName,
        sourcingPartnerCode: lead.sourcingPartnerCode,
        createdByUserId: user.id,
        createdByName: user.name,
        assignedOwnerId: user.id,
        assignedOwnerName: user.name,
        slaDueAt: new Date(Date.now() + 48 * 3600 * 1000).toISOString(),
        createdAt: now,
        updatedAt: now,
        version: 1,
        parties: [
          {
            id: `PTY-${Date.now().toString(36)}`,
            partyType: 'APPLICANT',
            fullName: lead.customerName,
            fatherOrSpouseName: '',
            motherName: '',
            dob: '1990-01-01',
            age: 36,
            gender: 'Male',
            maritalStatus: 'Married',
            nationality: 'Indian',
            category: 'General',
            dependants: 0,
            currentAddress: {
              line1: '',
              landmark: '',
              city: lead.city,
              state: 'Maharashtra',
              pin: '',
              occupancyType: 'Rented',
              residenceDurationYears: 1,
            },
            permanentAddress: {
              line1: '',
              landmark: '',
              city: lead.city,
              state: 'Maharashtra',
              pin: '',
            },
            communicationAddressRef: 'CURRENT',
            phoneStd: '',
            mobile: lead.mobile,
            email: lead.email,
            contactVerified: false,
            pan: lead.pan || '',
            passportNo: '',
            voterId: '',
            drivingLicence: '',
            aadhaar: '',
            nregaCard: '',
            ckycNumber: '',
            tin: '',
            tan: '',
            cin: '',
            occupation: defaultOccupation,
            businessVintageMonths: defaultOccupation === 'Salaried' ? 0 : 36,
            qualification: '',
            designation: '',
            retirementAge: defaultOccupation === 'Salaried' ? 60 : 65,
            employeeNumber: '',
            employerName: '',
            employerAddress: '',
            employerLandmark: '',
            employerState: 'Maharashtra',
            employerPin: '',
            employerPhone: '',
            organisationType: 'Private Limited',
            industry: '',
            declaredMonthlyIncome: 0,
            declaredOtherIncome: 0,
            otherIncomeSource: '',
            assessedMonthlyIncome: null,
            assessedOtherIncome: null,
          },
        ],
        existingLoans: [],
        bankAccounts: [],
        requestedAmount: lead.requestedAmount,
        requestedTenureMonths: defaultTenure,
        monthlyHouseholdExpenditure: 45000,
        instalmentCapacity: 80000,
        loanUsage:
          lead.product === 'PERSONAL_LOAN'
            ? 'Personal / Consumer'
            : lead.product === 'BUSINESS_LOAN'
            ? 'Working Capital'
            : 'Business Expansion',
        transactionType: policy.requireLegalTechnical ? 'Refinance' : 'Unsecured Fresh Facility',
        fundingRequirement: {
          landCost: 0,
          purchaseOrConstructionCost: lead.requestedAmount,
          amenitiesCost: 0,
          otherCost: 0,
        },
        fundingSources: {
          loanRequested: lead.requestedAmount,
          ownContribution: 0,
          amountAlreadyPaid: 0,
          amountToBePaid: 0,
          personalLoanOrOther: 0,
        },
        properties: policy.requireLegalTechnical
          ? [
              {
                id: `PROP-${Date.now().toString(36)}`,
                address: '',
                dwellingUnit: '',
                streetCity: lead.city,
                state: 'Maharashtra',
                pin: '',
                purchaseStatus: 'Self-Owned (LAP)',
                constructionStagePct: 100,
                completionEstimate: 'Completed',
                landAreaSqFt: 0,
                builtUpAreaSqFt: 1200,
                titleOwnership: 'Freehold',
                propertyType: 'Residential Flat',
                propertyUse: 'Self Occupied',
                propertyAgeYears: 3,
                declaredMarketValue: Math.round(lead.requestedAmount * 1.65),
              },
            ]
          : [],
        priorLoanFacApplication: false,
        priorApplicationDetails: '',
        references: [
          { name: '', relationship: '', pin: '', state: 'Maharashtra', telephone: '', mobile: '' },
          { name: '', relationship: '', pin: '', state: 'Maharashtra', telephone: '', mobile: '' },
        ],
        acknowledgement: {
          applicantPhotoCaptured: false,
          applicantSignatureCaptured: false,
          processingFeeAmount: 11800,
          chequeOrRefNumber: '',
          feeDate: '',
          feeBank: '',
        },
        consent: {
          version: 'CONSENT-RES-IN-v4.0',
          informationDeclarationAccepted: false,
          bureauConsentAccepted: false,
          kycConsentAccepted: false,
          channel: 'WEB_LOS',
        },
        documents: generateDynamicChecklist(lead.product, defaultOccupation),
        externalChecks: [],
        creditAssessment: {
          bureauScore: null,
          bureauRemarks: '',
          proposedInterestRatePct: policy.baseInterestRatePct,
          proposedTenureMonths: defaultTenure,
          recommendedLoanAmount: lead.requestedAmount,
          assessedMonthlyObligations: 0,
          assessedEligibleIncome: 0,
          recommendationNotes: '',
          decisionReason: '',
          policyVersionUsed: policy.version,
        },
        legalAssessment: {
          assignedUserId: 'USR-LEG-01',
          assignedUserName: 'Adv. Rajeshwari Iyer',
          slaDueAt: new Date(Date.now() + 72 * 3600 * 1000).toISOString(),
          status: policy.requireLegalTechnical ? 'PENDING' : 'BYPASSED',
          titleSearchClear: false,
          encumbranceChecked: false,
          chainOfTitleYears: 0,
          opinionSummary: policy.requireLegalTechnical
            ? ''
            : 'Automatically bypassed — product policy has require_legal_technical = false.',
          deficiencies: '',
        },
        technicalAssessment: {
          assignedUserId: 'USR-TECH-01',
          assignedUserName: 'Vikramaditya Joshi',
          slaDueAt: new Date(Date.now() + 72 * 3600 * 1000).toISOString(),
          status: policy.requireLegalTechnical ? 'PENDING' : 'BYPASSED',
          inspectionDate: '',
          sitePhotographsCount: 0,
          assessedFairMarketValue: 0,
          distressSaleValue: 0,
          constructionProgressPct: policy.requireLegalTechnical ? 100 : 0,
          valuationRemarks: policy.requireLegalTechnical
            ? ''
            : 'Automatically bypassed — product policy has require_legal_technical = false.',
          deficiencies: '',
        },
        disbursements: [],
        versionHistory: [
          {
            version: 1,
            savedAt: now,
            savedBy: user.name,
            reason: `Converted from Lead ${lead.id}`,
            loanAmount: lead.requestedAmount,
            tenureMonths: defaultTenure,
            applicantName: lead.customerName,
          },
        ],
        workflowHistory: [],
      };

      lead.status = 'CONVERTED';
      lead.linkedApplicationId = appId;
      lead.updatedAt = now;
      await Promise.all([db.upsertLead(lead), db.upsertApplication(newApp)]);

      await db.addAudit({
        actorId: user.id,
        actorName: user.name,
        actorRole: user.role,
        action: 'LEAD_CONVERTED',
        entityType: 'LEAD',
        entityId: lead.id,
        summary: `Converted Lead ${lead.id} into Application ${appId} (Legal/Tech: ${policy.requireLegalTechnical ? 'Required' : 'Bypassed by Policy'}).`,
      });

      res.status(201).json({ application: maskApplicationForRole(newApp, user.role) });
    })
  );

  // ==========================================
  // LOAN APPLICATIONS
  // ==========================================
  app.get(
    '/api/applications',
    requireAuth,
    asyncHandler(async (req: AuthedRequest, res) => {
      const user = req.user!;
      const allApps = await db.getApplications();
      const apps = allApps
        .filter((a) => canAccessApplication(user, a))
        .map((a) => maskApplicationForRole(a, user.role));
      res.json({ applications: apps });
    })
  );

  app.get(
    '/api/applications/:id',
    requireAuth,
    asyncHandler(async (req: AuthedRequest, res) => {
      const user = req.user!;
      const record = await db.getApplicationById(req.params.id);
      if (!record || !canAccessApplication(user, record)) {
        res.status(404).json({ error: 'Application not found or outside your authorised scope.' });
        return;
      }
      const policy = (await db.getPolicy(record.product))!;
      const eligibility = evaluateEligibility(record, policy);
      const completeness = calculateCompleteness(record, policy);
      res.json({
        application: maskApplicationForRole(record, user.role),
        policy,
        eligibility,
        completeness,
      });
    })
  );

  // Save Draft or Controlled Amendment
  app.put(
    '/api/applications/:id',
    requireAuth,
    blockReadOnlyAuditor,
    asyncHandler(async (req: AuthedRequest, res) => {
      const user = req.user!;
      const record = await db.getApplicationById(req.params.id);
      if (!record || !canAccessApplication(user, record)) {
        res.status(404).json({ error: 'Application not found or outside your scope.' });
        return;
      }

      const patch = req.body?.application as Partial<LoanApplication> | undefined;
      const amendmentReason = String(req.body?.amendmentReason || '').trim();
      if (!patch) {
        res.status(400).json({ error: 'Application payload required.' });
        return;
      }

      const isPostSubmission = record.status !== 'DRAFT' && record.status !== 'REFERRED_REWORK';
      if (isPostSubmission && !amendmentReason) {
        res.status(400).json({ error: 'Controlled amendment after submission requires an explicit audit reason.' });
        return;
      }

      const mergedParties = Array.isArray(patch.parties)
        ? patch.parties.map((incoming) => {
            const existing = record.parties.find((p) => p.id === incoming.id);
            return {
              ...incoming,
              pan: incoming.pan.includes('XXXXX') && existing ? existing.pan : incoming.pan,
              aadhaar: incoming.aadhaar.includes('XXXX') && existing ? existing.aadhaar : incoming.aadhaar,
            };
          })
        : record.parties;

      const mergedBanks = Array.isArray(patch.bankAccounts)
        ? patch.bankAccounts.map((incoming) => {
            const existing = record.bankAccounts.find((b) => b.id === incoming.id);
            return {
              ...incoming,
              accountNumber:
                incoming.accountNumber.includes('XXXX') && existing
                  ? existing.accountNumber
                  : incoming.accountNumber,
            };
          })
        : record.bankAccounts;

      const prevAmount = record.requestedAmount;
      const prevTenure = record.requestedTenureMonths;

      record.parties = mergedParties;
      if (Array.isArray(patch.existingLoans)) record.existingLoans = patch.existingLoans;
      record.bankAccounts = mergedBanks;
      if (typeof patch.requestedAmount === 'number') record.requestedAmount = patch.requestedAmount;
      if (typeof patch.requestedTenureMonths === 'number') record.requestedTenureMonths = patch.requestedTenureMonths;
      if (typeof patch.monthlyHouseholdExpenditure === 'number')
        record.monthlyHouseholdExpenditure = patch.monthlyHouseholdExpenditure;
      if (typeof patch.instalmentCapacity === 'number') record.instalmentCapacity = patch.instalmentCapacity;
      if (patch.loanUsage) record.loanUsage = patch.loanUsage;
      if (patch.transactionType) record.transactionType = patch.transactionType;
      if (patch.fundingRequirement) record.fundingRequirement = patch.fundingRequirement;
      if (patch.fundingSources) record.fundingSources = patch.fundingSources;
      if (Array.isArray(patch.properties)) record.properties = patch.properties;
      if (typeof patch.priorLoanFacApplication === 'boolean')
        record.priorLoanFacApplication = patch.priorLoanFacApplication;
      if (typeof patch.priorApplicationDetails === 'string')
        record.priorApplicationDetails = patch.priorApplicationDetails;
      if (Array.isArray(patch.references)) record.references = patch.references;
      if (patch.acknowledgement) record.acknowledgement = patch.acknowledgement;
      if (patch.consent) {
        record.consent = {
          ...patch.consent,
          acceptedAt:
            patch.consent.informationDeclarationAccepted && !record.consent.acceptedAt
              ? new Date().toISOString()
              : record.consent.acceptedAt,
          acceptedBy:
            patch.consent.informationDeclarationAccepted && !record.consent.acceptedBy
              ? record.parties[0]?.fullName || user.name
              : record.consent.acceptedBy,
        };
      }

      if (record.status === 'DRAFT' && mergedParties[0]) {
        const expected = generateDynamicChecklist(record.product, mergedParties[0].occupation);
        for (const item of expected) {
          if (!record.documents.some((d) => d.docType === item.docType)) {
            record.documents.push(item);
          }
        }
      }

      record.version += 1;
      record.updatedAt = new Date().toISOString();
      record.versionHistory.unshift({
        version: record.version,
        savedAt: record.updatedAt,
        savedBy: user.name,
        reason: amendmentReason || 'Draft saved',
        loanAmount: record.requestedAmount,
        tenureMonths: record.requestedTenureMonths,
        applicantName: record.parties[0]?.fullName || 'Unnamed',
      });

      await db.upsertApplication(record);
      await db.addAudit({
        actorId: user.id,
        actorName: user.name,
        actorRole: user.role,
        action: isPostSubmission ? 'CONTROLLED_AMENDMENT' : 'DRAFT_SAVED',
        entityType: 'APPLICATION',
        entityId: record.id,
        summary: `${isPostSubmission ? 'Controlled amendment' : 'Saved draft'} v${record.version}. ${amendmentReason || ''}`.trim(),
        before: `Amount: ₹${prevAmount.toLocaleString('en-IN')}, Tenure: ${prevTenure}m`,
        after: `Amount: ₹${record.requestedAmount.toLocaleString('en-IN')}, Tenure: ${record.requestedTenureMonths}m`,
      });

      const policy = (await db.getPolicy(record.product))!;
      res.json({
        application: maskApplicationForRole(record, user.role),
        policy,
        eligibility: evaluateEligibility(record, policy),
        completeness: calculateCompleteness(record, policy),
      });
    })
  );

  // Submit Application
  app.post(
    '/api/applications/:id/submit',
    requireAuth,
    blockReadOnlyAuditor,
    asyncHandler(async (req: AuthedRequest, res) => {
      const user = req.user!;
      const record = await db.getApplicationById(req.params.id);
      if (!record || !canAccessApplication(user, record)) {
        res.status(404).json({ error: 'Application not found.' });
        return;
      }
      const policy = (await db.getPolicy(record.product))!;
      const completeness = calculateCompleteness(record, policy);
      if (completeness.missingFields.length > 0) {
        res.status(400).json({
          error: `Cannot submit: ${completeness.missingFields.length} mandatory field(s) missing (${completeness.missingFields.slice(0, 3).join(', ')}).`,
          completeness,
        });
        return;
      }

      const fromStatus = record.status;
      record.status = 'OPERATIONS_REVIEW';
      record.currentStage = 4;
      record.assignedOwnerId = 'USR-OPS-01';
      record.assignedOwnerName = 'Priya Nair';
      record.slaDueAt = new Date(Date.now() + 24 * 3600 * 1000).toISOString();
      record.updatedAt = new Date().toISOString();

      record.workflowHistory.unshift({
        id: `WF-${Date.now().toString(36)}`,
        fromStatus,
        toStatus: 'OPERATIONS_REVIEW',
        stageId: 4,
        actorName: user.name,
        actorRole: user.role,
        action: 'Application Submitted',
        reason: 'Mandatory application fields validated; routed to Operations KYC & document scrutiny.',
        timestamp: record.updatedAt,
      });

      await db.upsertApplication(record);
      await db.addAudit({
        actorId: user.id,
        actorName: user.name,
        actorRole: user.role,
        action: 'APPLICATION_SUBMITTED',
        entityType: 'APPLICATION',
        entityId: record.id,
        summary: `Submitted ${record.id} for Operations KYC & Document Review.`,
        before: fromStatus,
        after: 'OPERATIONS_REVIEW',
      });

      res.json({ application: maskApplicationForRole(record, user.role) });
    })
  );

  // ==========================================
  // DOCUMENTS & OCR
  // ==========================================
  app.post(
    '/api/applications/:id/documents/:docId/upload',
    requireAuth,
    blockReadOnlyAuditor,
    asyncHandler(async (req: AuthedRequest, res) => {
      const user = req.user!;
      const record = await db.getApplicationById(req.params.id);
      if (!record || !canAccessApplication(user, record)) {
        res.status(404).json({ error: 'Application not found.' });
        return;
      }
      const doc = record.documents.find((d) => d.id === req.params.docId);
      if (!doc) {
        res.status(404).json({ error: 'Document slot not found.' });
        return;
      }

      const fileName = String(req.body?.fileName || '').trim();
      const mimeType = String(req.body?.mimeType || 'application/pdf').trim();
      const fileSizeBytes = Number(req.body?.fileSizeBytes || 0);

      const ext = path.extname(fileName).toLowerCase();
      const allowedExts = ['.pdf', '.jpg', '.jpeg', '.png'];
      if (!fileName || fileSizeBytes <= 0 || fileSizeBytes > 10 * 1024 * 1024) {
        res.status(400).json({ error: 'Valid file name and file size up to 10 MB are required.' });
        return;
      }
      if (!allowedExts.includes(ext) || /eicar|malware|virus|\.exe|\.js/i.test(fileName)) {
        await db.addAudit({
          actorId: user.id,
          actorName: user.name,
          actorRole: user.role,
          action: 'DOCUMENT_QUARANTINED',
          entityType: 'DOCUMENT',
          entityId: `${record.id}/${doc.id}`,
          summary: `Rejected & quarantined unsafe file upload "${fileName}".`,
        });
        res.status(400).json({
          error: 'Security scanner quarantined/rejected this file. Only clean PDF, JPG, or PNG files are permitted.',
        });
        return;
      }

      const nextVersion = doc.versions.length + 1;
      const shaPreview = crypto.createHash('sha256').update(`${fileName}-${Date.now()}`).digest('hex').slice(0, 16);

      doc.versions.unshift({
        version: nextVersion,
        fileName,
        mimeType,
        fileSizeBytes,
        uploadedBy: user.name,
        uploadedAt: new Date().toISOString(),
        malwareScanStatus: 'CLEAN',
        sha256Preview: shaPreview,
      });
      doc.status = 'UPLOADED';
      doc.remarks = undefined;
      record.updatedAt = new Date().toISOString();
      await db.upsertApplication(record);

      await db.addAudit({
        actorId: user.id,
        actorName: user.name,
        actorRole: user.role,
        action: 'DOCUMENT_UPLOADED',
        entityType: 'DOCUMENT',
        entityId: `${record.id}/${doc.id}`,
        summary: `Uploaded v${nextVersion} of "${doc.docType}" (${fileName}). Malware scan: CLEAN.`,
      });

      res.json({ application: maskApplicationForRole(record, user.role) });
    })
  );

  app.patch(
    '/api/applications/:id/documents/:docId/verify',
    requireAuth,
    blockReadOnlyAuditor,
    asyncHandler(async (req: AuthedRequest, res) => {
      const user = req.user!;
      if (
        !['OPERATIONS_EXECUTIVE', 'OPERATIONS_MANAGER', 'CREDIT_MANAGER', 'LEGAL_EXECUTIVE', 'BRANCH_MANAGER'].includes(
          user.role
        )
      ) {
        res.status(403).json({ error: 'Only Operations, Credit, Legal, or Branch Manager roles can verify documents.' });
        return;
      }
      const record = await db.getApplicationById(req.params.id);
      if (!record || !canAccessApplication(user, record)) {
        res.status(404).json({ error: 'Application not found or outside your scope.' });
        return;
      }
      const doc = record.documents.find((d) => d.id === req.params.docId);
      if (!doc) {
        res.status(404).json({ error: 'Document not found.' });
        return;
      }

      const status = req.body?.status as DocumentItem['status'];
      const remarks = String(req.body?.remarks || '').trim();
      if (!['VERIFIED', 'DEFICIENT', 'REJECTED'].includes(status)) {
        res.status(400).json({ error: 'Invalid verification status.' });
        return;
      }
      if ((status === 'DEFICIENT' || status === 'REJECTED') && !remarks) {
        res.status(400).json({ error: 'Deficiency or rejection remarks are mandatory.' });
        return;
      }

      doc.status = status;
      doc.verifierName = user.name;
      doc.verifiedAt = new Date().toISOString();
      doc.remarks = remarks || 'Verified against original/source.';
      record.updatedAt = new Date().toISOString();
      await db.upsertApplication(record);

      await db.addAudit({
        actorId: user.id,
        actorName: user.name,
        actorRole: user.role,
        action: `DOCUMENT_${status}`,
        entityType: 'DOCUMENT',
        entityId: `${record.id}/${doc.id}`,
        summary: `Marked "${doc.docType}" as ${status}. Remarks: ${doc.remarks}`,
      });

      res.json({ application: maskApplicationForRole(record, user.role) });
    })
  );

  app.post(
    '/api/applications/:id/documents/:docId/ocr',
    requireAuth,
    blockReadOnlyAuditor,
    asyncHandler(async (req: AuthedRequest, res) => {
      const user = req.user!;
      const record = await db.getApplicationById(req.params.id);
      if (!record || !canAccessApplication(user, record)) {
        res.status(404).json({ error: 'Application not found or outside your scope.' });
        return;
      }
      const doc = record.documents.find((d) => d.id === req.params.docId);
      if (!doc || doc.versions.length === 0) {
        res.status(400).json({ error: 'Upload a document version before running OCR extraction.' });
        return;
      }

      const primary = record.parties[0];
      const extractions: OcrFieldExtraction[] = [];

      if (doc.category === 'KYC') {
        extractions.push(
          {
            fieldKey: 'pan',
            label: 'PAN Identifier',
            ocrValue: primary?.pan || 'ABCPD4821K',
            applicationValue: primary?.pan || 'Not Captured',
            confidence: 0.98,
            mismatch: !primary?.pan,
            resolved: Boolean(primary?.pan),
          },
          {
            fieldKey: 'fullName',
            label: 'Name on Identity Document',
            ocrValue: (primary?.fullName || 'APPLICANT').toUpperCase(),
            applicationValue: primary?.fullName || '',
            confidence: 0.95,
            mismatch: false,
            resolved: true,
          },
          {
            fieldKey: 'dob',
            label: 'Date of Birth',
            ocrValue: primary?.dob || '1989-06-14',
            applicationValue: primary?.dob || '',
            confidence: 0.91,
            mismatch: false,
            resolved: true,
          }
        );
      } else if (doc.category === 'INCOME_SALARIED' || doc.category === 'INCOME_SELF_EMPLOYED') {
        const appInc = primary?.declaredMonthlyIncome || 100000;
        const ocrInc = Math.round(appInc * 0.96);
        extractions.push({
          fieldKey: 'declaredMonthlyIncome',
          label: 'Verified Monthly Net Income',
          ocrValue: `₹${ocrInc.toLocaleString('en-IN')}`,
          applicationValue: `₹${appInc.toLocaleString('en-IN')}`,
          confidence: 0.93,
          mismatch: ocrInc !== appInc,
          resolved: false,
        });
      } else {
        extractions.push({
          fieldKey: 'propertyAddress',
          label: 'Property Schedule Reference',
          ocrValue: record.properties[0]?.streetCity || 'Mumbai',
          applicationValue: record.properties[0]?.streetCity || '',
          confidence: 0.89,
          mismatch: false,
          resolved: true,
        });
      }

      const hasMismatch = extractions.some((e) => e.mismatch && !e.resolved);
      doc.ocrExtractions = extractions;
      doc.ocrStatus = hasMismatch ? 'MISMATCH_FLAGGED' : 'EXTRACTED';
      record.updatedAt = new Date().toISOString();
      await db.upsertApplication(record);

      await db.addAudit({
        actorId: user.id,
        actorName: user.name,
        actorRole: user.role,
        action: 'OCR_EXTRACTION_RUN',
        entityType: 'DOCUMENT',
        entityId: `${record.id}/${doc.id}`,
        summary: `Ran sandbox OCR on "${doc.docType}". Result: ${doc.ocrStatus}.`,
      });

      res.json({ application: maskApplicationForRole(record, user.role) });
    })
  );

  app.post(
    '/api/applications/:id/documents/:docId/resolve-mismatch',
    requireAuth,
    blockReadOnlyAuditor,
    asyncHandler(async (req: AuthedRequest, res) => {
      const user = req.user!;
      const record = await db.getApplicationById(req.params.id);
      if (!record || !canAccessApplication(user, record)) {
        res.status(404).json({ error: 'Application not found or outside your scope.' });
        return;
      }
      const doc = record.documents.find((d) => d.id === req.params.docId);
      if (!doc) {
        res.status(404).json({ error: 'Document not found.' });
        return;
      }
      const fieldKey = String(req.body?.fieldKey || '');
      const choice = req.body?.choice as 'KEEP_APP' | 'ACCEPT_OCR';
      const item = doc.ocrExtractions.find((e) => e.fieldKey === fieldKey);
      if (!item || !['KEEP_APP', 'ACCEPT_OCR'].includes(choice)) {
        res.status(400).json({ error: 'Valid mismatch field and resolution choice required.' });
        return;
      }

      item.resolved = true;
      item.resolutionChoice = choice;
      item.resolvedBy = user.name;
      item.resolvedAt = new Date().toISOString();

      if (!doc.ocrExtractions.some((e) => e.mismatch && !e.resolved)) {
        doc.ocrStatus = 'REVIEWED';
      }

      await db.upsertApplication(record);
      await db.addAudit({
        actorId: user.id,
        actorName: user.name,
        actorRole: user.role,
        action: 'OCR_MISMATCH_RESOLVED',
        entityType: 'DOCUMENT',
        entityId: `${record.id}/${doc.id}`,
        summary: `Resolved OCR mismatch on "${item.label}" with decision: ${choice}.`,
      });

      res.json({ application: maskApplicationForRole(record, user.role) });
    })
  );

  // ==========================================
  // KYC & EXTERNAL INTEGRATIONS (SECTION 21.5 — HONEST MOCK/SIMULATED ADAPTERS)
  // ==========================================
  app.post(
    '/api/applications/:id/integrations',
    requireAuth,
    blockReadOnlyAuditor,
    asyncHandler(async (req: AuthedRequest, res) => {
      const user = req.user!;
      const record = await db.getApplicationById(req.params.id);
      if (!record || !canAccessApplication(user, record)) {
        res.status(404).json({ error: 'Application not found.' });
        return;
      }

      const category = req.body?.providerCategory as ExternalCheckRecord['providerCategory'];
      const requestedMode = req.body?.testMode as MockIntegrationTestMode | undefined;
      const simulateFailure = Boolean(req.body?.simulateFailure);
      const testMode: MockIntegrationTestMode =
        requestedMode && ['SUCCESS', 'TIMEOUT', 'INVALID_RESPONSE', 'PROVIDER_UNAVAILABLE'].includes(requestedMode)
          ? requestedMode
          : simulateFailure
            ? 'TIMEOUT'
            : 'SUCCESS';
      const idempotencyKey = String(req.body?.idempotencyKey || `IDEM-${category}-${record.id}-${Date.now()}`);

      if (category === 'CREDIT_BUREAU' && !record.consent.bureauConsentAccepted) {
        res.status(400).json({ error: 'Regulated Credit Bureau check blocked: Customer Bureau Consent not recorded.' });
        return;
      }
      if ((category === 'PAN_VERIFICATION' || category === 'CKYC') && !record.consent.kycConsentAccepted) {
        res.status(400).json({ error: 'Regulated KYC check blocked: Customer KYC Consent not recorded.' });
        return;
      }

      const existing = record.externalChecks.find((c) => c.idempotencyKey === idempotencyKey && c.status === 'SUCCESS');
      if (existing) {
        res.json({ check: existing, deduplicated: true, application: maskApplicationForRole(record, user.role) });
        return;
      }

      const labels: Record<ExternalCheckRecord['providerCategory'], string> = {
        PAN_VERIFICATION: 'Mock PAN Adapter (SIMULATED)',
        CKYC: 'Mock CKYC Registry Adapter (SIMULATED)',
        CREDIT_BUREAU: 'Mock Credit Bureau Adapter (SIMULATED)',
        BANK_ANALYSIS: 'Mock Bank Statement Analyser (SIMULATED)',
        GST_MCA: 'Mock GST / MCA Registry Adapter (SIMULATED)',
        OCR_ENGINE: 'Local Mock OCR Engine (SIMULATED)',
      };

      const reqRef = `MOCK-${category.slice(0, 3)}-${Math.floor(100000 + Math.random() * 900000)}`;
      const correlationId = `INT-${crypto.randomBytes(4).toString('hex').toUpperCase()}`;
      const status: ExternalCheckRecord['status'] = testMode;
      let summary = '[SIMULATED / MOCK] Adapter check completed.';
      let scoreOrOutcome = 'MOCK_VERIFIED';

      if (testMode === 'TIMEOUT') {
        summary = '[SIMULATED / MOCK] Provider timed out (HTTP 504). Queued for idempotent retry.';
        scoreOrOutcome = 'TIMEOUT_RETRY';
      } else if (testMode === 'INVALID_RESPONSE') {
        summary = '[SIMULATED / MOCK] Malformed schema payload received from adapter (HTTP 422). Flagged for manual exception review.';
        scoreOrOutcome = 'SCHEMA_ERROR';
      } else if (testMode === 'PROVIDER_UNAVAILABLE') {
        summary = '[SIMULATED / MOCK] Upstream provider service unavailable (HTTP 503). Circuit breaker engaged.';
        scoreOrOutcome = 'SERVICE_DOWN';
      } else if (category === 'CREDIT_BUREAU') {
        const score = record.creditAssessment.bureauScore || 748 + (record.id.charCodeAt(record.id.length - 1) % 45);
        record.creditAssessment.bureauScore = score;
        record.creditAssessment.bureauRemarks = `[SIMULATED / MOCK] Sandbox Bureau pull completed (Score: ${score}). Not a live bureau report.`;
        scoreOrOutcome = `MOCK SCORE ${score}`;
        summary = `[SIMULATED / MOCK] Synthetic bureau score ${score} returned under consent ${record.consent.version}.`;
      } else if (category === 'PAN_VERIFICATION') {
        scoreOrOutcome = 'MOCK_ACTIVE_MATCH';
        summary = '[SIMULATED / MOCK] Deterministic mock PAN match returned. Not a live NSDL/Protean verification.';
      } else if (category === 'CKYC') {
        scoreOrOutcome = 'MOCK_CKYC_FOUND';
        summary = '[SIMULATED / MOCK] Deterministic mock 14-digit CKYC payload mapped. Not a live CERSAI pull.';
      } else if (category === 'BANK_ANALYSIS') {
        scoreOrOutcome = 'MOCK ABB ₹3.42L';
        summary = '[SIMULATED / MOCK] Deterministic 6-month cash-flow fixture evaluated (0 simulated bounces).';
      } else if (category === 'GST_MCA') {
        scoreOrOutcome = 'MOCK_GST_ACTIVE';
        summary = '[SIMULATED / MOCK] Deterministic mock GST/MCA registry fixture returned.';
      }

      const existingFailed = record.externalChecks.find((c) => c.providerCategory === category && c.status !== 'SUCCESS');
      const check: ExternalCheckRecord = {
        id: `CHK-${Date.now().toString(36)}`,
        providerCategory: category,
        providerLabel: labels[category] || category,
        environment: 'SANDBOX_MOCK',
        simulated: true,
        correlationId,
        idempotencyKey,
        consentVersion: record.consent.version,
        requestRef: reqRef,
        status,
        summary,
        scoreOrOutcome,
        triggeredBy: user.name,
        timestamp: new Date().toISOString(),
        retryCount: existingFailed ? existingFailed.retryCount + 1 : 0,
      };

      record.externalChecks.unshift(check);
      record.updatedAt = new Date().toISOString();
      await db.upsertApplication(record);

      await db.addAudit({
        actorId: user.id,
        actorName: user.name,
        actorRole: user.role,
        action: `INTEGRATION_${category}_${status}`,
        entityType: 'INTEGRATION',
        entityId: record.id,
        summary: `[SIMULATED / MOCK] ${labels[category]} (${reqRef}, ${correlationId}) -> ${status}. ${summary}`,
      });

      const policy = (await db.getPolicy(record.product))!;
      res.json({
        check,
        application: maskApplicationForRole(record, user.role),
        policy,
        eligibility: evaluateEligibility(record, policy),
      });
    })
  );

  // ==========================================
  // FINANCIAL ASSESSMENT, DEVIATION MITIGANT APPROVAL & CREDIT DECISION
  // ==========================================
  app.patch(
    '/api/applications/:id/assessment',
    requireAuth,
    blockReadOnlyAuditor,
    asyncHandler(async (req: AuthedRequest, res) => {
      const user = req.user!;
      if (
        !['OPERATIONS_EXECUTIVE', 'OPERATIONS_MANAGER', 'CREDIT_MANAGER', 'BRANCH_MANAGER', 'REGIONAL_MANAGER'].includes(
          user.role
        )
      ) {
        res.status(403).json({ error: 'Only Operations or Credit roles can update financial assessment values.' });
        return;
      }
      const record = await db.getApplicationById(req.params.id);
      if (!record || !canAccessApplication(user, record)) {
        res.status(404).json({ error: 'Application not found or outside your scope.' });
        return;
      }

      const body = req.body || {};
      if (Array.isArray(body.partyAssessments)) {
        for (const item of body.partyAssessments) {
          const party = record.parties.find((p) => p.id === item.id);
          if (party) {
            party.assessedMonthlyIncome = item.assessedMonthlyIncome === null ? null : Number(item.assessedMonthlyIncome);
            party.assessedOtherIncome = item.assessedOtherIncome === null ? null : Number(item.assessedOtherIncome);
            party.assessmentRemarks = String(item.assessmentRemarks || '');
          }
        }
      }

      if (Array.isArray(body.liabilityAssessments)) {
        for (const item of body.liabilityAssessments) {
          const liab = record.existingLoans.find((l) => l.id === item.id);
          if (liab) {
            liab.assessedEmi = item.assessedEmi === null ? null : Number(item.assessedEmi);
            liab.includeInFoir = Boolean(item.includeInFoir);
          }
        }
      }

      if (body.creditAssessment) {
        const ca = body.creditAssessment;
        if (typeof ca.proposedInterestRatePct === 'number')
          record.creditAssessment.proposedInterestRatePct = ca.proposedInterestRatePct;
        if (typeof ca.proposedTenureMonths === 'number')
          record.creditAssessment.proposedTenureMonths = ca.proposedTenureMonths;
        if (typeof ca.recommendedLoanAmount === 'number')
          record.creditAssessment.recommendedLoanAmount = ca.recommendedLoanAmount;
        if (typeof ca.recommendationNotes === 'string')
          record.creditAssessment.recommendationNotes = ca.recommendationNotes;
        if (ca.recommendation) {
          record.creditAssessment.recommendation = ca.recommendation;
        }
      }

      const policy = (await db.getPolicy(record.product))!;
      const evalResult = evaluateEligibility(record, policy);
      record.creditAssessment.assessedEligibleIncome = evalResult.eligibleMonthlyIncome;
      record.creditAssessment.assessedMonthlyObligations = evalResult.existingMonthlyObligations;
      record.creditAssessment.policyVersionUsed = policy.version;

      if (record.currentStage < 6) {
        record.currentStage = 6;
        record.status = 'CREDIT_ASSESSMENT';
      }
      record.updatedAt = new Date().toISOString();
      await db.upsertApplication(record);

      await db.addAudit({
        actorId: user.id,
        actorName: user.name,
        actorRole: user.role,
        action: 'FINANCIAL_CREDIT_ASSESSED',
        entityType: 'CREDIT',
        entityId: record.id,
        summary: `Updated assessed income (${evalResult.eligibleMonthlyIncome.toLocaleString('en-IN')}), FOIR ${evalResult.foirPct}%, LTV ${evalResult.ltvPct !== null ? `${evalResult.ltvPct}%` : 'N/A'}.`,
      });

      res.json({
        application: maskApplicationForRole(record, user.role),
        policy,
        eligibility: evalResult,
      });
    })
  );

  // Policy Deviation Mitigant & Approval Gate (unlocks sanction when approved by configured deviation_approval_role)
  app.post(
    '/api/applications/:id/deviation-approval',
    requireAuth,
    blockReadOnlyAuditor,
    asyncHandler(async (req: AuthedRequest, res) => {
      const user = req.user!;
      if (user.role === 'SYSTEM_ADMIN') {
        res.status(403).json({ error: 'Segregation of Duties: System Administrator cannot approve credit policy deviations.' });
        return;
      }

      const record = await db.getApplicationById(req.params.id);
      if (!record || !canAccessApplication(user, record)) {
        res.status(404).json({ error: 'Application not found or outside your scope.' });
        return;
      }

      const policy = (await db.getPolicy(record.product))!;
      const evalResult = evaluateEligibility(record, policy);

      if (!evalResult.hasPolicyDeviation) {
        res.status(400).json({ error: 'No active policy deviations exist on this application.' });
        return;
      }

      if (user.role !== policy.deviationApprovalRole) {
        res.status(403).json({
          error: `Deviation Authority Required: Only ${USER_ROLE_LABELS[policy.deviationApprovalRole]} is authorised by active policy_rules to approve deviations for this product.`,
        });
        return;
      }

      if (record.createdByUserId === user.id) {
        res.status(403).json({
          error: 'Maker-Checker Violation: You cannot approve a policy deviation on an application you originated.',
        });
        return;
      }

      const mitigant = String(req.body?.mitigant || '').trim();
      if (mitigant.length < 10) {
        res.status(400).json({ error: 'A documented risk mitigant (at least 10 characters) is mandatory to approve a policy deviation.' });
        return;
      }

      const now = new Date().toISOString();
      const deviationCodes = evalResult.deviations.map((d) => d.code);

      record.creditAssessment.deviationApproval = {
        approved: true,
        mitigant,
        approvedByUserId: user.id,
        approvedByName: user.name,
        approvedByRole: user.role,
        approvedAt: now,
        policyVersion: policy.version,
        deviationCodesSnapshot: deviationCodes,
      };
      record.updatedAt = now;

      record.workflowHistory.unshift({
        id: `WF-${Date.now().toString(36)}`,
        fromStatus: record.status,
        toStatus: record.status,
        stageId: record.currentStage,
        actorName: user.name,
        actorRole: user.role,
        action: `Policy Deviation Approved (${deviationCodes.join(', ')})`,
        reason: `Mitigant: ${mitigant}`,
        timestamp: now,
      });

      await db.upsertApplication(record);
      await db.addAudit({
        actorId: user.id,
        actorName: user.name,
        actorRole: user.role,
        action: 'POLICY_DEVIATION_APPROVED',
        entityType: 'DEVIATION',
        entityId: record.id,
        summary: `${user.name} (${USER_ROLE_LABELS[user.role]}) approved deviation(s) [${deviationCodes.join(', ')}] with mitigant: ${mitigant}`,
        before: 'SANCTION_LOCKED',
        after: 'DEVIATION_APPROVED',
      });

      const updatedEval = evaluateEligibility(record, policy);
      res.json({
        application: maskApplicationForRole(record, user.role),
        policy,
        eligibility: updatedEval,
      });
    })
  );

  // Credit Decision with Dynamic Deviation Lock, Dynamic Legal/Tech Bypass, Authority Matrix & Maker-Checker
  app.post(
    '/api/applications/:id/credit-decision',
    requireAuth,
    blockReadOnlyAuditor,
    asyncHandler(async (req: AuthedRequest, res) => {
      const user = req.user!;
      if (user.role === 'SYSTEM_ADMIN') {
        res.status(403).json({ error: 'Segregation of Duties: System Administrator cannot perform credit approvals.' });
        return;
      }
      if (!['BRANCH_MANAGER', 'CREDIT_MANAGER', 'REGIONAL_MANAGER', 'FINANCE_MANAGER'].includes(user.role)) {
        res.status(403).json({ error: 'Your role does not hold Credit Approval authority.' });
        return;
      }

      const record = await db.getApplicationById(req.params.id);
      if (!record || !canAccessApplication(user, record)) {
        res.status(404).json({ error: 'Application not found or outside your scope.' });
        return;
      }

      const decision = req.body?.decision as 'APPROVED' | 'CONDITIONAL_APPROVAL' | 'REFERRED' | 'REJECTED';
      const reason = String(req.body?.reason || '').trim();
      if (!['APPROVED', 'CONDITIONAL_APPROVAL', 'REFERRED', 'REJECTED'].includes(decision) || !reason) {
        res.status(400).json({ error: 'Valid decision and documented justification reason are mandatory.' });
        return;
      }

      if (
        (decision === 'APPROVED' || decision === 'CONDITIONAL_APPROVAL') &&
        (record.createdByUserId === user.id || record.creditAssessment.creditManagerId === user.id)
      ) {
        res.status(403).json({
          error: 'Maker-Checker Violation: You cannot approve an application you originated or previously recommended.',
        });
        return;
      }

      const policy = (await db.getPolicy(record.product))!;
      const evalResult = evaluateEligibility(record, policy);
      const amountLakhs = (record.creditAssessment.recommendedLoanAmount || record.requestedAmount) / 100000;

      // Dynamic Policy Deviation Lock
      if ((decision === 'APPROVED' || decision === 'CONDITIONAL_APPROVAL') && evalResult.sanctionLockedByDeviation) {
        const codes = evalResult.deviations.map((d) => d.code).join(', ');
        res.status(403).json({
          error: `Sanction Locked by Policy Deviation (${codes}): A ${USER_ROLE_LABELS[policy.deviationApprovalRole]} must log a risk mitigant and approve the deviation before credit approval can proceed.`,
        });
        return;
      }

      if ((decision === 'APPROVED' || decision === 'CONDITIONAL_APPROVAL') && amountLakhs > user.approvalLimitLakhs) {
        res.status(403).json({
          error: `Delegation of Authority Exceeded: Loan amount ₹${amountLakhs.toFixed(1)}L exceeds your ₹${user.approvalLimitLakhs}L approval limit. Route to Regional Manager.`,
        });
        return;
      }

      // Dynamic Legal & Technical Clearance Gate (only enforced when policy.requireLegalTechnical === true)
      if (
        policy.requireLegalTechnical &&
        decision === 'APPROVED' &&
        (record.legalAssessment.status !== 'CLEARED' || record.technicalAssessment.status !== 'CLEARED')
      ) {
        res.status(400).json({
          error: `Independent Legal (${record.legalAssessment.status}) and Technical (${record.technicalAssessment.status}) clearances are required by product policy before full approval.`,
        });
        return;
      }

      const fromStatus = record.status;
      record.creditAssessment.decision = decision;
      record.creditAssessment.decisionByUserId = user.id;
      record.creditAssessment.decisionByUserName = user.name;
      record.creditAssessment.decisionByRole = user.role;
      record.creditAssessment.decisionAt = new Date().toISOString();
      record.creditAssessment.decisionReason = reason;
      record.creditAssessment.policyVersionUsed = policy.version;

      if (decision === 'APPROVED') {
        record.status = 'APPROVED';
        record.currentStage = 9;
      } else if (decision === 'CONDITIONAL_APPROVAL') {
        record.status = 'CONDITIONAL_APPROVAL';
        record.currentStage = 9;
      } else if (decision === 'REFERRED') {
        record.status = 'REFERRED_REWORK';
        record.currentStage = 4;
      } else {
        record.status = 'REJECTED';
        record.currentStage = 9;
      }

      record.updatedAt = new Date().toISOString();
      record.workflowHistory.unshift({
        id: `WF-${Date.now().toString(36)}`,
        fromStatus,
        toStatus: record.status,
        stageId: record.currentStage,
        actorName: user.name,
        actorRole: user.role,
        action: `Credit Decision: ${decision}`,
        reason,
        timestamp: record.updatedAt,
      });

      await db.upsertApplication(record);
      await db.addAudit({
        actorId: user.id,
        actorName: user.name,
        actorRole: user.role,
        action: `CREDIT_${decision}`,
        entityType: 'CREDIT',
        entityId: record.id,
        summary: `${user.name} (${user.role}) recorded ${decision}. Reason: ${reason}`,
        before: fromStatus,
        after: record.status,
      });

      res.json({
        application: maskApplicationForRole(record, user.role),
        policy,
        eligibility: evalResult,
      });
    })
  );

  // ==========================================
  // PARALLEL LEGAL & TECHNICAL ASSESSMENTS
  // ==========================================
  app.patch(
    '/api/applications/:id/legal',
    requireAuth,
    blockReadOnlyAuditor,
    asyncHandler(async (req: AuthedRequest, res) => {
      const user = req.user!;
      if (!['LEGAL_EXECUTIVE', 'OPERATIONS_MANAGER'].includes(user.role)) {
        res.status(403).json({ error: 'Only Legal Executive (or Operations Manager) can record Legal Assessment & Clearance.' });
        return;
      }
      const record = await db.getApplicationById(req.params.id);
      if (!record || !canAccessApplication(user, record)) {
        res.status(404).json({ error: 'Application not found or outside your scope.' });
        return;
      }
      const policy = (await db.getPolicy(record.product))!;
      if (!policy.requireLegalTechnical) {
        res.status(400).json({ error: 'Legal Assessment is bypassed by active policy_rules for this loan product.' });
        return;
      }

      const body = req.body || {};
      const prev = record.legalAssessment.status;
      record.legalAssessment = {
        ...record.legalAssessment,
        status: body.status || record.legalAssessment.status,
        titleSearchClear: Boolean(body.titleSearchClear),
        encumbranceChecked: Boolean(body.encumbranceChecked),
        chainOfTitleYears: Number(body.chainOfTitleYears || 0),
        opinionSummary: String(body.opinionSummary || ''),
        deficiencies: String(body.deficiencies || ''),
        clearedBy: body.status === 'CLEARED' ? user.name : record.legalAssessment.clearedBy,
        clearedAt: body.status === 'CLEARED' ? new Date().toISOString() : record.legalAssessment.clearedAt,
      };
      record.updatedAt = new Date().toISOString();
      await db.upsertApplication(record);

      await db.addAudit({
        actorId: user.id,
        actorName: user.name,
        actorRole: user.role,
        action: `LEGAL_${record.legalAssessment.status}`,
        entityType: 'LEGAL',
        entityId: record.id,
        summary: `Updated independent Legal Assessment to ${record.legalAssessment.status}.`,
        before: prev,
        after: record.legalAssessment.status,
      });

      res.json({ application: maskApplicationForRole(record, user.role) });
    })
  );

  app.patch(
    '/api/applications/:id/technical',
    requireAuth,
    blockReadOnlyAuditor,
    asyncHandler(async (req: AuthedRequest, res) => {
      const user = req.user!;
      if (!['TECHNICAL_EXECUTIVE', 'OPERATIONS_MANAGER'].includes(user.role)) {
        res.status(403).json({ error: 'Only Technical Executive (or Operations Manager) can record Technical Inspection & Valuation.' });
        return;
      }
      const record = await db.getApplicationById(req.params.id);
      if (!record || !canAccessApplication(user, record)) {
        res.status(404).json({ error: 'Application not found or outside your scope.' });
        return;
      }
      const policy = (await db.getPolicy(record.product))!;
      if (!policy.requireLegalTechnical) {
        res.status(400).json({ error: 'Technical Assessment is bypassed by active policy_rules for this loan product.' });
        return;
      }

      const body = req.body || {};
      const prev = record.technicalAssessment.status;
      record.technicalAssessment = {
        ...record.technicalAssessment,
        status: body.status || record.technicalAssessment.status,
        inspectionDate: String(body.inspectionDate || record.technicalAssessment.inspectionDate),
        sitePhotographsCount: Number(body.sitePhotographsCount || 0),
        assessedFairMarketValue: Number(body.assessedFairMarketValue || 0),
        distressSaleValue: Number(body.distressSaleValue || 0),
        constructionProgressPct: Number(body.constructionProgressPct ?? 100),
        valuationRemarks: String(body.valuationRemarks || ''),
        deficiencies: String(body.deficiencies || ''),
        clearedBy: body.status === 'CLEARED' ? user.name : record.technicalAssessment.clearedBy,
        clearedAt: body.status === 'CLEARED' ? new Date().toISOString() : record.technicalAssessment.clearedAt,
      };
      record.updatedAt = new Date().toISOString();
      await db.upsertApplication(record);

      await db.addAudit({
        actorId: user.id,
        actorName: user.name,
        actorRole: user.role,
        action: `TECHNICAL_${record.technicalAssessment.status}`,
        entityType: 'TECHNICAL',
        entityId: record.id,
        summary: `Updated independent Technical Valuation (FMV ₹${record.technicalAssessment.assessedFairMarketValue.toLocaleString('en-IN')}) -> ${record.technicalAssessment.status}.`,
        before: prev,
        after: record.technicalAssessment.status,
      });

      res.json({
        application: maskApplicationForRole(record, user.role),
        policy,
        eligibility: evaluateEligibility(record, policy),
      });
    })
  );

  // ==========================================
  // SANCTION & DISBURSEMENT
  // ==========================================
  app.post(
    '/api/applications/:id/sanction',
    requireAuth,
    blockReadOnlyAuditor,
    asyncHandler(async (req: AuthedRequest, res) => {
      const user = req.user!;
      if (!['CREDIT_MANAGER', 'REGIONAL_MANAGER', 'OPERATIONS_MANAGER', 'BRANCH_MANAGER'].includes(user.role)) {
        res.status(403).json({ error: 'Only Credit, Regional, Branch, or Operations Manager can issue Sanction records.' });
        return;
      }
      const record = await db.getApplicationById(req.params.id);
      if (!record || !canAccessApplication(user, record)) {
        res.status(404).json({ error: 'Application not found or outside your scope.' });
        return;
      }
      const policy = (await db.getPolicy(record.product))!;
      const evalResult = evaluateEligibility(record, policy);
      if (evalResult.sanctionLockedByDeviation) {
        res.status(403).json({
          error: `Sanction Locked: Unapproved Policy Deviation (${evalResult.deviations.map((d) => d.code).join(', ')}). Approval with mitigant from ${USER_ROLE_LABELS[policy.deviationApprovalRole]} is mandatory.`,
        });
        return;
      }
      if (!['APPROVED', 'CONDITIONAL_APPROVAL'].includes(record.status)) {
        res.status(400).json({ error: 'Sanction record can only be generated from an Approved or Conditionally Approved credit decision.' });
        return;
      }

      const amount = Number(req.body?.sanctionedAmount || record.creditAssessment.recommendedLoanAmount || record.requestedAmount);
      const rate = Number(req.body?.interestRatePct || record.creditAssessment.proposedInterestRatePct);
      const tenure = Number(req.body?.tenureMonths || record.creditAssessment.proposedTenureMonths);
      const emi = calculateEMI(amount, rate, tenure);

      const defaultConditions = policy.requireLegalTechnical
        ? [
            {
              id: `CND-${Date.now()}-1`,
              type: 'PRECEDENT' as const,
              description: 'Execution of Loan Agreement, Equitable Mortgage Memorandum & NACH Mandate',
              ownerRole: 'OPERATIONS_EXECUTIVE' as UserRole,
              status: 'OPEN' as const,
            },
            {
              id: `CND-${Date.now()}-2`,
              type: 'PRECEDENT' as const,
              description: 'Original Title Deed & Society/Builder NOC deposited with Legal Custody',
              ownerRole: 'LEGAL_EXECUTIVE' as UserRole,
              status: 'OPEN' as const,
            },
            {
              id: `CND-${Date.now()}-3`,
              type: 'SUBSEQUENT' as const,
              description: 'Submit CERSAI security interest filing receipt within 15 days of disbursement',
              ownerRole: 'OPERATIONS_EXECUTIVE' as UserRole,
              status: 'OPEN' as const,
            },
          ]
        : [
            {
              id: `CND-${Date.now()}-1`,
              type: 'PRECEDENT' as const,
              description: 'Execution of Unsecured Loan Agreement & e-NACH Auto-Debit Mandate',
              ownerRole: 'OPERATIONS_EXECUTIVE' as UserRole,
              status: 'OPEN' as const,
            },
            {
              id: `CND-${Date.now()}-2`,
              type: 'SUBSEQUENT' as const,
              description: 'Post-disbursement welcome kit and repayment schedule acknowledgement',
              ownerRole: 'OPERATIONS_EXECUTIVE' as UserRole,
              status: 'OPEN' as const,
            },
          ];

      const conditions =
        Array.isArray(req.body?.conditions) && req.body.conditions.length > 0
          ? req.body.conditions
          : defaultConditions;

      const appCount = await db.countApplications();
      const fromStatus = record.status;
      record.sanction = {
        sanctionNumber: `LF-SANC-2026-${String(100 + appCount).padStart(4, '0')}`,
        templateVersion: `TPL-${record.product}-v1.0`,
        sanctionedAmount: amount,
        interestRatePct: rate,
        tenureMonths: tenure,
        emiAmount: emi,
        processingFeePct: 0.5,
        validityDays: 90,
        issuedBy: user.name,
        issuedAt: new Date().toISOString(),
        conditions,
      };
      record.status = 'SANCTIONED';
      record.currentStage = 10;
      record.updatedAt = new Date().toISOString();

      record.workflowHistory.unshift({
        id: `WF-${Date.now().toString(36)}`,
        fromStatus,
        toStatus: 'SANCTIONED',
        stageId: 10,
        actorName: user.name,
        actorRole: user.role,
        action: 'Sanction Generated',
        reason: `Issued ${record.sanction.sanctionNumber} for ₹${amount.toLocaleString('en-IN')} @ ${rate}% for ${tenure}m.`,
        timestamp: record.updatedAt,
      });

      await db.upsertApplication(record);
      await db.addAudit({
        actorId: user.id,
        actorName: user.name,
        actorRole: user.role,
        action: 'SANCTION_ISSUED',
        entityType: 'SANCTION',
        entityId: record.id,
        summary: `Generated ${record.sanction.sanctionNumber} (${record.sanction.templateVersion}) for ₹${amount.toLocaleString('en-IN')}.`,
      });

      res.json({ application: maskApplicationForRole(record, user.role) });
    })
  );

  app.patch(
    '/api/applications/:id/sanction/conditions/:condId',
    requireAuth,
    blockReadOnlyAuditor,
    asyncHandler(async (req: AuthedRequest, res) => {
      const user = req.user!;
      if (
        ![
          'OPERATIONS_EXECUTIVE',
          'OPERATIONS_MANAGER',
          'LEGAL_EXECUTIVE',
          'CREDIT_MANAGER',
          'DISBURSEMENT_EXECUTIVE',
          'FINANCE_MANAGER',
          'REGIONAL_MANAGER',
        ].includes(user.role)
      ) {
        res.status(403).json({
          error: 'Your role is not authorised to update sanction conditions.',
        });
        return;
      }
      const record = await db.getApplicationById(req.params.id);
      if (!record || !record.sanction || !canAccessApplication(user, record)) {
        res.status(404).json({ error: 'Sanction record not found or outside your scope.' });
        return;
      }
      const cond = record.sanction.conditions.find((c) => c.id === req.params.condId);
      if (!cond) {
        res.status(404).json({ error: 'Condition not found.' });
        return;
      }
      const nextStatus = req.body?.status as 'OPEN' | 'COMPLETED' | 'WAIVED';
      if (!['OPEN', 'COMPLETED', 'WAIVED'].includes(nextStatus)) {
        res.status(400).json({ error: 'Invalid condition status.' });
        return;
      }
      cond.status = nextStatus;
      if (nextStatus === 'COMPLETED' || nextStatus === 'WAIVED') {
        cond.completedBy = user.name;
        cond.completedAt = new Date().toISOString();
      }

      const allPrecedentDone = record.sanction.conditions
        .filter((c) => c.type === 'PRECEDENT')
        .every((c) => c.status === 'COMPLETED' || c.status === 'WAIVED');

      if (allPrecedentDone && (record.status === 'SANCTIONED' || record.status === 'PENDING_DOCUMENTATION')) {
        record.status = 'PENDING_DISBURSEMENT';
        record.currentStage = 12;
      }
      record.updatedAt = new Date().toISOString();
      await db.upsertApplication(record);

      await db.addAudit({
        actorId: user.id,
        actorName: user.name,
        actorRole: user.role,
        action: 'SANCTION_CONDITION_UPDATED',
        entityType: 'SANCTION',
        entityId: record.id,
        summary: `Marked condition "${cond.description}" as ${nextStatus}.`,
      });

      res.json({ application: maskApplicationForRole(record, user.role) });
    })
  );

  app.post(
    '/api/applications/:id/disbursements',
    requireAuth,
    blockReadOnlyAuditor,
    asyncHandler(async (req: AuthedRequest, res) => {
      const user = req.user!;
      if (!['DISBURSEMENT_EXECUTIVE', 'OPERATIONS_MANAGER', 'FINANCE_MANAGER'].includes(user.role)) {
        res.status(403).json({
          error: 'Only Disbursement Executive or Operations/Finance Manager can prepare disbursement instructions.',
        });
        return;
      }
      const record = await db.getApplicationById(req.params.id);
      if (!record || !record.sanction || !canAccessApplication(user, record)) {
        res.status(400).json({ error: 'Valid Sanction record within your scope is required prior to disbursement.' });
        return;
      }

      const policy = (await db.getPolicy(record.product))!;
      const unmetPrecedents = record.sanction.conditions.filter(
        (c) => c.type === 'PRECEDENT' && c.status === 'OPEN'
      );
      if (unmetPrecedents.length > 0) {
        res.status(400).json({
          error: `Pre-disbursement gate blocked: ${unmetPrecedents.length} Condition(s) Precedent remain open.`,
        });
        return;
      }
      if (
        policy.requireLegalTechnical &&
        (record.legalAssessment.status !== 'CLEARED' || record.technicalAssessment.status !== 'CLEARED')
      ) {
        res.status(400).json({
          error: 'Pre-disbursement gate blocked: Both Legal and Technical assessments must be CLEARED for this secured product.',
        });
        return;
      }

      const amount = Number(req.body?.amount || 0);
      const beneficiaryName = String(req.body?.beneficiaryName || '').trim();
      const beneficiaryBank = String(req.body?.beneficiaryBank || '').trim();
      const beneficiaryAccountNumber = String(req.body?.beneficiaryAccountNumber || '').trim();
      const ifscCode = String(req.body?.ifscCode || '').trim().toUpperCase();
      const paymentMode = (req.body?.paymentMode || 'RTGS') as DisbursementTranche['paymentMode'];

      if (amount <= 0 || !beneficiaryName || !beneficiaryBank || !beneficiaryAccountNumber || !ifscCode) {
        res.status(400).json({ error: 'Amount, beneficiary name, bank, account number, and IFSC code are required.' });
        return;
      }

      const existingCommitted = record.disbursements
        .filter((d) => d.status !== 'REJECTED')
        .reduce((s, d) => s + d.amount, 0);

      if (existingCommitted + amount > record.sanction.sanctionedAmount) {
        res.status(400).json({
          error: `Cumulative disbursement (₹${(existingCommitted + amount).toLocaleString('en-IN')}) exceeds sanctioned limit of ₹${record.sanction.sanctionedAmount.toLocaleString('en-IN')}.`,
        });
        return;
      }

      const tranche: DisbursementTranche = {
        id: `DISB-${Date.now().toString(36).toUpperCase()}`,
        trancheNumber: record.disbursements.length + 1,
        amount,
        beneficiaryName,
        beneficiaryBank,
        beneficiaryAccountNumber,
        ifscCode,
        paymentMode,
        paymentReference: `${paymentMode}-LF${Date.now().toString().slice(-8)}`,
        disbursementDate: new Date().toISOString().slice(0, 10),
        status: 'PENDING_FINANCE_APPROVAL',
        createdByUserId: user.id,
        createdByName: user.name,
        remarks: String(req.body?.remarks || ''),
      };

      record.disbursements.push(tranche);
      record.updatedAt = new Date().toISOString();
      await db.upsertApplication(record);

      await db.addAudit({
        actorId: user.id,
        actorName: user.name,
        actorRole: user.role,
        action: 'DISBURSEMENT_PREPARED',
        entityType: 'DISBURSEMENT',
        entityId: record.id,
        summary: `Prepared Tranche #${tranche.trancheNumber} of ₹${amount.toLocaleString('en-IN')} to ${beneficiaryName}. Pending Finance Manager maker-checker approval.`,
      });

      res.status(201).json({ application: maskApplicationForRole(record, user.role) });
    })
  );

  app.patch(
    '/api/applications/:id/disbursements/:trancheId/approve',
    requireAuth,
    blockReadOnlyAuditor,
    asyncHandler(async (req: AuthedRequest, res) => {
      const user = req.user!;
      if (!['FINANCE_MANAGER', 'REGIONAL_MANAGER'].includes(user.role)) {
        res.status(403).json({ error: 'Only Finance Manager or Regional Manager can authorise disbursement release.' });
        return;
      }
      const record = await db.getApplicationById(req.params.id);
      if (!record || !record.sanction || !canAccessApplication(user, record)) {
        res.status(404).json({ error: 'Application or sanction not found or outside your scope.' });
        return;
      }
      const tranche = record.disbursements.find((d) => d.id === req.params.trancheId);
      if (!tranche) {
        res.status(404).json({ error: 'Disbursement tranche not found.' });
        return;
      }
      if (tranche.createdByUserId === user.id) {
        res.status(403).json({
          error: 'Maker-Checker Violation: You cannot approve a disbursement instruction you created.',
        });
        return;
      }

      const action = req.body?.action as 'DISBURSED' | 'REJECTED';
      tranche.status = action === 'REJECTED' ? 'REJECTED' : 'DISBURSED';
      tranche.approvedByUserId = user.id;
      tranche.approvedByName = user.name;
      tranche.approvedAt = new Date().toISOString();

      const totalDisbursed = record.disbursements
        .filter((d) => d.status === 'DISBURSED')
        .reduce((s, d) => s + d.amount, 0);

      const fromStatus = record.status;
      if (totalDisbursed >= record.sanction.sanctionedAmount) {
        record.status = 'DISBURSED';
      } else if (totalDisbursed > 0) {
        record.status = 'PARTIALLY_DISBURSED';
      }
      record.currentStage = 12;
      record.updatedAt = new Date().toISOString();

      record.workflowHistory.unshift({
        id: `WF-${Date.now().toString(36)}`,
        fromStatus,
        toStatus: record.status,
        stageId: 12,
        actorName: user.name,
        actorRole: user.role,
        action: `Disbursement Tranche #${tranche.trancheNumber} ${tranche.status}`,
        reason: `Payment ref ${tranche.paymentReference} for ₹${tranche.amount.toLocaleString('en-IN')}.`,
        timestamp: record.updatedAt,
      });

      await db.upsertApplication(record);
      await db.addAudit({
        actorId: user.id,
        actorName: user.name,
        actorRole: user.role,
        action: `DISBURSEMENT_${tranche.status}`,
        entityType: 'DISBURSEMENT',
        entityId: record.id,
        summary: `${user.name} marked Tranche #${tranche.trancheNumber} (₹${tranche.amount.toLocaleString('en-IN')}) as ${tranche.status}.`,
      });

      res.json({ application: maskApplicationForRole(record, user.role) });
    })
  );

  // Workflow Stage / Status Transition (RBAC-enforced; cannot bypass dedicated approval/sanction/disbursement gates)
  app.post(
    '/api/applications/:id/workflow',
    requireAuth,
    blockReadOnlyAuditor,
    asyncHandler(async (req: AuthedRequest, res) => {
      const user = req.user!;
      if (user.role === 'DSA_CONNECTOR' || user.role === 'SYSTEM_ADMIN') {
        res.status(403).json({
          error: 'Segregation of Duties: External DSA/Connector and System Administrator roles cannot execute application workflow transitions.',
        });
        return;
      }
      const record = await db.getApplicationById(req.params.id);
      if (!record || !canAccessApplication(user, record)) {
        res.status(404).json({ error: 'Application not found.' });
        return;
      }

      const toStatus = req.body?.toStatus as ApplicationStatus;
      const stageId = Number(req.body?.stageId || record.currentStage) as WorkflowStageId;
      const reason = String(req.body?.reason || '').trim();
      if (!toStatus || !VALID_APPLICATION_STATUSES.includes(toStatus) || !reason) {
        res.status(400).json({ error: 'Valid target status and transition reason are mandatory.' });
        return;
      }
      if (RESTRICTED_WORKFLOW_JUMP_STATUSES.includes(toStatus)) {
        res.status(403).json({
          error: `Cannot transition directly to ${toStatus} via generic workflow API; use the dedicated approval, sanction, or disbursement endpoint with maker-checker controls.`,
        });
        return;
      }

      const fromStatus = record.status;
      record.status = toStatus;
      record.currentStage = stageId;
      record.updatedAt = new Date().toISOString();
      record.workflowHistory.unshift({
        id: `WF-${Date.now().toString(36)}`,
        fromStatus,
        toStatus,
        stageId,
        actorName: user.name,
        actorRole: user.role,
        action: 'Workflow Transition',
        reason,
        timestamp: record.updatedAt,
      });

      await db.upsertApplication(record);
      await db.addAudit({
        actorId: user.id,
        actorName: user.name,
        actorRole: user.role,
        action: 'WORKFLOW_TRANSITION',
        entityType: 'APPLICATION',
        entityId: record.id,
        summary: `Transitioned ${record.id} from ${fromStatus} to ${toStatus}. Reason: ${reason}`,
        before: fromStatus,
        after: toStatus,
      });

      res.json({ application: maskApplicationForRole(record, user.role) });
    })
  );

  // ==========================================
  // FIELD SALES OFFLINE DRAFT SYNC
  // ==========================================
  app.post(
    '/api/offline-sync',
    requireAuth,
    blockReadOnlyAuditor,
    asyncHandler(async (req: AuthedRequest, res) => {
      const user = req.user!;
      const draft = req.body?.draft;
      const resolutionMode = req.body?.resolutionMode as 'DETECT' | 'FORCE_OVERWRITE' | undefined;

      if (!draft || !draft.idempotencyKey || !draft.applicantName) {
        res.status(400).json({ error: 'Draft payload with idempotencyKey and applicantName required.' });
        return;
      }

      const existingIdem = await db.getIdempotencyRecord(draft.idempotencyKey);
      if (existingIdem && !draft.targetApplicationId) {
        const existingApp = await db.getApplicationById(existingIdem.applicationId);
        res.json({
          status: 'DEDUPLICATED',
          applicationId: existingIdem.applicationId,
          application: existingApp ? maskApplicationForRole(existingApp, user.role) : undefined,
          message: `Duplicate retry safely prevented via idempotency key ${draft.idempotencyKey}.`,
        });
        return;
      }

      if (draft.targetApplicationId) {
        const existing = await db.getApplicationById(draft.targetApplicationId);
        if (
          existing &&
          typeof draft.baseServerVersion === 'number' &&
          existing.version > draft.baseServerVersion &&
          resolutionMode !== 'FORCE_OVERWRITE'
        ) {
          res.status(409).json({
            status: 'CONFLICT',
            message: `Conflict detected: Server version is v${existing.version}, while offline draft was based on v${draft.baseServerVersion}.`,
            serverSnapshot: {
              version: existing.version,
              requestedAmount: existing.requestedAmount,
              applicantName: existing.parties[0]?.fullName || '',
              updatedAt: existing.updatedAt,
            },
          });
          return;
        }
        if (existing) {
          existing.requestedAmount = Number(draft.requestedAmount || existing.requestedAmount);
          existing.requestedTenureMonths = Number(draft.requestedTenureMonths || existing.requestedTenureMonths);
          if (existing.parties[0]) {
            existing.parties[0].fullName = draft.applicantName;
          }
          existing.version += 1;
          existing.updatedAt = new Date().toISOString();
          await db.upsertApplication(existing);
          await db.addAudit({
            actorId: user.id,
            actorName: user.name,
            actorRole: user.role,
            action: 'OFFLINE_SYNC_MERGED',
            entityType: 'APPLICATION',
            entityId: existing.id,
            summary: `Synchronised offline draft (${draft.idempotencyKey}) into ${existing.id} (v${existing.version}).`,
          });
          res.json({ status: 'SYNCED', applicationId: existing.id, application: maskApplicationForRole(existing, user.role) });
          return;
        }
      }

      const product = (
        ALL_LOAN_PRODUCTS.includes(draft.product) ? draft.product : 'LOAN_AGAINST_PROPERTY'
      ) as LoanProduct;
      const policy = (await db.getPolicy(product))!;
      const appCount = await db.countApplications();
      const appId = `LF-${productPrefix(product)}-2026-${String(appCount + 1).padStart(4, '0')}`;
      const now = new Date().toISOString();
      const defaultOccupation = product === 'PERSONAL_LOAN' ? 'Salaried' : 'Self-Employed Business';

      const created: LoanApplication = {
        id: appId,
        product,
        status: 'DRAFT',
        currentStage: 2,
        branch: user.branch === 'Head Office' ? 'Mumbai West' : user.branch,
        region: user.region === 'All' ? 'West' : user.region,
        sourcingChannel: draft.sourcingChannel || 'Direct',
        sourcingPartnerName: user.name,
        sourcingPartnerCode: user.dsaCode || 'MOB-SALES',
        createdByUserId: user.id,
        createdByName: user.name,
        assignedOwnerId: user.id,
        assignedOwnerName: user.name,
        slaDueAt: new Date(Date.now() + 48 * 3600 * 1000).toISOString(),
        createdAt: now,
        updatedAt: now,
        version: 1,
        parties: [
          {
            id: `PTY-MOB-${Date.now().toString(36)}`,
            partyType: 'APPLICANT',
            fullName: draft.applicantName,
            fatherOrSpouseName: '',
            motherName: '',
            dob: '1990-05-15',
            age: 36,
            gender: 'Male',
            maritalStatus: 'Married',
            nationality: 'Indian',
            category: 'General',
            dependants: 1,
            currentAddress: {
              line1: '',
              landmark: '',
              city: draft.propertyCity || 'Mumbai',
              state: 'Maharashtra',
              pin: '',
              occupancyType: 'Rented',
              residenceDurationYears: 2,
            },
            permanentAddress: {
              line1: '',
              landmark: '',
              city: draft.propertyCity || 'Mumbai',
              state: 'Maharashtra',
              pin: '',
            },
            communicationAddressRef: 'CURRENT',
            phoneStd: '',
            mobile: draft.mobile || '',
            email: '',
            contactVerified: false,
            pan: draft.pan || '',
            passportNo: '',
            voterId: '',
            drivingLicence: '',
            aadhaar: '',
            nregaCard: '',
            ckycNumber: '',
            tin: '',
            tan: '',
            cin: '',
            occupation: defaultOccupation,
            businessVintageMonths: defaultOccupation === 'Salaried' ? 0 : 36,
            qualification: '',
            designation: '',
            retirementAge: defaultOccupation === 'Salaried' ? 60 : 65,
            employeeNumber: '',
            employerName: '',
            employerAddress: '',
            employerLandmark: '',
            employerState: 'Maharashtra',
            employerPin: '',
            employerPhone: '',
            organisationType: 'Private Limited',
            industry: '',
            declaredMonthlyIncome: 150000,
            declaredOtherIncome: 0,
            otherIncomeSource: '',
            assessedMonthlyIncome: null,
            assessedOtherIncome: null,
          },
        ],
        existingLoans: [],
        bankAccounts: [],
        requestedAmount: Number(draft.requestedAmount || 2500000),
        requestedTenureMonths: Number(draft.requestedTenureMonths || 48),
        monthlyHouseholdExpenditure: 40000,
        instalmentCapacity: 70000,
        loanUsage: product === 'PERSONAL_LOAN' ? 'Personal / Consumer' : 'Working Capital',
        transactionType: policy.requireLegalTechnical ? 'Refinance' : 'Unsecured Fresh Facility',
        fundingRequirement: {
          landCost: 0,
          purchaseOrConstructionCost: Number(draft.requestedAmount || 2500000),
          amenitiesCost: 0,
          otherCost: 0,
        },
        fundingSources: {
          loanRequested: Number(draft.requestedAmount || 2500000),
          ownContribution: 0,
          amountAlreadyPaid: 0,
          amountToBePaid: 0,
          personalLoanOrOther: 0,
        },
        properties: policy.requireLegalTechnical
          ? [
              {
                id: `PROP-MOB-${Date.now().toString(36)}`,
                address: '',
                dwellingUnit: 'Flat',
                streetCity: draft.propertyCity || 'Mumbai',
                state: 'Maharashtra',
                pin: '',
                purchaseStatus: 'Self-Owned (LAP)',
                constructionStagePct: 100,
                completionEstimate: 'Completed',
                landAreaSqFt: 0,
                builtUpAreaSqFt: 1050,
                titleOwnership: 'Freehold',
                propertyType: 'Residential Flat',
                propertyUse: 'Self Occupied',
                propertyAgeYears: 3,
                declaredMarketValue: Math.round(Number(draft.requestedAmount || 2500000) * 1.6),
              },
            ]
          : [],
        priorLoanFacApplication: false,
        priorApplicationDetails: '',
        references: [
          { name: '', relationship: '', pin: '', state: 'Maharashtra', telephone: '', mobile: '' },
          { name: '', relationship: '', pin: '', state: 'Maharashtra', telephone: '', mobile: '' },
        ],
        acknowledgement: {
          applicantPhotoCaptured: false,
          applicantSignatureCaptured: false,
          processingFeeAmount: 11800,
          chequeOrRefNumber: '',
          feeDate: '',
          feeBank: '',
        },
        consent: {
          version: 'CONSENT-RES-IN-v4.0',
          informationDeclarationAccepted: false,
          bureauConsentAccepted: false,
          kycConsentAccepted: false,
          channel: 'ANDROID_SALES',
        },
        documents: generateDynamicChecklist(product, defaultOccupation),
        externalChecks: [],
        creditAssessment: {
          bureauScore: null,
          bureauRemarks: '',
          proposedInterestRatePct: policy.baseInterestRatePct,
          proposedTenureMonths: Number(draft.requestedTenureMonths || 48),
          recommendedLoanAmount: Number(draft.requestedAmount || 2500000),
          assessedMonthlyObligations: 0,
          assessedEligibleIncome: 150000,
          recommendationNotes: '',
          decisionReason: '',
          policyVersionUsed: policy.version,
        },
        legalAssessment: {
          assignedUserId: 'USR-LEG-01',
          assignedUserName: 'Adv. Rajeshwari Iyer',
          slaDueAt: new Date(Date.now() + 72 * 3600 * 1000).toISOString(),
          status: policy.requireLegalTechnical ? 'PENDING' : 'BYPASSED',
          titleSearchClear: false,
          encumbranceChecked: false,
          chainOfTitleYears: 0,
          opinionSummary: policy.requireLegalTechnical
            ? ''
            : 'Automatically bypassed — product policy has require_legal_technical = false.',
          deficiencies: '',
        },
        technicalAssessment: {
          assignedUserId: 'USR-TECH-01',
          assignedUserName: 'Vikramaditya Joshi',
          slaDueAt: new Date(Date.now() + 72 * 3600 * 1000).toISOString(),
          status: policy.requireLegalTechnical ? 'PENDING' : 'BYPASSED',
          inspectionDate: '',
          sitePhotographsCount: 0,
          assessedFairMarketValue: 0,
          distressSaleValue: 0,
          constructionProgressPct: policy.requireLegalTechnical ? 100 : 0,
          valuationRemarks: policy.requireLegalTechnical
            ? ''
            : 'Automatically bypassed — product policy has require_legal_technical = false.',
          deficiencies: '',
        },
        disbursements: [],
        versionHistory: [
          {
            version: 1,
            savedAt: now,
            savedBy: user.name,
            reason: `Synced from Field Offline Draft (${draft.idempotencyKey})`,
            loanAmount: Number(draft.requestedAmount || 2500000),
            tenureMonths: Number(draft.requestedTenureMonths || 48),
            applicantName: draft.applicantName,
          },
        ],
        workflowHistory: [],
      };

      await Promise.all([
        db.upsertApplication(created),
        db.saveIdempotencyRecord(draft.idempotencyKey, appId),
      ]);

      await db.addAudit({
        actorId: user.id,
        actorName: user.name,
        actorRole: user.role,
        action: 'OFFLINE_DRAFT_SYNCED',
        entityType: 'APPLICATION',
        entityId: appId,
        summary: `Synced field offline draft for ${draft.applicantName} into ${appId} (idempotency: ${draft.idempotencyKey}).`,
      });

      res.status(201).json({
        status: 'SYNCED',
        applicationId: appId,
        application: maskApplicationForRole(created, user.role),
      });
    })
  );

  // ==========================================
  // GOVERNANCE: DYNAMIC POLICY_RULES, OPEN DECISIONS, AUDIT
  // ==========================================
  app.get(
    '/api/governance',
    requireAuth,
    asyncHandler(async (req: AuthedRequest, res) => {
      const actor = req.user!;
      const [policies, openDecisions, securitySettings] = await Promise.all([
        db.getPolicies(),
        db.getOpenDecisions(),
        db.getSecuritySettings(),
      ]);

      const isAdminOrAuditor = actor.role === 'SYSTEM_ADMIN' || actor.role === 'AUDITOR';
      const isManager = [
        'BRANCH_MANAGER',
        'REGIONAL_MANAGER',
        'OPERATIONS_MANAGER',
        'CREDIT_MANAGER',
        'FINANCE_MANAGER',
      ].includes(actor.role);

      const [users, auditEvents] = await Promise.all([
        isAdminOrAuditor
          ? db.getUsers()
          : isManager
            ? db.getUsers().then((list) =>
                list.map((u) => ({
                  id: u.id,
                  name: u.name,
                  email: u.email,
                  role: u.role,
                  branch: u.branch,
                  region: u.region,
                  products: u.products,
                  status: u.status,
                  mfaEnabled: u.mfaEnabled,
                  approvalLimitLakhs: u.approvalLimitLakhs,
                }))
              )
            : Promise.resolve([]),
        isAdminOrAuditor ? db.getAuditEvents(150) : isManager ? db.getAuditEvents(50) : Promise.resolve([]),
      ]);

      res.json({
        policies,
        openDecisions,
        users,
        auditEvents,
        securitySettings,
      });
    })
  );

  app.patch(
    '/api/governance/policies/:product',
    requireAuth,
    blockReadOnlyAuditor,
    asyncHandler(async (req: AuthedRequest, res) => {
      const user = req.user!;
      if (!['SYSTEM_ADMIN', 'CREDIT_MANAGER', 'REGIONAL_MANAGER'].includes(user.role)) {
        res.status(403).json({
          error: 'Only System Admin, Credit Manager, or Regional Manager can edit policy_rules configurations.',
        });
        return;
      }

      const product = req.params.product as LoanProduct;
      if (!ALL_LOAN_PRODUCTS.includes(product)) {
        res.status(404).json({ error: 'Loan product not found.' });
        return;
      }
      const policy = await db.getPolicy(product);
      if (!policy) {
        res.status(404).json({ error: 'Product policy not found.' });
        return;
      }

      const body = req.body || {};
      const beforeSummary = `FOIR ${policy.maxFoirPct}%, LTV ${policy.maxLtvPct}%, CIBIL ${policy.minCibilScore}, Vintage ${policy.minBusinessVintageMonths}m, Legal/Tech ${policy.requireLegalTechnical}, DevRole ${policy.deviationApprovalRole}`;

      if (typeof body.maxFoirPct === 'number') {
        if (body.maxFoirPct < 10 || body.maxFoirPct > 100) {
          res.status(400).json({ error: 'max_foir_pct must be between 10 and 100.' });
          return;
        }
        policy.maxFoirPct = body.maxFoirPct;
      }
      if (typeof body.maxLtvPct === 'number') {
        if (body.maxLtvPct < 0 || body.maxLtvPct > 100) {
          res.status(400).json({ error: 'max_ltv_pct must be between 0 and 100.' });
          return;
        }
        policy.maxLtvPct = body.maxLtvPct;
      }
      if (typeof body.minCibilScore === 'number') {
        if (body.minCibilScore < 300 || body.minCibilScore > 900) {
          res.status(400).json({ error: 'min_cibil_score must be between 300 and 900.' });
          return;
        }
        policy.minCibilScore = Math.round(body.minCibilScore);
      }
      if (typeof body.minBusinessVintageMonths === 'number') {
        if (body.minBusinessVintageMonths < 0 || body.minBusinessVintageMonths > 600) {
          res.status(400).json({ error: 'min_business_vintage_months must be between 0 and 600.' });
          return;
        }
        policy.minBusinessVintageMonths = Math.round(body.minBusinessVintageMonths);
      }
      if (typeof body.requireLegalTechnical === 'boolean') {
        policy.requireLegalTechnical = body.requireLegalTechnical;
      }
      if (typeof body.deviationApprovalRole === 'string') {
        if (!DEVIATION_APPROVER_ROLES.includes(body.deviationApprovalRole as UserRole)) {
          res.status(400).json({ error: 'Invalid deviation_approval_role selected.' });
          return;
        }
        policy.deviationApprovalRole = body.deviationApprovalRole as UserRole;
      }
      if (typeof body.baseInterestRatePct === 'number' && body.baseInterestRatePct > 0) {
        policy.baseInterestRatePct = body.baseInterestRatePct;
      }
      if (typeof body.maxTenureMonths === 'number' && body.maxTenureMonths > 0) {
        policy.maxTenureMonths = Math.round(body.maxTenureMonths);
      }
      if (typeof body.maxLoanAmountLakhs === 'number' && body.maxLoanAmountLakhs > 0) {
        policy.maxLoanAmountLakhs = body.maxLoanAmountLakhs;
      }
      if (typeof body.allowPartialDisbursement === 'boolean') {
        policy.allowPartialDisbursement = body.allowPartialDisbursement;
      }
      if (body.status === 'APPROVED' || body.status === 'PLACEHOLDER_UNAPPROVED') {
        const od002 = await db.getOpenDecisionById('OD-002');
        if (body.status === 'APPROVED' && od002?.status !== 'SIGNED_OFF') {
          res.status(400).json({
            error: 'Open Decision OD-002 (Credit Policy) must be signed off before marking policy APPROVED.',
          });
          return;
        }
        policy.status = body.status;
      }

      const nextMinor = (parseInt(policy.version.split('.')[1] || '1', 10) || 1) + 1;
      policy.version = `POL-${productPrefix(policy.product)}-2026.${nextMinor}${policy.status === 'APPROVED' ? '' : '-DRAFT'}`;

      await db.upsertPolicy(policy);
      await db.addAudit({
        actorId: user.id,
        actorName: user.name,
        actorRole: user.role,
        action: 'POLICY_RULE_UPDATED',
        entityType: 'POLICY',
        entityId: policy.product,
        summary: `Updated policy_rules for ${policy.product} to ${policy.version}.`,
        before: beforeSummary,
        after: `FOIR ${policy.maxFoirPct}%, LTV ${policy.maxLtvPct}%, CIBIL ${policy.minCibilScore}, Vintage ${policy.minBusinessVintageMonths}m, Legal/Tech ${policy.requireLegalTechnical}, DevRole ${policy.deviationApprovalRole}`,
      });

      res.json({ policy });
    })
  );

  app.patch(
    '/api/governance/open-decisions/:id',
    requireAuth,
    blockReadOnlyAuditor,
    asyncHandler(async (req: AuthedRequest, res) => {
      const user = req.user!;
      if (
        ![
          'SYSTEM_ADMIN',
          'REGIONAL_MANAGER',
          'BRANCH_MANAGER',
          'CREDIT_MANAGER',
          'OPERATIONS_MANAGER',
          'FINANCE_MANAGER',
        ].includes(user.role)
      ) {
        res.status(403).json({ error: 'Management or Admin authority required to update Open Decision sign-offs.' });
        return;
      }
      const item = await db.getOpenDecisionById(req.params.id);
      if (!item) {
        res.status(404).json({ error: 'Open decision not found.' });
        return;
      }
      const nextStatus = req.body?.status === 'SIGNED_OFF' ? 'SIGNED_OFF' : 'PENDING_SIGN_OFF';
      item.status = nextStatus;
      item.signedOffBy = nextStatus === 'SIGNED_OFF' ? `${user.name} (${user.role})` : undefined;
      item.signedOffAt = nextStatus === 'SIGNED_OFF' ? new Date().toISOString() : undefined;
      item.notes = String(req.body?.notes || '');

      await db.upsertOpenDecision(item);
      await db.addAudit({
        actorId: user.id,
        actorName: user.name,
        actorRole: user.role,
        action: `OPEN_DECISION_${nextStatus}`,
        entityType: 'POLICY',
        entityId: item.id,
        summary: `${item.id} (${item.blockingArea}) marked ${nextStatus}.`,
      });

      res.json({ openDecision: item });
    })
  );

  // ==========================================
  // SYSTEM ADMINISTRATION — IAM USER LIFECYCLE, SECURITY SETTINGS & AUDIT (SECTION 25.2–25.5)
  // ==========================================
  app.get(
    '/api/iam/users',
    requireAuth,
    asyncHandler(async (req: AuthedRequest, res) => {
      const actor = req.user!;
      if (!['SYSTEM_ADMIN', 'AUDITOR'].includes(actor.role)) {
        res.status(403).json({ error: 'Only System Administrator or Auditor can view the IAM User Directory.' });
        return;
      }
      const users = await db.getUsers();
      // Never return password hashes, salts, or TOTP secrets
      res.json({ users });
    })
  );

  // IAM-USER-001..004: Create user with unique User ID, profile/org mapping, and salted scrypt credential
  app.post(
    '/api/iam/users',
    requireAuth,
    blockReadOnlyAuditor,
    asyncHandler(async (req: AuthedRequest, res) => {
      const actor = req.user!;
      if (actor.role !== 'SYSTEM_ADMIN') {
        res.status(403).json({ error: 'Only System Administrator can create user accounts.' });
        return;
      }

      const body = req.body || {};
      const userId = String(body.id || '').trim().toUpperCase();
      const name = String(body.name || '').trim();
      const email = String(body.email || '').trim().toLowerCase();
      const role = body.role as UserRole;
      const initialPassword = typeof body.initialPassword === 'string' ? body.initialPassword : '';
      const reauthPassword = typeof body.reauthPassword === 'string' ? body.reauthPassword : '';
      const mustChangePassword = body.mustChangePassword !== false;

      if (!/^[A-Z0-9][A-Z0-9_-]{2,31}$/.test(userId)) {
        res.status(400).json({ error: 'User ID must be 3–32 characters (letters, numbers, hyphens, underscores).' });
        return;
      }
      if (name.length < 2) {
        res.status(400).json({ error: 'Full name is required.' });
        return;
      }
      if (!/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(email)) {
        res.status(400).json({ error: 'A valid email address is required.' });
        return;
      }
      if (!VALID_ROLES.includes(role)) {
        res.status(400).json({ error: 'Invalid RBAC role specified.' });
        return;
      }

      // Require re-authentication when provisioning another System Administrator (IAM-AUTH-004)
      if (role === 'SYSTEM_ADMIN') {
        if (!(await verifyReauth(req, reauthPassword, `Create privileged SYSTEM_ADMIN account ${userId}`))) {
          res.status(401).json({
            error: 'Re-authentication required: confirm your current administrator password to create a System Administrator.',
          });
          return;
        }
      }

      const settings = await db.getSecuritySettings();
      const policyError = validatePasswordPolicy(initialPassword, settings);
      if (policyError) {
        res.status(400).json({ error: policyError });
        return;
      }

      if (await db.getUserById(userId)) {
        res.status(409).json({ error: `User ID ${userId} already exists.` });
        return;
      }
      if (await db.getUserByEmail(email)) {
        res.status(409).json({ error: `Email ${email} is already registered.` });
        return;
      }

      const products = Array.isArray(body.products)
        ? (body.products.filter((p: unknown) => ALL_LOAN_PRODUCTS.includes(p as LoanProduct)) as LoanProduct[])
        : [...ALL_LOAN_PRODUCTS];
      const now = new Date().toISOString();

      const newUser: UserAccount = {
        id: userId,
        name,
        email,
        role,
        employeeId: String(body.employeeId || '').trim() || undefined,
        phone: String(body.phone || '').trim() || undefined,
        employmentStatus: (['ACTIVE_EMPLOYEE', 'CONTRACTOR', 'EXTERNAL_DSA'].includes(body.employmentStatus)
          ? body.employmentStatus
          : 'ACTIVE_EMPLOYEE') as EmploymentStatus,
        location: String(body.location || '').trim() || undefined,
        businessUnit: String(body.businessUnit || '').trim() || undefined,
        reportingManager: String(body.reportingManager || '').trim() || undefined,
        branch: String(body.branch || '').trim() || 'Mumbai West',
        region: String(body.region || '').trim() || 'West',
        products: products.length > 0 ? products : [...ALL_LOAN_PRODUCTS],
        status: 'ACTIVE',
        mfaEnabled: false,
        mfaEnrolled: false,
        mustChangePassword,
        failedLoginCount: 0,
        isSynthetic: false,
        createdAt: now,
        updatedAt: now,
        approvalLimitLakhs: role === 'SYSTEM_ADMIN' || role === 'AUDITOR' ? 0 : Math.max(0, Number(body.approvalLimitLakhs || 0)),
        dsaCode: role === 'DSA_CONNECTOR' ? String(body.dsaCode || '').trim() || undefined : undefined,
      };

      const { saltHex, hashHex } = hashPassword(initialPassword);
      await db.upsertUser(newUser);
      await db.upsertCredential({
        userId: newUser.id,
        passwordHash: hashHex,
        saltHex,
        hashAlgorithm: HASH_ALGORITHM,
        totpSecret: null,
        totpEnrolled: false,
        changedAt: now,
      });

      await db.addAudit({
        actorId: actor.id,
        actorName: actor.name,
        actorRole: actor.role,
        action: 'USER_CREATED',
        entityType: 'IAM',
        entityId: newUser.id,
        summary: `Provisioned user ${newUser.name} (${newUser.id}) with role ${newUser.role} in ${newUser.branch}.`,
      });
      await db.addAuthEvent({
        eventType: 'ADMIN_RECOVERY',
        outcome: 'SUCCESS',
        actorId: actor.id,
        actorName: actor.name,
        actorRole: actor.role,
        targetUserId: newUser.id,
        targetIdentifier: newUser.email,
        sourceIp: getRequestIp(req),
        summary: `Account ${newUser.id} created by System Administrator ${actor.id} (mustChangePassword=${mustChangePassword}).`,
      });

      res.status(201).json({ user: newUser });
    })
  );

  // IAM-USER-002..008: Edit profile, org mapping, RBAC role, lifecycle status, atomic Last Active Admin protection
  app.patch(
    '/api/iam/users/:id',
    requireAuth,
    blockReadOnlyAuditor,
    asyncHandler(async (req: AuthedRequest, res) => {
      const actor = req.user!;
      if (actor.role !== 'SYSTEM_ADMIN') {
        res.status(403).json({ error: 'Only System Administrator can manage user accounts.' });
        return;
      }

      const existingTarget = await db.getUserById(req.params.id);
      if (!existingTarget) {
        res.status(404).json({ error: 'User account not found.' });
        return;
      }

      const body = req.body || {};
      const nextStatus: UserAccountStatus =
        typeof body.status === 'string' && VALID_USER_STATUSES.includes(body.status as UserAccountStatus)
          ? (body.status as UserAccountStatus)
          : existingTarget.status;
      const nextRole: UserRole =
        typeof body.role === 'string' && VALID_ROLES.includes(body.role as UserRole)
          ? (body.role as UserRole)
          : existingTarget.role;

      // IAM-AUTH-004: Re-authentication required for privileged role changes
      const isPrivilegedRoleChange =
        nextRole !== existingTarget.role && (nextRole === 'SYSTEM_ADMIN' || existingTarget.role === 'SYSTEM_ADMIN');
      if (isPrivilegedRoleChange) {
        const reauthPassword = typeof body.reauthPassword === 'string' ? body.reauthPassword : '';
        if (!(await verifyReauth(req, reauthPassword, `Change privileged role of ${existingTarget.id} to ${nextRole}`))) {
          res.status(401).json({
            error: 'Re-authentication required: confirm your current password to grant or revoke the System Administrator role.',
          });
          return;
        }
      }

      const before = `Role: ${existingTarget.role}, Status: ${existingTarget.status}, Branch: ${existingTarget.branch}, Region: ${existingTarget.region}`;
      const wasLocked = existingTarget.status === 'LOCKED';

      let result: { previous: UserAccount; updated: UserAccount; revokedSessions: number };
      try {
        result = await db.updateUserAccountAtomic(req.params.id, (target) => {
          if (typeof body.name === 'string' && body.name.trim().length >= 2) target.name = body.name.trim();
          if (typeof body.email === 'string' && /^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(body.email.trim())) {
            target.email = body.email.trim().toLowerCase();
          }
          if (typeof body.employeeId === 'string') target.employeeId = body.employeeId.trim() || undefined;
          if (typeof body.phone === 'string') target.phone = body.phone.trim() || undefined;
          if (
            typeof body.employmentStatus === 'string' &&
            ['ACTIVE_EMPLOYEE', 'CONTRACTOR', 'EXTERNAL_DSA'].includes(body.employmentStatus)
          ) {
            target.employmentStatus = body.employmentStatus as EmploymentStatus;
          }
          if (typeof body.location === 'string') target.location = body.location.trim() || undefined;
          if (typeof body.businessUnit === 'string') target.businessUnit = body.businessUnit.trim() || undefined;
          if (typeof body.reportingManager === 'string') target.reportingManager = body.reportingManager.trim() || undefined;
          if (typeof body.branch === 'string' && body.branch.trim()) target.branch = body.branch.trim();
          if (typeof body.region === 'string' && body.region.trim()) target.region = body.region.trim();
          if (Array.isArray(body.products)) {
            const filtered = body.products.filter((p: unknown) => ALL_LOAN_PRODUCTS.includes(p as LoanProduct)) as LoanProduct[];
            if (filtered.length > 0) target.products = filtered;
          }
          if (typeof body.approvalLimitLakhs === 'number' && body.approvalLimitLakhs >= 0) {
            target.approvalLimitLakhs = nextRole === 'SYSTEM_ADMIN' || nextRole === 'AUDITOR' ? 0 : body.approvalLimitLakhs;
          }
          if (typeof body.dsaCode === 'string') {
            target.dsaCode = nextRole === 'DSA_CONNECTOR' ? body.dsaCode.trim() || undefined : undefined;
          }
          target.role = nextRole;
          target.status = nextStatus;
          if (nextStatus === 'ACTIVE' && wasLocked) {
            target.failedLoginCount = 0;
            target.lockedUntil = undefined;
          }
          return target;
        });
      } catch (err) {
        if (err instanceof LastSystemAdminError) {
          res.status(409).json({ error: err.message });
          return;
        }
        if (err instanceof Error && err.message.startsWith('DUPLICATE_EMAIL:')) {
          res.status(409).json({ error: `Email ${err.message.slice('DUPLICATE_EMAIL:'.length)} is already assigned to another account.` });
          return;
        }
        if (err instanceof Error && err.message === 'USER_NOT_FOUND') {
          res.status(404).json({ error: 'User account not found.' });
          return;
        }
        throw err;
      }

      const target = result.updated;
      if (nextStatus === 'ACTIVE' && wasLocked) {
        await db.addAuthEvent({
          eventType: 'ACCOUNT_UNLOCKED',
          outcome: 'SUCCESS',
          actorId: actor.id,
          actorName: actor.name,
          actorRole: actor.role,
          targetUserId: target.id,
          targetIdentifier: target.email,
          sourceIp: getRequestIp(req),
          summary: `Account ${target.id} unlocked by System Administrator ${actor.name}.`,
        });
      }
      if (result.revokedSessions > 0) {
        await db.addAuthEvent({
          eventType: 'SESSION_REVOKED',
          outcome: 'SUCCESS',
          actorId: actor.id,
          actorName: actor.name,
          actorRole: actor.role,
          targetUserId: target.id,
          targetIdentifier: target.email,
          sourceIp: getRequestIp(req),
          summary: `Revoked ${result.revokedSessions} session(s) for ${target.id} following status/role change.`,
        });
      }

      await db.addAudit({
        actorId: actor.id,
        actorName: actor.name,
        actorRole: actor.role,
        action: 'USER_ACCOUNT_UPDATED',
        entityType: 'IAM',
        entityId: target.id,
        summary: `Updated user ${target.name} (${target.id}).`,
        before,
        after: `Role: ${target.role}, Status: ${target.status}, Branch: ${target.branch}, Region: ${target.region}`,
      });

      res.json({ user: target, sessionsRevoked: result.revokedSessions });
    })
  );

  // IAM-CRED-004 & Workstream 3: Initiate expiring single-use password reset (requires admin re-auth, revokes sessions, local-only label)
  app.post(
    '/api/iam/users/:id/password-reset',
    requireAuth,
    blockReadOnlyAuditor,
    asyncHandler(async (req: AuthedRequest, res) => {
      const actor = req.user!;
      const ip = getRequestIp(req);
      if (actor.role !== 'SYSTEM_ADMIN') {
        res.status(403).json({ error: 'Only System Administrator can initiate user password resets.' });
        return;
      }

      const target = await db.getUserById(req.params.id);
      if (!target) {
        res.status(404).json({ error: 'Target user not found.' });
        return;
      }
      if (target.status === 'ARCHIVED') {
        res.status(400).json({ error: 'Cannot initiate password reset for an archived user account.' });
        return;
      }

      const reauthPassword = typeof req.body?.reauthPassword === 'string' ? req.body.reauthPassword : '';
      if (!(await verifyReauth(req, reauthPassword, `Initiate password reset for ${target.id}`))) {
        res.status(401).json({
          error: 'Re-authentication failed. Confirm your current System Administrator password to issue a reset token.',
        });
        return;
      }

      const settings = await db.getSecuritySettings();
      const expiryMinutes = Math.max(5, Math.min(120, settings.passwordResetExpiryMinutes || 15));
      const now = new Date();
      const expiresAt = new Date(now.getTime() + expiryMinutes * 60 * 1000).toISOString();

      await db.invalidateActiveResetsForUser(target.id);
      const rawToken = `LFRST-${crypto.randomBytes(18).toString('base64url')}`;
      const tokenHash = sha256Hex(rawToken);
      const resetId = `RST-${Date.now().toString(36).toUpperCase()}-${crypto.randomBytes(2).toString('hex').toUpperCase()}`;

      await db.createPasswordReset({
        id: resetId,
        userId: target.id,
        tokenHash,
        initiatedById: actor.id,
        initiatedByName: actor.name,
        expiresAt,
        usedAt: null,
        createdAt: now.toISOString(),
      });

      target.mustChangePassword = true;
      await db.upsertUser(target);

      // Workstream 2.7: Revoke target user's active sessions immediately upon password reset initiation
      const sessionsRevoked = await revokeUserSessionsAndLog(
        target.id,
        { id: actor.id, name: actor.name, role: actor.role },
        ip,
        `Password reset initiated by System Administrator ${actor.id}.`,
        target.email
      );

      await db.addAuthEvent({
        eventType: 'PASSWORD_RESET_INITIATED',
        outcome: 'SUCCESS',
        actorId: actor.id,
        actorName: actor.name,
        actorRole: actor.role,
        targetUserId: target.id,
        targetIdentifier: target.email,
        sourceIp: ip,
        summary: `Issued single-use expiring password reset (${expiryMinutes} min TTL) for ${target.id}. Token value excluded from logs; ${sessionsRevoked} active session(s) revoked.`,
      });
      await db.addAudit({
        actorId: actor.id,
        actorName: actor.name,
        actorRole: actor.role,
        action: 'PASSWORD_RESET_INITIATED',
        entityType: 'SECURITY',
        entityId: target.id,
        summary: `Initiated single-use expiring password reset (${expiryMinutes}m expiry) for ${target.name} (${target.id}).`,
      });

      res.json({
        resetId,
        userId: target.id,
        email: target.email,
        resetToken: rawToken,
        expiresAt,
        expiryMinutes,
        sessionsRevoked,
        deliveryChannel: 'LOCAL_DEV_ONLY',
        localOnlyNotice:
          'DEVELOPMENT ONLY — Local development delivery only. Production deployments must deliver reset links via an approved out-of-band secure channel and never return reset tokens in API responses.',
      });
    })
  );

  // IAM-AUD / Section 25.5: Security Settings
  app.get(
    '/api/iam/security-settings',
    requireAuth,
    asyncHandler(async (req: AuthedRequest, res) => {
      if (!['SYSTEM_ADMIN', 'AUDITOR'].includes(req.user!.role)) {
        res.status(403).json({ error: 'Only System Administrator or Auditor can view Security Settings.' });
        return;
      }
      const settings = await db.getSecuritySettings();
      res.json({
        settings,
        isProduction: isReleaseBuild(),
        releaseBuild: isReleaseBuild(),
        totpEncryptionKeyConfigured: isTotpEncryptionKeyConfigured(),
      });
    })
  );

  app.patch(
    '/api/iam/security-settings',
    requireAuth,
    blockReadOnlyAuditor,
    asyncHandler(async (req: AuthedRequest, res) => {
      const actor = req.user!;
      if (actor.role !== 'SYSTEM_ADMIN') {
        res.status(403).json({ error: 'Only System Administrator can modify Security Settings.' });
        return;
      }

      const body = req.body || {};
      const reauthPassword = typeof body.reauthPassword === 'string' ? body.reauthPassword : '';
      if (!(await verifyReauth(req, reauthPassword, 'Update Security Settings'))) {
        res.status(401).json({
          error: 'Re-authentication required. Confirm your current password to update security policy controls.',
        });
        return;
      }

      const current = await db.getSecuritySettings();
      const requestedMfaPolicy: SecuritySettings['mfaPolicy'] = ['OPTIONAL', 'PRIVILEGED_ROLES', 'ALL_USERS'].includes(
        body.mfaPolicy
      )
        ? body.mfaPolicy
        : current.mfaPolicy;

      if (requestedMfaPolicy !== 'OPTIONAL' && !isTotpEncryptionKeyConfigured()) {
        res.status(400).json({
          error:
            'Cannot enforce mandatory MFA policy until LOS_TOTP_ENCRYPTION_KEY is validly configured in the external environment.',
        });
        return;
      }

      const before = `MinLen:${current.minPasswordLength}, MFA:${current.mfaPolicy}, MaxFail:${current.maxFailedLoginAttempts}, LockMin:${current.lockoutDurationMinutes}, SessionMin:${current.sessionDurationMinutes}, RoleSim:${current.allowTestRoleSimulation}`;

      const next: SecuritySettings = {
        ...current,
        minPasswordLength:
          typeof body.minPasswordLength === 'number'
            ? Math.max(8, Math.min(32, Math.round(body.minPasswordLength)))
            : current.minPasswordLength,
        requireUppercase: typeof body.requireUppercase === 'boolean' ? body.requireUppercase : current.requireUppercase,
        requireNumber: typeof body.requireNumber === 'boolean' ? body.requireNumber : current.requireNumber,
        requireSpecialChar:
          typeof body.requireSpecialChar === 'boolean' ? body.requireSpecialChar : current.requireSpecialChar,
        rejectCommonPasswords:
          typeof body.rejectCommonPasswords === 'boolean' ? body.rejectCommonPasswords : current.rejectCommonPasswords,
        mfaPolicy: requestedMfaPolicy,
        maxFailedLoginAttempts:
          typeof body.maxFailedLoginAttempts === 'number'
            ? Math.max(3, Math.min(15, Math.round(body.maxFailedLoginAttempts)))
            : current.maxFailedLoginAttempts,
        lockoutDurationMinutes:
          typeof body.lockoutDurationMinutes === 'number'
            ? Math.max(1, Math.min(1440, Math.round(body.lockoutDurationMinutes)))
            : current.lockoutDurationMinutes,
        sessionDurationMinutes:
          typeof body.sessionDurationMinutes === 'number'
            ? Math.max(15, Math.min(1440, Math.round(body.sessionDurationMinutes)))
            : current.sessionDurationMinutes,
        passwordResetExpiryMinutes:
          typeof body.passwordResetExpiryMinutes === 'number'
            ? Math.max(5, Math.min(120, Math.round(body.passwordResetExpiryMinutes)))
            : current.passwordResetExpiryMinutes,
        allowTestRoleSimulation: isReleaseBuild()
          ? false
          : typeof body.allowTestRoleSimulation === 'boolean'
            ? body.allowTestRoleSimulation
            : current.allowTestRoleSimulation,
        updatedAt: new Date().toISOString(),
        updatedBy: `${actor.name} (${actor.id})`,
      };

      await db.saveSecuritySettings(next);
      const after = `MinLen:${next.minPasswordLength}, MFA:${next.mfaPolicy}, MaxFail:${next.maxFailedLoginAttempts}, LockMin:${next.lockoutDurationMinutes}, SessionMin:${next.sessionDurationMinutes}, RoleSim:${next.allowTestRoleSimulation}`;

      await db.addAuthEvent({
        eventType: 'SECURITY_SETTINGS_UPDATED',
        outcome: 'SUCCESS',
        actorId: actor.id,
        actorName: actor.name,
        actorRole: actor.role,
        sourceIp: getRequestIp(req),
        summary: `Updated security settings (${after}).`,
      });
      await db.addAudit({
        actorId: actor.id,
        actorName: actor.name,
        actorRole: actor.role,
        action: 'SECURITY_SETTINGS_UPDATED',
        entityType: 'SECURITY',
        entityId: 'SECURITY_SETTINGS',
        summary: 'Updated organization password, MFA, lockout, and session controls.',
        before,
        after,
      });

      res.json({ settings: next });
    })
  );

  // IAM-AUD-005: Login History & Security Audit view (audit access itself logged)
  app.get(
    '/api/iam/auth-events',
    requireAuth,
    asyncHandler(async (req: AuthedRequest, res) => {
      const actor = req.user!;
      if (!['SYSTEM_ADMIN', 'AUDITOR'].includes(actor.role)) {
        res.status(403).json({ error: 'Only System Administrator or Auditor can access Login History & Security Audit.' });
        return;
      }

      const events = await db.getAuthEvents(250);
      await db.addAudit({
        actorId: actor.id,
        actorName: actor.name,
        actorRole: actor.role,
        action: 'SECURITY_AUDIT_VIEWED',
        entityType: 'SECURITY',
        entityId: 'AUTH_EVENTS',
        summary: `Accessed Login History & Security Audit log (${events.length} records returned).`,
      });

      res.json({ events });
    })
  );

  // ==========================================
  // ZERO-COST BASELINE, RELEASE GATES (G0-G6), BACKUP & SYNTHETIC RESET (SECTION 21)
  // ==========================================
  app.get(
    '/api/admin/baseline',
    requireAuth,
    asyncHandler(async (req: AuthedRequest, res) => {
      if (!['SYSTEM_ADMIN', 'AUDITOR'].includes(req.user!.role)) {
        res.status(403).json({ error: 'Only System Administrator or Auditor can view Zero-Cost Baseline controls.' });
        return;
      }
      const [releaseGates, bootstrapMetadata] = await Promise.all([
        db.getReleaseGates(),
        db.getBootstrapMetadata(),
      ]);
      res.json({
        dbEngine: db.getEngineKind(),
        environmentMode: 'LOCAL_ZERO_COST_DEV',
        costRegister: ZERO_COST_TOOL_REGISTER,
        releaseGates,
        bootstrapMetadata,
        backupProcedures: {
          postgresBackup: 'pg_dump --format=custom --file=./backups/loanfac_$(date +%F).dump "$DATABASE_URL"',
          postgresRestore: 'pg_restore --clean --if-exists --dbname="$DATABASE_URL" ./backups/loanfac_YYYY-MM-DD.dump',
          sqliteBackup: 'sqlite3 ./data/loanfac.sqlite ".backup ./backups/loanfac_$(date +%F).sqlite"',
          sqliteRestore: 'cp ./backups/loanfac_YYYY-MM-DD.sqlite ./data/loanfac.sqlite',
          warning:
            'Local backups stored on the same physical machine do not constitute disaster recovery (Section 21.7). Production requires off-device encrypted backups and formal G6 sign-off.',
        },
      });
    })
  );

  app.patch(
    '/api/admin/release-gates/:id',
    requireAuth,
    blockReadOnlyAuditor,
    asyncHandler(async (req: AuthedRequest, res) => {
      const actor = req.user!;
      if (actor.role !== 'SYSTEM_ADMIN') {
        res.status(403).json({ error: 'Only System Administrator can update Release Gate verification records.' });
        return;
      }
      const gate = await db.getReleaseGateById(req.params.id);
      if (!gate) {
        res.status(404).json({ error: 'Release gate not found.' });
        return;
      }
      const nextStatus = req.body?.status;
      if (!['NOT_STARTED', 'IN_PROGRESS', 'PASSED', 'DEFERRED_PRE_PROD'].includes(nextStatus)) {
        res.status(400).json({ error: 'Invalid release gate status.' });
        return;
      }
      if (gate.id === 'G6' && nextStatus === 'PASSED') {
        res.status(400).json({
          error:
            'Gate G6 (Production Readiness Review) cannot be marked PASSED inside the local zero-cost development baseline (Section 21.9).',
        });
        return;
      }
      gate.status = nextStatus;
      gate.notes = typeof req.body?.notes === 'string' ? req.body.notes.trim() : gate.notes;
      gate.verifiedBy = nextStatus === 'PASSED' ? `${actor.name} (${actor.id})` : undefined;
      gate.verifiedAt = nextStatus === 'PASSED' ? new Date().toISOString() : undefined;

      await db.upsertReleaseGate(gate);
      await db.addAudit({
        actorId: actor.id,
        actorName: actor.name,
        actorRole: actor.role,
        action: `RELEASE_GATE_${nextStatus}`,
        entityType: 'SECURITY',
        entityId: gate.id,
        summary: `Updated release gate ${gate.name} to ${nextStatus}.`,
      });

      res.json({ gate });
    })
  );

  app.get(
    '/api/admin/backup',
    requireAuth,
    asyncHandler(async (req: AuthedRequest, res) => {
      const actor = req.user!;
      if (actor.role !== 'SYSTEM_ADMIN') {
        res.status(403).json({ error: 'Only System Administrator can export local database backups.' });
        return;
      }
      const snapshot = await db.exportLogicalBackup();
      await db.addAudit({
        actorId: actor.id,
        actorName: actor.name,
        actorRole: actor.role,
        action: 'LOCAL_BACKUP_EXPORTED',
        entityType: 'BACKUP',
        entityId: snapshot.sha256Checksum.slice(0, 12),
        summary: `Exported local logical backup snapshot (${snapshot.dbEngine}, ${snapshot.counts.applications} applications, ${snapshot.counts.users} users; credentials excluded).`,
      });
      res.json(snapshot);
    })
  );

  app.post(
    '/api/admin/restore-verify',
    requireAuth,
    blockReadOnlyAuditor,
    asyncHandler(async (req: AuthedRequest, res) => {
      const actor = req.user!;
      if (actor.role !== 'SYSTEM_ADMIN') {
        res.status(403).json({ error: 'Only System Administrator can verify backup restore snapshots.' });
        return;
      }
      const snapshot = req.body;
      if (!snapshot || typeof snapshot !== 'object' || !snapshot.data || typeof snapshot.sha256Checksum !== 'string') {
        res.status(400).json({ error: 'Invalid backup snapshot format. Provide a JSON snapshot exported by LoanFAC LOS.' });
        return;
      }
      const recomputed = crypto.createHash('sha256').update(JSON.stringify(snapshot.data)).digest('hex');
      const checksumMatch = recomputed === snapshot.sha256Checksum;
      const hasRequiredTables =
        Array.isArray(snapshot.data.policyRules) &&
        Array.isArray(snapshot.data.users) &&
        Array.isArray(snapshot.data.applications) &&
        Array.isArray(snapshot.data.leads);

      if (!checksumMatch || !hasRequiredTables) {
        res.status(400).json({
          verified: false,
          checksumMatch,
          hasRequiredTables,
          error: !checksumMatch
            ? 'SHA-256 integrity verification failed: snapshot contents do not match checksum.'
            : 'Snapshot is missing required entity collections.',
        });
        return;
      }

      await db.addAudit({
        actorId: actor.id,
        actorName: actor.name,
        actorRole: actor.role,
        action: 'LOCAL_RESTORE_VERIFIED',
        entityType: 'BACKUP',
        entityId: recomputed.slice(0, 12),
        summary: `Verified local backup snapshot integrity (SHA-256 ${recomputed.slice(0, 16)}...; ${snapshot.data.applications.length} applications, ${snapshot.data.policyRules.length} policies).`,
      });

      res.json({
        verified: true,
        checksumMatch: true,
        hasRequiredTables: true,
        verifiedAt: new Date().toISOString(),
        schemaVersion: snapshot.schemaVersion,
        counts: {
          policyRules: snapshot.data.policyRules.length,
          users: snapshot.data.users.length,
          leads: snapshot.data.leads.length,
          applications: snapshot.data.applications.length,
        },
      });
    })
  );

  app.post(
    '/api/admin/restore',
    requireAuth,
    blockReadOnlyAuditor,
    asyncHandler(async (req: AuthedRequest, res) => {
      const actor = req.user!;
      if (actor.role !== 'SYSTEM_ADMIN') {
        res.status(403).json({ error: 'Only System Administrator can restore local database backups.' });
        return;
      }
      const reauthPassword = typeof req.body?.reauthPassword === 'string' ? req.body.reauthPassword : '';
      if (!(await verifyReauth(req, reauthPassword, 'Restore local logical backup snapshot'))) {
        res.status(401).json({
          error: 'Re-authentication failed. Confirm your password before restoring a database backup snapshot.',
        });
        return;
      }
      const snapshot = req.body?.snapshot ?? req.body;
      try {
        const result = await db.restoreLogicalBackup(snapshot);
        await db.addAudit({
          actorId: actor.id,
          actorName: actor.name,
          actorRole: actor.role,
          action: 'LOCAL_BACKUP_RESTORED',
          entityType: 'BACKUP',
          entityId: result.checksumVerified.slice(0, 12),
          summary: `Restored logical backup snapshot (${result.applicationsRestored} applications, ${result.leadsRestored} leads, ${result.policiesRestored} policies). IAM credentials and bootstrap lock preserved.`,
        });
        res.json({ ok: true, ...result });
      } catch (err) {
        res.status(400).json({ error: err instanceof Error ? err.message : 'Failed to restore backup snapshot.' });
      }
    })
  );

  app.post(
    '/api/admin/reset-synthetic',
    requireAuth,
    blockReadOnlyAuditor,
    asyncHandler(async (req: AuthedRequest, res) => {
      const actor = req.user!;
      if (actor.role !== 'SYSTEM_ADMIN') {
        res.status(403).json({ error: 'Only System Administrator can reset synthetic test data.' });
        return;
      }
      const reauthPassword = typeof req.body?.reauthPassword === 'string' ? req.body.reauthPassword : '';
      if (!(await verifyReauth(req, reauthPassword, 'Reset and repopulate synthetic test data'))) {
        res.status(401).json({
          error: 'Re-authentication failed. Confirm your password before resetting synthetic demo fixtures.',
        });
        return;
      }

      const result = await db.resetSyntheticDemoData();
      await db.addAudit({
        actorId: actor.id,
        actorName: actor.name,
        actorRole: actor.role,
        action: 'SYNTHETIC_DATA_RESET',
        entityType: 'BACKUP',
        entityId: 'SYNTHETIC_FIXTURES',
        summary: `Reset and repopulated synthetic test fixtures (${result.applicationsRestored} applications, ${result.leadsRestored} leads, ${result.policiesRestored} policy rules). Real IAM accounts preserved.`,
      });

      res.json({ ok: true, ...result });
    })
  );

  return app;
}

export async function startServer() {
  await defaultDb.ensureReady();
  const app = createApp(defaultDb);

  // Vite or static production serving
  const isProd = process.env.NODE_ENV === 'production';
  if (!isProd) {
    const vite = await createViteServer({
      server: { middlewareMode: true },
      appType: 'spa',
    });
    app.use(vite.middlewares);
  } else {
    const distPath = path.resolve(process.cwd(), 'dist');
    app.use(express.static(distPath));
    app.get('*', (_req, res) => {
      const indexHtml = path.join(distPath, 'index.html');
      if (fs.existsSync(indexHtml)) {
        res.sendFile(indexHtml);
      } else {
        res.status(404).send('Build output not found. Run npm run build first.');
      }
    });
  }

  const PORT = Number(process.env.PORT || 3000);
  app.listen(PORT, '0.0.0.0', () => {
    console.log(`LoanFAC LOS server listening on http://0.0.0.0:${PORT}`);
  });
}

const isDirectEntry = (() => {
  try {
    return path.resolve(process.argv[1] || '') === path.resolve(fileURLToPath(import.meta.url));
  } catch {
    return false;
  }
})();

if (isDirectEntry) {
  startServer().catch((err) => {
    console.error('Failed to start LoanFAC LOS server:', err);
    process.exit(1);
  });
}
