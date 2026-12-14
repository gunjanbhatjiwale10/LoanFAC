import 'dotenv/config';
import express, { type Request, type Response, type NextFunction } from 'express';
import crypto from 'crypto';
import path from 'path';
import fs from 'fs';
import { createServer as createViteServer } from 'vite';
import { db } from './server/db.ts';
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
  type ExternalCheckRecord,
  type Lead,
  type LoanApplication,
  type LoanProduct,
  type OcrFieldExtraction,
  type UserAccount,
  type UserRole,
  type WorkflowStageId,
} from './src/shared/types.ts';

interface SessionRecord {
  token: string;
  userId: string;
  createdAt: number;
  expiresAt: number;
  mfaVerified: boolean;
}

interface AuthedRequest extends Request {
  user?: UserAccount;
  session?: SessionRecord;
}

const SESSION_TTL_MS = 8 * 60 * 60 * 1000; // 8 hours
const sessions = new Map<string, SessionRecord>();
const failedAttempts = new Map<string, number>();

function productPrefix(product: LoanProduct): string {
  if (product === 'LOAN_AGAINST_PROPERTY') return 'LAP';
  if (product === 'BUSINESS_LOAN') return 'BL';
  return 'PL';
}

function asyncHandler(
  fn: (req: AuthedRequest, res: Response, next: NextFunction) => Promise<void>
) {
  return (req: Request, res: Response, next: NextFunction): void => {
    Promise.resolve(fn(req as AuthedRequest, res, next)).catch((err) => {
      console.error('[LoanFAC API Error]', err);
      if (!res.headersSent) {
        res.status(500).json({ error: 'An unexpected server error occurred while processing the request.' });
      }
    });
  };
}

function hashPassword(password: string, saltHex?: string): { saltHex: string; hashHex: string } {
  const salt = saltHex ? Buffer.from(saltHex, 'hex') : crypto.randomBytes(16);
  const derived = crypto.scryptSync(password, salt, 64);
  return { saltHex: salt.toString('hex'), hashHex: derived.toString('hex') };
}

function verifyPassword(password: string, saltHex: string, expectedHashHex: string): boolean {
  const { hashHex } = hashPassword(password, saltHex);
  const a = Buffer.from(hashHex, 'hex');
  const b = Buffer.from(expectedHashHex, 'hex');
  if (a.length !== b.length) return false;
  return crypto.timingSafeEqual(a, b);
}

function getConfiguredEnvPasscode(): string | null {
  const envPass = process.env.LOS_ADMIN_PASSCODE?.trim();
  if (!envPass || envPass.length < 8 || envPass.startsWith('MY_')) return null;
  return envPass;
}

async function isProductionPasscodeEnforced(): Promise<boolean> {
  if (getConfiguredEnvPasscode()) return true;
  const cred = await db.getAdminCredential();
  return Boolean(cred);
}

async function verifyConfiguredPasscode(passcode: string): Promise<boolean> {
  const envPass = getConfiguredEnvPasscode();
  if (envPass) {
    const a = Buffer.from(passcode);
    const b = Buffer.from(envPass);
    if (a.length !== b.length) return false;
    return crypto.timingSafeEqual(a, b);
  }
  const cred = await db.getAdminCredential();
  if (cred) {
    return verifyPassword(passcode, cred.saltHex, cred.hashHex);
  }
  return false;
}

function issueSession(user: UserAccount, mfaVerified = true): SessionRecord {
  const token = crypto.randomBytes(32).toString('hex');
  const now = Date.now();
  const session: SessionRecord = {
    token,
    userId: user.id,
    createdAt: now,
    expiresAt: now + SESSION_TTL_MS,
    mfaVerified,
  };
  sessions.set(token, session);
  return session;
}

const requireAuth = asyncHandler(async (req: AuthedRequest, res: Response, next: NextFunction) => {
  const authHeader = req.headers.authorization;
  if (!authHeader || !authHeader.startsWith('Bearer ')) {
    res.status(401).json({ error: 'Authentication required. Unauthenticated requests are denied.' });
    return;
  }
  const token = authHeader.slice(7).trim();
  const session = sessions.get(token);
  if (!session || session.expiresAt < Date.now()) {
    if (session) sessions.delete(token);
    res.status(401).json({ error: 'Session expired or invalid. Please sign in again.' });
    return;
  }
  const user = await db.getUserById(session.userId);
  if (!user || user.status !== 'ACTIVE') {
    sessions.delete(token);
    res.status(403).json({ error: 'Account is inactive or locked.' });
    return;
  }
  req.user = user;
  req.session = session;
  next();
});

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

async function startServer() {
  await db.ensureReady();

  const app = express();
  app.use(express.json({ limit: '5mb' }));

  // Health endpoint
  app.get('/api/health', (_req, res) => {
    res.json({ ok: true, service: 'LoanFAC LOS Server' });
  });

  // Public auth configuration
  app.get(
    '/api/auth/config',
    asyncHandler(async (_req, res) => {
      const [users, passcodeEnforced] = await Promise.all([
        db.getUsers(),
        isProductionPasscodeEnforced(),
      ]);
      res.json({
        passcodeEnforced,
        users: users.map((u) => ({
          id: u.id,
          name: u.name,
          email: u.email,
          role: u.role,
          branch: u.branch,
          region: u.region,
          status: u.status,
          mfaEnabled: u.mfaEnabled,
        })),
      });
    })
  );

  // Sandbox initial session (only enabled when no production passcode is configured)
  app.post(
    '/api/auth/sandbox-session',
    asyncHandler(async (req, res) => {
      if (await isProductionPasscodeEnforced()) {
        res.status(403).json({ error: 'Passcode sign-in is enabled. Please sign in with credentials.' });
        return;
      }
      const requestedUserId = typeof req.body?.userId === 'string' ? req.body.userId : 'USR-CRED-01';
      const users = await db.getUsers();
      const user =
        users.find((u) => u.id === requestedUserId && u.status === 'ACTIVE') ||
        users.find((u) => u.status === 'ACTIVE');
      if (!user) {
        res.status(403).json({ error: 'No active user account available.' });
        return;
      }
      const session = issueSession(user, true);
      res.json({ token: session.token, user, passcodeEnforced: false });
    })
  );

  // Explicit credential sign-in (supports lockout after 5 failures + MFA code check)
  app.post(
    '/api/auth/login',
    asyncHandler(async (req, res) => {
      const email = typeof req.body?.email === 'string' ? req.body.email.trim().toLowerCase() : '';
      const passcode = typeof req.body?.passcode === 'string' ? req.body.passcode : '';
      const mfaCode = typeof req.body?.mfaCode === 'string' ? req.body.mfaCode.trim() : '';

      const user = await db.getUserByEmail(email);
      if (!user) {
        res.status(401).json({ error: 'Invalid credentials.' });
        return;
      }
      if (user.status === 'LOCKED') {
        res.status(403).json({ error: 'Account is locked. Contact System Administrator to unlock.' });
        return;
      }
      if (user.status === 'INACTIVE') {
        res.status(403).json({ error: 'Account is deactivated and cannot authenticate.' });
        return;
      }

      const enforced = await isProductionPasscodeEnforced();
      if (enforced) {
        if (!(await verifyConfiguredPasscode(passcode))) {
          const attempts = (failedAttempts.get(user.id) || 0) + 1;
          failedAttempts.set(user.id, attempts);
          if (attempts >= 5) {
            user.status = 'LOCKED';
            await db.upsertUser(user);
            await db.addAudit({
              actorId: user.id,
              actorName: user.name,
              actorRole: user.role,
              action: 'ACCOUNT_LOCKED',
              entityType: 'AUTH',
              entityId: user.id,
              summary: 'Account automatically locked after 5 consecutive failed sign-in attempts.',
            });
          }
          res.status(401).json({ error: `Invalid passcode. (${attempts}/5 attempts)` });
          return;
        }
      }

      if (user.mfaEnabled && enforced && !/^\d{6}$/.test(mfaCode)) {
        res.status(401).json({ error: 'A valid 6-digit MFA code is required for this role.' });
        return;
      }

      failedAttempts.delete(user.id);
      const session = issueSession(user, true);
      await db.addAudit({
        actorId: user.id,
        actorName: user.name,
        actorRole: user.role,
        action: 'USER_SIGN_IN',
        entityType: 'AUTH',
        entityId: user.id,
        summary: `Authenticated as ${user.role} (${user.branch}).`,
      });
      res.json({ token: session.token, user, passcodeEnforced: enforced });
    })
  );

  // Role switch for evaluation in sandbox mode
  app.post(
    '/api/auth/switch-role',
    requireAuth,
    asyncHandler(async (req: AuthedRequest, res) => {
      if (await isProductionPasscodeEnforced()) {
        res.status(403).json({ error: 'Role switching is disabled when passcode enforcement is active.' });
        return;
      }
      const targetUserId = typeof req.body?.userId === 'string' ? req.body.userId : '';
      const targetUser = await db.getUserById(targetUserId);
      if (!targetUser) {
        res.status(404).json({ error: 'Target user not found.' });
        return;
      }
      if (targetUser.status !== 'ACTIVE') {
        res.status(403).json({ error: `Cannot switch to ${targetUser.name}: account is ${targetUser.status}.` });
        return;
      }
      if (req.session) {
        sessions.delete(req.session.token);
      }
      const nextSession = issueSession(targetUser, true);
      await db.addAudit({
        actorId: targetUser.id,
        actorName: targetUser.name,
        actorRole: targetUser.role,
        action: 'ROLE_SESSION_SWITCH',
        entityType: 'AUTH',
        entityId: targetUser.id,
        summary: `Switched active workspace persona to ${targetUser.name} (${targetUser.role}).`,
      });
      res.json({ token: nextSession.token, user: targetUser });
    })
  );

  app.post('/api/auth/logout', requireAuth, (req: AuthedRequest, res) => {
    if (req.session) sessions.delete(req.session.token);
    res.json({ ok: true });
  });

  app.get(
    '/api/auth/me',
    requireAuth,
    asyncHandler(async (req: AuthedRequest, res) => {
      res.json({ user: req.user, passcodeEnforced: await isProductionPasscodeEnforced() });
    })
  );

  app.post(
    '/api/auth/claim-admin',
    requireAuth,
    asyncHandler(async (req: AuthedRequest, res) => {
      if (req.user?.role !== 'SYSTEM_ADMIN') {
        res.status(403).json({ error: 'Only System Administrator can configure the workspace passcode.' });
        return;
      }
      if (getConfiguredEnvPasscode()) {
        res.status(400).json({ error: 'Passcode is managed via environment secret LOS_ADMIN_PASSCODE.' });
        return;
      }
      const passcode = typeof req.body?.passcode === 'string' ? req.body.passcode.trim() : '';
      if (passcode.length < 8) {
        res.status(400).json({ error: 'Passcode must be at least 8 characters long.' });
        return;
      }
      const { saltHex, hashHex } = hashPassword(passcode);
      await db.setAdminCredential({
        saltHex,
        hashHex,
        claimedAt: new Date().toISOString(),
      });
      await db.addAudit({
        actorId: req.user.id,
        actorName: req.user.name,
        actorRole: req.user.role,
        action: 'PASSCODE_ENFORCEMENT_ENABLED',
        entityType: 'AUTH',
        entityId: 'WORKSPACE_AUTH',
        summary: 'Configured scrypt-hashed workspace sign-in passcode.',
      });
      res.json({ ok: true, passcodeEnforced: true });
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
        id: `LD-2026-${String(1001 + existingLeads.length).padStart(4, '0')}`,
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
  // KYC & EXTERNAL INTEGRATIONS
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
      const simulateFailure = Boolean(req.body?.simulateFailure);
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
        PAN_VERIFICATION: 'Sandbox PAN Gateway',
        CKYC: 'Sandbox CKYC Registry Adapter',
        CREDIT_BUREAU: 'Sandbox Credit Bureau Adapter',
        BANK_ANALYSIS: 'Sandbox Bank Statement Analyser',
        GST_MCA: 'Sandbox GST / MCA Registry',
        OCR_ENGINE: 'Sandbox OCR Engine',
      };

      const reqRef = `${category.slice(0, 3)}-${Math.floor(100000 + Math.random() * 900000)}`;
      const status: ExternalCheckRecord['status'] = simulateFailure ? 'TIMEOUT' : 'SUCCESS';
      let summary = 'Provider check completed successfully.';
      let scoreOrOutcome = 'VERIFIED';

      if (simulateFailure) {
        summary = 'Sandbox provider timed out (HTTP 504). Queued for safe idempotent retry.';
        scoreOrOutcome = 'RETRY_REQUIRED';
      } else if (category === 'CREDIT_BUREAU') {
        const score = record.creditAssessment.bureauScore || 748 + (record.id.charCodeAt(record.id.length - 1) % 45);
        record.creditAssessment.bureauScore = score;
        record.creditAssessment.bureauRemarks = `Sandbox Bureau pull completed (Score: ${score}).`;
        scoreOrOutcome = String(score);
        summary = `Bureau score ${score} retrieved under consent ${record.consent.version}.`;
      } else if (category === 'PAN_VERIFICATION') {
        scoreOrOutcome = 'ACTIVE_MATCH';
        summary = 'PAN active in sandbox registry; applicant identity confirmed.';
      } else if (category === 'CKYC') {
        scoreOrOutcome = 'CKYC_FOUND';
        summary = '14-digit CKYC record verified and mapped to applicant profile.';
      } else if (category === 'BANK_ANALYSIS') {
        scoreOrOutcome = 'ABB ₹3.42L';
        summary = '6-month cash-flow analysed: 0 inward cheque bounces, regular salary/business credits.';
      } else if (category === 'GST_MCA') {
        scoreOrOutcome = 'GST_ACTIVE';
        summary = 'GSTIN filing status regular for last 12 months; MCA entity status Active.';
      }

      const existingFailed = record.externalChecks.find((c) => c.providerCategory === category && c.status !== 'SUCCESS');
      const check: ExternalCheckRecord = {
        id: `CHK-${Date.now().toString(36)}`,
        providerCategory: category,
        providerLabel: labels[category] || category,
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
        summary: `${labels[category]} (${reqRef}) -> ${status}. ${summary}`,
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

  // Workflow Stage / Status Transition
  app.post(
    '/api/applications/:id/workflow',
    requireAuth,
    blockReadOnlyAuditor,
    asyncHandler(async (req: AuthedRequest, res) => {
      const user = req.user!;
      const record = await db.getApplicationById(req.params.id);
      if (!record || !canAccessApplication(user, record)) {
        res.status(404).json({ error: 'Application not found.' });
        return;
      }

      const toStatus = req.body?.toStatus as ApplicationStatus;
      const stageId = Number(req.body?.stageId || record.currentStage) as WorkflowStageId;
      const reason = String(req.body?.reason || '').trim();
      if (!toStatus || !reason) {
        res.status(400).json({ error: 'Target status and transition reason are mandatory.' });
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
  // GOVERNANCE: DYNAMIC POLICY_RULES, OPEN DECISIONS, USERS, AUDIT
  // ==========================================
  app.get(
    '/api/governance',
    requireAuth,
    asyncHandler(async (_req: AuthedRequest, res) => {
      const [policies, openDecisions, users, auditEvents, passcodeEnforced] = await Promise.all([
        db.getPolicies(),
        db.getOpenDecisions(),
        db.getUsers(),
        db.getAuditEvents(150),
        isProductionPasscodeEnforced(),
      ]);
      res.json({
        policies,
        openDecisions,
        users,
        auditEvents,
        passcodeEnforced,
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

  app.patch(
    '/api/governance/users/:id',
    requireAuth,
    blockReadOnlyAuditor,
    asyncHandler(async (req: AuthedRequest, res) => {
      const user = req.user!;
      if (user.role !== 'SYSTEM_ADMIN') {
        res.status(403).json({ error: 'Only System Administrator can manage user account status and MFA policies.' });
        return;
      }
      const target = await db.getUserById(req.params.id);
      if (!target) {
        res.status(404).json({ error: 'User not found.' });
        return;
      }
      if (target.id === user.id && req.body?.status && req.body.status !== 'ACTIVE') {
        res.status(400).json({ error: 'You cannot deactivate or lock your own active System Admin account.' });
        return;
      }

      const before = `Status: ${target.status}, MFA: ${target.mfaEnabled}`;
      if (['ACTIVE', 'INACTIVE', 'LOCKED'].includes(req.body?.status)) {
        target.status = req.body.status;
      }
      if (typeof req.body?.mfaEnabled === 'boolean') {
        target.mfaEnabled = req.body.mfaEnabled;
      }
      if (typeof req.body?.branch === 'string' && req.body.branch.trim()) {
        target.branch = req.body.branch.trim();
      }

      if (target.status !== 'ACTIVE') {
        for (const [tok, sess] of sessions.entries()) {
          if (sess.userId === target.id) sessions.delete(tok);
        }
      }

      await db.upsertUser(target);
      await db.addAudit({
        actorId: user.id,
        actorName: user.name,
        actorRole: user.role,
        action: 'USER_ACCOUNT_UPDATED',
        entityType: 'USER',
        entityId: target.id,
        summary: `Updated user ${target.name} (${target.role}).`,
        before,
        after: `Status: ${target.status}, MFA: ${target.mfaEnabled}`,
      });

      res.json({ user: target });
    })
  );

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

startServer().catch((err) => {
  console.error('Failed to start LoanFAC LOS server:', err);
  process.exit(1);
});
