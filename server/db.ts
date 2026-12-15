import fs from 'fs';
import path from 'path';
import crypto from 'crypto';
import tls from 'tls';
import { fileURLToPath } from 'url';
import { DatabaseSync } from 'node:sqlite';
import { Pool } from 'pg';
import type {
  AuditEvent,
  AuthenticationEvent,
  EmploymentStatus,
  Lead,
  LoanApplication,
  LoanProduct,
  OpenDecisionItem,
  ProductPolicyRule,
  ReleaseGateItem,
  SecuritySettings,
  UserAccount,
  UserAccountStatus,
  UserRole,
  ZeroCostToolItem,
} from '../src/shared/types.ts';

export interface AdminCredentialRecord {
  saltHex: string;
  hashHex: string;
  claimedAt: string;
}

export interface BootstrapMetadata {
  completed: boolean;
  completedAt: string;
  adminUserId: string;
  bootstrapSecretUsed: boolean;
}

export interface CredentialRecord {
  userId: string;
  passwordHash: string;
  saltHex: string;
  hashAlgorithm: string;
  totpSecret: string | null;
  totpEnrolled: boolean;
  changedAt: string;
}

export interface PasswordResetRecord {
  id: string;
  userId: string;
  tokenHash: string;
  initiatedById: string;
  initiatedByName: string;
  expiresAt: string;
  usedAt: string | null;
  createdAt: string;
}

export interface SessionDbRecord {
  tokenHash: string;
  userId: string;
  originAdminUserId?: string;
  mfaVerified: boolean;
  createdAt: string;
  expiresAt: string;
  sourceIp?: string;
}

export interface SchemaMigrationRecord {
  id: string;
  description: string;
  appliedAt: string;
}

export interface LogicalBackupSnapshot {
  schemaVersion: string;
  exportedAt: string;
  dbEngine: 'postgres' | 'sqlite';
  secretsExcluded: true;
  counts: Record<string, number>;
  data: {
    policyRules: ProductPolicyRule[];
    users: UserAccount[];
    leads: Lead[];
    applications: LoanApplication[];
    openDecisions: OpenDecisionItem[];
    releaseGates: ReleaseGateItem[];
    securitySettings: SecuritySettings;
    auditEvents: AuditEvent[];
  };
  sha256Checksum: string;
}

export class AlreadyBootstrappedError extends Error {
  constructor(message = 'Initial System Administrator bootstrap has already been completed and is permanently disabled.') {
    super(message);
    this.name = 'AlreadyBootstrappedError';
  }
}

export class ResetTokenInvalidOrExpiredError extends Error {
  constructor(message = 'Password reset token is invalid, expired, or has already been used.') {
    super(message);
    this.name = 'ResetTokenInvalidOrExpiredError';
  }
}

export class LastSystemAdminError extends Error {
  constructor(
    message = 'Blocked by Last Active System Administrator Protection (IAM-USER-008): establish another active System Administrator before deactivating, suspending, archiving, locking, or demoting this account.'
  ) {
    super(message);
    this.name = 'LastSystemAdminError';
  }
}

export class PostgresTlsConfigError extends Error {
  constructor(message: string) {
    super(message);
    this.name = 'PostgresTlsConfigError';
  }
}

export const DEFAULT_SECURITY_SETTINGS: SecuritySettings = {
  minPasswordLength: 10,
  requireUppercase: true,
  requireNumber: true,
  requireSpecialChar: true,
  rejectCommonPasswords: true,
  mfaPolicy: 'OPTIONAL',
  maxFailedLoginAttempts: 5,
  lockoutDurationMinutes: 15,
  sessionDurationMinutes: 480,
  passwordResetExpiryMinutes: 15,
  allowTestRoleSimulation: false,
};

export const ZERO_COST_TOOL_REGISTER: ZeroCostToolItem[] = [
  {
    layer: 'Web Frontend',
    toolName: 'React 19, TypeScript, Vite, Tailwind CSS',
    licenseType: 'MIT Open Source',
    deploymentMode: 'LOCAL_OPEN_SOURCE',
    monthlyCostInr: 0,
    controlRule: 'Open-source; pin dependency versions; no paid UI kits.',
  },
  {
    layer: 'Application Backend & Auth',
    toolName: 'Node.js, Express, native node:crypto (scrypt + RFC 6238 TOTP)',
    licenseType: 'MIT Open Source',
    deploymentMode: 'LOCAL_OPEN_SOURCE',
    monthlyCostInr: 0,
    controlRule: 'Zero external paid auth/OTP providers; runs locally.',
  },
  {
    layer: 'Transactional Database',
    toolName: 'PostgreSQL Community Edition (DATABASE_URL) / Local SQLite fallback',
    licenseType: 'PostgreSQL License / Public Domain',
    deploymentMode: 'LOCAL_OPEN_SOURCE',
    monthlyCostInr: 0,
    controlRule: 'Local instance only; no managed DB subscription.',
  },
  {
    layer: 'External KYC / Bureau / OCR',
    toolName: 'Provider-Neutral Deterministic Mock Adapters (SANDBOX_MOCK)',
    licenseType: 'Internal Open Source',
    deploymentMode: 'LOCAL_OPEN_SOURCE',
    monthlyCostInr: 0,
    controlRule: 'All responses labelled SIMULATED / MOCK; no paid APIs.',
  },
  {
    layer: 'Backup & Restore',
    toolName: 'Local logical snapshot export + PostgreSQL pg_dump/psql / SQLite CLI',
    licenseType: 'Open Source / Built-in',
    deploymentMode: 'LOCAL_OPEN_SOURCE',
    monthlyCostInr: 0,
    controlRule: 'Stored on local/removable drive; no paid cloud backup.',
  },
  {
    layer: 'Testing & Developer Tooling',
    toolName: 'Git, VS Code, Node Test Runner, TypeScript Compiler',
    licenseType: 'Open Source / Free Edition',
    deploymentMode: 'LOCAL_OPEN_SOURCE',
    monthlyCostInr: 0,
    controlRule: 'No paid CI/CD runners, container registries, or APM suites.',
  },
];

export type SqlParam = string | number | null;

export interface SqlRunResult {
  changes: number;
}

export interface SqlExecutor {
  kind: 'postgres' | 'sqlite';
  exec(sql: string): Promise<void>;
  all<T = Record<string, unknown>>(sql: string, params?: SqlParam[]): Promise<T[]>;
  get<T = Record<string, unknown>>(sql: string, params?: SqlParam[]): Promise<T | undefined>;
  run(sql: string, params?: SqlParam[]): Promise<SqlRunResult>;
}

export interface SqlDriver extends SqlExecutor {
  transaction<T>(fn: (tx: SqlExecutor) => Promise<T>): Promise<T>;
  close(): Promise<void>;
}

export function toPostgresPlaceholders(sql: string): string {
  let idx = 0;
  let inSingleQuote = false;
  let out = '';
  for (let i = 0; i < sql.length; i++) {
    const ch = sql[i];
    if (ch === "'") {
      out += ch;
      if (inSingleQuote && sql[i + 1] === "'") {
        // Escaped single quote inside SQL literal
        out += "'";
        i++;
      } else {
        inSingleQuote = !inSingleQuote;
      }
    } else if (ch === '?' && !inSingleQuote) {
      out += `$${++idx}`;
    } else {
      out += ch;
    }
  }
  return out;
}

export function resolveSqlitePath(databaseUrl?: string): string {
  const defaultPath = path.resolve(process.cwd(), 'data', 'loanfac.sqlite');
  if (!databaseUrl || !databaseUrl.trim()) {
    return defaultPath;
  }
  const trimmed = databaseUrl.trim();
  const isExplicitSqlite =
    /^(file:|sqlite:)/i.test(trimmed) ||
    trimmed === ':memory:' ||
    /\.(sqlite|sqlite3|db)$/i.test(trimmed) ||
    /[\\/]/.test(trimmed);
  if (!isExplicitSqlite) {
    return defaultPath;
  }
  const stripped = trimmed.replace(/^(file:|sqlite:)/i, '');
  if (stripped === ':memory:') return ':memory:';
  return path.isAbsolute(stripped) ? stripped : path.resolve(process.cwd(), stripped);
}

function isLoopbackHost(hostname: string): boolean {
  const normalized = hostname.trim().toLowerCase().replace(/^\[|\]$/g, '');
  return normalized === 'localhost' || normalized === '127.0.0.1' || normalized === '::1';
}

/**
 * M2.1 Gate Closure (DEF-M2.1-004):
 * Enforces TLS certificate and hostname verification for all remote (non-loopback) PostgreSQL connections.
 * Never sets rejectUnauthorized: false for remote deployments; fails closed if insecure sslmode is requested
 * or if a configured custom CA file cannot be read.
 */
export function resolvePostgresSslConfig(
  databaseUrl: string,
  env: NodeJS.ProcessEnv = process.env
): tls.ConnectionOptions | undefined {
  let parsed: URL;
  try {
    parsed = new URL(databaseUrl);
  } catch {
    throw new PostgresTlsConfigError('Invalid PostgreSQL DATABASE_URL format.');
  }

  const loopback = isLoopbackHost(parsed.hostname);
  const rawSslMode = (parsed.searchParams.get('sslmode') || env.PGSSLMODE || '').trim().toLowerCase();

  const buildVerifiedTlsOptions = (): tls.ConnectionOptions => {
    const caPath = (env.PGSSLROOTCERT || env.LOS_PG_CA_CERT_PATH || '').trim();
    let ca: string | undefined;
    if (caPath) {
      if (!fs.existsSync(caPath)) {
        throw new PostgresTlsConfigError(
          `Configured PostgreSQL CA certificate file not found at "${caPath}". Refusing unverified TLS connection.`
        );
      }
      ca = fs.readFileSync(caPath, 'utf8');
    }
    return {
      rejectUnauthorized: true,
      minVersion: 'TLSv1.2',
      checkServerIdentity: tls.checkServerIdentity,
      ...(ca ? { ca } : {}),
    };
  };

  if (loopback) {
    if (!rawSslMode || rawSslMode === 'disable' || rawSslMode === 'allow' || rawSslMode === 'prefer') {
      return undefined;
    }
    if (rawSslMode === 'no-verify') {
      throw new PostgresTlsConfigError('Refusing insecure PostgreSQL sslmode=no-verify.');
    }
    return buildVerifiedTlsOptions();
  }

  // Remote PostgreSQL host: TLS certificate & hostname verification is mandatory.
  if (rawSslMode === 'disable' || rawSslMode === 'allow' || rawSslMode === 'prefer' || rawSslMode === 'no-verify') {
    throw new PostgresTlsConfigError(
      `Remote PostgreSQL host "${parsed.hostname}" requires verified TLS (certificate and hostname verification). Refusing insecure sslmode="${rawSslMode}".`
    );
  }

  return buildVerifiedTlsOptions();
}

export function createSqlDriver(databaseUrlOverride?: string): SqlDriver {
  const databaseUrl = (databaseUrlOverride ?? process.env.DATABASE_URL)?.trim();
  if (databaseUrl && /^postgres(ql)?:\/\//i.test(databaseUrl)) {
    const sslConfig = resolvePostgresSslConfig(databaseUrl);
    const pool = new Pool({
      connectionString: databaseUrl,
      ssl: sslConfig,
      max: 10,
    });
    return {
      kind: 'postgres',
      async exec(sql: string) {
        await pool.query(sql);
      },
      async all<T>(sql: string, params: SqlParam[] = []) {
        const result = await pool.query(toPostgresPlaceholders(sql), params);
        return result.rows as T[];
      },
      async get<T>(sql: string, params: SqlParam[] = []) {
        const result = await pool.query(toPostgresPlaceholders(sql), params);
        return result.rows[0] as T | undefined;
      },
      async run(sql: string, params: SqlParam[] = []) {
        const result = await pool.query(toPostgresPlaceholders(sql), params);
        return { changes: typeof result.rowCount === 'number' ? result.rowCount : 0 };
      },
      async transaction<T>(fn: (tx: SqlExecutor) => Promise<T>): Promise<T> {
        const client = await pool.connect();
        const txExecutor: SqlExecutor = {
          kind: 'postgres',
          async exec(sql: string) {
            await client.query(sql);
          },
          async all<R>(sql: string, params: SqlParam[] = []) {
            const result = await client.query(toPostgresPlaceholders(sql), params);
            return result.rows as R[];
          },
          async get<R>(sql: string, params: SqlParam[] = []) {
            const result = await client.query(toPostgresPlaceholders(sql), params);
            return result.rows[0] as R | undefined;
          },
          async run(sql: string, params: SqlParam[] = []) {
            const result = await client.query(toPostgresPlaceholders(sql), params);
            return { changes: typeof result.rowCount === 'number' ? result.rowCount : 0 };
          },
        };
        try {
          await client.query('BEGIN');
          const result = await fn(txExecutor);
          await client.query('COMMIT');
          return result;
        } catch (err) {
          try {
            await client.query('ROLLBACK');
          } catch {
            // Preserve original error
          }
          throw err;
        } finally {
          client.release();
        }
      },
      async close() {
        await pool.end();
      },
    };
  }

  const sqlitePath = resolveSqlitePath(databaseUrl);
  if (sqlitePath !== ':memory:') {
    fs.mkdirSync(path.dirname(sqlitePath), { recursive: true });
  }
  const sqlite = new DatabaseSync(sqlitePath);
  sqlite.exec('PRAGMA journal_mode = WAL;');
  sqlite.exec('PRAGMA foreign_keys = ON;');
  sqlite.exec('PRAGMA busy_timeout = 5000;');

  // Serialize async transaction callbacks so SQLite never interleaves BEGIN/COMMIT across concurrent promises
  let txChain: Promise<unknown> = Promise.resolve();

  const baseExecutor: SqlExecutor = {
    kind: 'sqlite',
    async exec(sql: string) {
      sqlite.exec(sql);
    },
    async all<T>(sql: string, params: SqlParam[] = []) {
      const stmt = sqlite.prepare(sql);
      return stmt.all(...params) as T[];
    },
    async get<T>(sql: string, params: SqlParam[] = []) {
      const stmt = sqlite.prepare(sql);
      return stmt.get(...params) as T | undefined;
    },
    async run(sql: string, params: SqlParam[] = []) {
      const stmt = sqlite.prepare(sql);
      const info = stmt.run(...params);
      return { changes: Number(info.changes ?? 0) };
    },
  };

  return {
    ...baseExecutor,
    async transaction<T>(fn: (tx: SqlExecutor) => Promise<T>): Promise<T> {
      const runTx = async (): Promise<T> => {
        sqlite.exec('BEGIN IMMEDIATE;');
        try {
          const result = await fn(baseExecutor);
          sqlite.exec('COMMIT;');
          return result;
        } catch (err) {
          try {
            sqlite.exec('ROLLBACK;');
          } catch {
            // Preserve original error
          }
          throw err;
        }
      };
      const queued = txChain.then(runTx, runTx);
      txChain = queued.then(
        () => undefined,
        () => undefined
      );
      return queued;
    },
    async close() {
      sqlite.close();
    },
  };
}

function hoursFromNow(hours: number): string {
  return new Date(Date.now() + hours * 3600 * 1000).toISOString();
}

function daysAgo(days: number): string {
  return new Date(Date.now() - days * 86400 * 1000).toISOString();
}

function buildSeedUsers(): UserAccount[] {
  // Section 25.1: No default/hardcoded System Administrator account or password is shipped.
  // Operational personas below are explicitly marked as Synthetic Test Data without credentials
  // until an administrator provisions or resets credentials via System Administration -> User Management.
  const allProducts: LoanProduct[] = ['LOAN_AGAINST_PROPERTY', 'BUSINESS_LOAN', 'PERSONAL_LOAN'];
  const seededAt = daysAgo(5);
  return [
    {
      id: 'USR-SALES-01',
      name: 'Rohan Kulkarni',
      email: 'rohan.kulkarni@loanfac.in',
      role: 'SALES_EXECUTIVE',
      employeeId: 'SYN-EMP-101',
      phone: '+91-98200-00101',
      employmentStatus: 'ACTIVE_EMPLOYEE',
      location: 'Mumbai - Andheri West',
      businessUnit: 'Retail Lending Sales',
      reportingManager: 'Siddharth Mehta',
      branch: 'Mumbai West',
      region: 'West',
      products: allProducts,
      status: 'ACTIVE',
      mfaEnabled: false,
      mfaEnrolled: false,
      mustChangePassword: false,
      failedLoginCount: 0,
      isSynthetic: true,
      createdAt: seededAt,
      updatedAt: seededAt,
      approvalLimitLakhs: 0,
    },
    {
      id: 'USR-DSA-01',
      name: 'Neha Deshmukh (Apex Finserv)',
      email: 'neha@apexfinserv.in',
      role: 'DSA_CONNECTOR',
      employeeId: 'SYN-DSA-408',
      phone: '+91-98200-00408',
      employmentStatus: 'EXTERNAL_DSA',
      location: 'Mumbai - Bandra',
      businessUnit: 'External Channel Partners',
      reportingManager: 'Siddharth Mehta',
      branch: 'Mumbai West',
      region: 'West',
      products: ['LOAN_AGAINST_PROPERTY', 'BUSINESS_LOAN'],
      status: 'ACTIVE',
      mfaEnabled: false,
      mfaEnrolled: false,
      mustChangePassword: false,
      failedLoginCount: 0,
      isSynthetic: true,
      createdAt: seededAt,
      updatedAt: seededAt,
      approvalLimitLakhs: 0,
      dsaCode: 'DSA-MH-408',
    },
    {
      id: 'USR-BM-01',
      name: 'Siddharth Mehta',
      email: 'siddharth.mehta@loanfac.in',
      role: 'BRANCH_MANAGER',
      employeeId: 'SYN-EMP-102',
      phone: '+91-98200-00102',
      employmentStatus: 'ACTIVE_EMPLOYEE',
      location: 'Mumbai - Andheri West',
      businessUnit: 'Branch Banking & Origination',
      reportingManager: 'Deepak Malhotra',
      branch: 'Mumbai West',
      region: 'West',
      products: allProducts,
      status: 'ACTIVE',
      mfaEnabled: false,
      mfaEnrolled: false,
      mustChangePassword: false,
      failedLoginCount: 0,
      isSynthetic: true,
      createdAt: seededAt,
      updatedAt: seededAt,
      approvalLimitLakhs: 35,
    },
    {
      id: 'USR-OPS-01',
      name: 'Priya Nair',
      email: 'priya.nair@loanfac.in',
      role: 'OPERATIONS_EXECUTIVE',
      employeeId: 'SYN-EMP-103',
      phone: '+91-98200-00103',
      employmentStatus: 'ACTIVE_EMPLOYEE',
      location: 'Mumbai - Lower Parel',
      businessUnit: 'Central Operations & KYC',
      reportingManager: 'Anil Gokhale',
      branch: 'Mumbai West',
      region: 'West',
      products: allProducts,
      status: 'ACTIVE',
      mfaEnabled: false,
      mfaEnrolled: false,
      mustChangePassword: false,
      failedLoginCount: 0,
      isSynthetic: true,
      createdAt: seededAt,
      updatedAt: seededAt,
      approvalLimitLakhs: 0,
    },
    {
      id: 'USR-OPSMGR-01',
      name: 'Anil Gokhale',
      email: 'anil.gokhale@loanfac.in',
      role: 'OPERATIONS_MANAGER',
      employeeId: 'SYN-EMP-104',
      phone: '+91-98200-00104',
      employmentStatus: 'ACTIVE_EMPLOYEE',
      location: 'Mumbai - Lower Parel',
      businessUnit: 'Central Operations & KYC',
      reportingManager: 'Deepak Malhotra',
      branch: 'Mumbai West',
      region: 'West',
      products: allProducts,
      status: 'ACTIVE',
      mfaEnabled: false,
      mfaEnrolled: false,
      mustChangePassword: false,
      failedLoginCount: 0,
      isSynthetic: true,
      createdAt: seededAt,
      updatedAt: seededAt,
      approvalLimitLakhs: 0,
    },
    {
      id: 'USR-CRED-01',
      name: 'Kavita Subramanian',
      email: 'kavita.subramanian@loanfac.in',
      role: 'CREDIT_MANAGER',
      employeeId: 'SYN-EMP-105',
      phone: '+91-98200-00105',
      employmentStatus: 'ACTIVE_EMPLOYEE',
      location: 'Mumbai - BKC',
      businessUnit: 'Credit Risk & Underwriting',
      reportingManager: 'Deepak Malhotra',
      branch: 'Mumbai West',
      region: 'West',
      products: allProducts,
      status: 'ACTIVE',
      mfaEnabled: false,
      mfaEnrolled: false,
      mustChangePassword: false,
      failedLoginCount: 0,
      isSynthetic: true,
      createdAt: seededAt,
      updatedAt: seededAt,
      approvalLimitLakhs: 100,
    },
    {
      id: 'USR-LEG-01',
      name: 'Adv. Rajeshwari Iyer',
      email: 'rajeshwari.iyer@loanfac.in',
      role: 'LEGAL_EXECUTIVE',
      employeeId: 'SYN-CON-201',
      phone: '+91-98200-00201',
      employmentStatus: 'CONTRACTOR',
      location: 'Mumbai - Fort',
      businessUnit: 'Legal & Title Verification',
      reportingManager: 'Anil Gokhale',
      branch: 'Mumbai West',
      region: 'West',
      products: allProducts,
      status: 'ACTIVE',
      mfaEnabled: false,
      mfaEnrolled: false,
      mustChangePassword: false,
      failedLoginCount: 0,
      isSynthetic: true,
      createdAt: seededAt,
      updatedAt: seededAt,
      approvalLimitLakhs: 0,
    },
    {
      id: 'USR-TECH-01',
      name: 'Vikramaditya Joshi',
      email: 'vikram.joshi@loanfac.in',
      role: 'TECHNICAL_EXECUTIVE',
      employeeId: 'SYN-CON-202',
      phone: '+91-98200-00202',
      employmentStatus: 'CONTRACTOR',
      location: 'Mumbai - Dadar',
      businessUnit: 'Technical Valuation',
      reportingManager: 'Anil Gokhale',
      branch: 'Mumbai West',
      region: 'West',
      products: allProducts,
      status: 'ACTIVE',
      mfaEnabled: false,
      mfaEnrolled: false,
      mustChangePassword: false,
      failedLoginCount: 0,
      isSynthetic: true,
      createdAt: seededAt,
      updatedAt: seededAt,
      approvalLimitLakhs: 0,
    },
    {
      id: 'USR-REG-01',
      name: 'Deepak Malhotra',
      email: 'deepak.malhotra@loanfac.in',
      role: 'REGIONAL_MANAGER',
      employeeId: 'SYN-EMP-106',
      phone: '+91-98200-00106',
      employmentStatus: 'ACTIVE_EMPLOYEE',
      location: 'Mumbai - BKC Regional HQ',
      businessUnit: 'West Regional Credit & Business',
      reportingManager: 'Head of Lending',
      branch: 'Mumbai Regional Office',
      region: 'West',
      products: allProducts,
      status: 'ACTIVE',
      mfaEnabled: false,
      mfaEnrolled: false,
      mustChangePassword: false,
      failedLoginCount: 0,
      isSynthetic: true,
      createdAt: seededAt,
      updatedAt: seededAt,
      approvalLimitLakhs: 500,
    },
    {
      id: 'USR-DISB-01',
      name: 'Meera Chatterjee',
      email: 'meera.chatterjee@loanfac.in',
      role: 'DISBURSEMENT_EXECUTIVE',
      employeeId: 'SYN-EMP-107',
      phone: '+91-98200-00107',
      employmentStatus: 'ACTIVE_EMPLOYEE',
      location: 'Mumbai - Lower Parel',
      businessUnit: 'Disbursement Operations',
      reportingManager: 'Suresh Raghavan',
      branch: 'Mumbai West',
      region: 'West',
      products: allProducts,
      status: 'ACTIVE',
      mfaEnabled: false,
      mfaEnrolled: false,
      mustChangePassword: false,
      failedLoginCount: 0,
      isSynthetic: true,
      createdAt: seededAt,
      updatedAt: seededAt,
      approvalLimitLakhs: 0,
    },
    {
      id: 'USR-FIN-01',
      name: 'Suresh Raghavan',
      email: 'suresh.raghavan@loanfac.in',
      role: 'FINANCE_MANAGER',
      employeeId: 'SYN-EMP-108',
      phone: '+91-98200-00108',
      employmentStatus: 'ACTIVE_EMPLOYEE',
      location: 'Mumbai - BKC Regional HQ',
      businessUnit: 'Treasury & Disbursement Control',
      reportingManager: 'CFO Office',
      branch: 'Mumbai Regional Office',
      region: 'West',
      products: allProducts,
      status: 'ACTIVE',
      mfaEnabled: false,
      mfaEnrolled: false,
      mustChangePassword: false,
      failedLoginCount: 0,
      isSynthetic: true,
      createdAt: seededAt,
      updatedAt: seededAt,
      approvalLimitLakhs: 500,
    },
    {
      id: 'USR-AUD-01',
      name: 'Sunita Bansal',
      email: 'sunita.bansal@loanfac.in',
      role: 'AUDITOR',
      employeeId: 'SYN-AUD-301',
      phone: '+91-98200-00301',
      employmentStatus: 'ACTIVE_EMPLOYEE',
      location: 'Mumbai - Head Office',
      businessUnit: 'Internal Audit & Compliance',
      reportingManager: 'Audit Committee',
      branch: 'Head Office',
      region: 'All',
      products: allProducts,
      status: 'ACTIVE',
      mfaEnabled: false,
      mfaEnrolled: false,
      mustChangePassword: false,
      failedLoginCount: 0,
      isSynthetic: true,
      createdAt: seededAt,
      updatedAt: seededAt,
      approvalLimitLakhs: 0,
    },
  ];
}

function buildSeedReleaseGates(): ReleaseGateItem[] {
  return [
    {
      id: 'G0',
      name: 'G0 — Environment',
      scope: 'LOCAL_UAT_BASELINE',
      exitCriteria:
        'Local toolchain installed; application starts locally; SQL database persists data; no paid service dependency.',
      status: 'PASSED',
      verifiedBy: 'Zero-Cost Baseline Verification',
      verifiedAt: daysAgo(1),
      notes: 'Runs locally on zero-cost SQLite/PostgreSQL driver with zero paid cloud dependencies.',
    },
    {
      id: 'G1',
      name: 'G1 — Core LOS',
      scope: 'LOCAL_UAT_BASELINE',
      exitCriteria:
        'Lead, application, applicants, products, documents, liabilities, banking and property workflows operate against local database.',
      status: 'PASSED',
      verifiedBy: 'Zero-Cost Baseline Verification',
      verifiedAt: daysAgo(1),
      notes: 'Multi-product LAP, Business Loan, and Personal Loan workflows persisted to SQL.',
    },
    {
      id: 'G2',
      name: 'G2 — Workflow & IAM Controls',
      scope: 'LOCAL_UAT_BASELINE',
      exitCriteria:
        'Configurable workflow, first-admin bootstrap, RBAC, maker-checker, TOTP MFA, audit history and exception handling pass tests.',
      status: 'IN_PROGRESS',
      notes: 'Verify first-admin bootstrap, User Management, TOTP MFA, lockout, and audit logs.',
    },
    {
      id: 'G3',
      name: 'G3 — Assessment',
      scope: 'LOCAL_UAT_BASELINE',
      exitCriteria:
        'Calculations use approved, versioned test parameters; unapproved policy values remain disabled or explicitly marked placeholders.',
      status: 'PASSED',
      verifiedBy: 'Zero-Cost Baseline Verification',
      verifiedAt: daysAgo(1),
      notes: 'Dynamic policy_rules table controls FOIR, LTV, CIBIL, vintage, and deviation approval locks.',
    },
    {
      id: 'G4',
      name: 'G4 — Android / Field Sync',
      scope: 'LOCAL_UAT_BASELINE',
      exitCriteria:
        'Internal sales app captures drafts, handles offline state and synchronises without silent loss or duplicate creation.',
      status: 'PASSED',
      verifiedBy: 'Zero-Cost Baseline Verification',
      verifiedAt: daysAgo(1),
      notes: 'Idempotent sync queue and version conflict detection active.',
    },
    {
      id: 'G5',
      name: 'G5 — Test & Local UAT',
      scope: 'LOCAL_UAT_BASELINE',
      exitCriteria:
        'Automated tests, security checks, backup/restore test and synthetic-data UAT completed and recorded.',
      status: 'IN_PROGRESS',
      notes: 'Complete local backup/restore verification in System Administration -> Zero-Cost Baseline.',
    },
    {
      id: 'G6',
      name: 'G6 — Production Readiness Review',
      scope: 'PRODUCTION_READINESS',
      exitCriteria:
        'Separate governance decision on managed hosting, TLS/domain, off-device backup/DR, monitoring, live provider contracts, compliance, support, operating cost and formal sign-offs.',
      status: 'DEFERRED_PRE_PROD',
      notes: 'Explicitly separated from local zero-cost baseline per Section 21.9. Do not process real customer data until signed off.',
    },
  ];
}

function buildSeedPolicies(): ProductPolicyRule[] {
  return [
    {
      product: 'LOAN_AGAINST_PROPERTY',
      version: 'POL-LAP-2026.1',
      effectiveDate: '2026-12-01',
      status: 'APPROVED',
      maxFoirPct: 55,
      maxLtvPct: 65,
      minCibilScore: 700,
      minBusinessVintageMonths: 36,
      requireLegalTechnical: true,
      deviationApprovalRole: 'REGIONAL_MANAGER',
      baseInterestRatePct: 9.85,
      minAgeYears: 23,
      maxAgeAtMaturitySalaried: 60,
      maxAgeAtMaturitySelfEmployed: 65,
      maxTenureMonths: 180,
      maxLoanAmountLakhs: 400,
      allowPartialDisbursement: true,
      maxFundingVarianceAmount: 50000,
      allowAutomatedFinalApproval: false,
    },
    {
      product: 'BUSINESS_LOAN',
      version: 'POL-BL-2026.1',
      effectiveDate: '2026-12-01',
      status: 'APPROVED',
      maxFoirPct: 50,
      maxLtvPct: 0,
      minCibilScore: 710,
      minBusinessVintageMonths: 24,
      requireLegalTechnical: false,
      deviationApprovalRole: 'CREDIT_MANAGER',
      baseInterestRatePct: 14.5,
      minAgeYears: 23,
      maxAgeAtMaturitySalaried: 60,
      maxAgeAtMaturitySelfEmployed: 65,
      maxTenureMonths: 60,
      maxLoanAmountLakhs: 100,
      allowPartialDisbursement: false,
      maxFundingVarianceAmount: 50000,
      allowAutomatedFinalApproval: false,
    },
    {
      product: 'PERSONAL_LOAN',
      version: 'POL-PL-2026.1',
      effectiveDate: '2026-12-01',
      status: 'APPROVED',
      maxFoirPct: 55,
      maxLtvPct: 0,
      minCibilScore: 720,
      minBusinessVintageMonths: 0,
      requireLegalTechnical: false,
      deviationApprovalRole: 'BRANCH_MANAGER',
      baseInterestRatePct: 13.25,
      minAgeYears: 21,
      maxAgeAtMaturitySalaried: 60,
      maxAgeAtMaturitySelfEmployed: 62,
      maxTenureMonths: 60,
      maxLoanAmountLakhs: 35,
      allowPartialDisbursement: false,
      maxFundingVarianceAmount: 25000,
      allowAutomatedFinalApproval: false,
    },
  ];
}

function buildSeedOpenDecisions(): OpenDecisionItem[] {
  return [
    { id: 'OD-001', decisionRequired: 'Approved product variants, eligibility and product-specific field applicability', ownerToConfirm: 'Product / Business', blockingArea: 'Product configuration', status: 'SIGNED_OFF', signedOffBy: 'Arjun Sengupta (SYSTEM_ADMIN)', signedOffAt: daysAgo(10), notes: 'Configured LAP, Business Loan, and Personal Loan matrix.' },
    { id: 'OD-002', decisionRequired: 'Credit policy: FOIR, LTV, CIBIL, business vintage, age, tenure and deviation thresholds', ownerToConfirm: 'Credit / Risk', blockingArea: 'Eligibility and underwriting', status: 'SIGNED_OFF', signedOffBy: 'Deepak Malhotra (REGIONAL_MANAGER)', signedOffAt: daysAgo(10), notes: 'Baseline thresholds loaded into policy_rules SQL table.' },
    { id: 'OD-003', decisionRequired: 'Delegation of authority and deviation approval matrix', ownerToConfirm: 'Credit / Risk / Business', blockingArea: 'Approvals', status: 'SIGNED_OFF', signedOffBy: 'Deepak Malhotra (REGIONAL_MANAGER)', signedOffAt: daysAgo(10), notes: 'Deviation mitigant lock enforced per product deviation_approval_role.' },
    { id: 'OD-004', decisionRequired: 'Actual workflow stages, sequence, parallel tasks and mandatory gates', ownerToConfirm: 'Operations / Credit', blockingArea: 'Workflow engine', status: 'SIGNED_OFF', signedOffBy: 'Anil Gokhale (OPERATIONS_MANAGER)', signedOffAt: daysAgo(10), notes: 'Legal & Technical stages dynamically bypassed when require_legal_technical = false.' },
    { id: 'OD-005', decisionRequired: 'Branch, region, sales, DSA and connector hierarchy', ownerToConfirm: 'Business / HR / Operations', blockingArea: 'RBAC and assignment', status: 'PENDING_SIGN_OFF' },
    { id: 'OD-006', decisionRequired: 'KYC, bureau, OCR, bank analysis, SMS, email and eSign providers', ownerToConfirm: 'Technology / Procurement / Compliance', blockingArea: 'Integrations', status: 'PENDING_SIGN_OFF' },
    { id: 'OD-007', decisionRequired: 'Document checklist by product, applicant type and customer segment', ownerToConfirm: 'Operations / Credit / Legal', blockingArea: 'Document management', status: 'PENDING_SIGN_OFF' },
    { id: 'OD-008', decisionRequired: 'Legal and technical checklists, valuation basis and clearance criteria', ownerToConfirm: 'Legal / Technical', blockingArea: 'Property assessment', status: 'PENDING_SIGN_OFF' },
    { id: 'OD-009', decisionRequired: 'Sanction terms, conditions, templates and validity rules', ownerToConfirm: 'Credit / Operations / Legal', blockingArea: 'Sanction', status: 'PENDING_SIGN_OFF' },
    { id: 'OD-010', decisionRequired: 'Disbursement controls, beneficiary validation and payment authorisation', ownerToConfirm: 'Finance / Operations', blockingArea: 'Disbursement', status: 'PENDING_SIGN_OFF' },
    { id: 'OD-011', decisionRequired: 'Data classification, retention, archival, deletion and consent notices', ownerToConfirm: 'Legal / Compliance / Security', blockingArea: 'Privacy and records', status: 'PENDING_SIGN_OFF' },
    { id: 'OD-012', decisionRequired: 'Expected volumes, peak concurrency, availability, RPO and RTO', ownerToConfirm: 'Technology / Business', blockingArea: 'Infrastructure sizing', status: 'PENDING_SIGN_OFF' },
    { id: 'OD-013', decisionRequired: 'Android supported OS versions, device controls and mobile distribution', ownerToConfirm: 'Technology / Security', blockingArea: 'Mobile release', status: 'PENDING_SIGN_OFF' },
    { id: 'OD-014', decisionRequired: 'MIS definitions, ownership and reconciliation rules', ownerToConfirm: 'Business / Finance', blockingArea: 'Reporting', status: 'PENDING_SIGN_OFF' },
  ];
}

function buildSeedLeads(): Lead[] {
  return [
    {
      id: 'LD-2026-1001',
      customerName: 'Harshvardhan Singhania',
      mobile: '9811349021',
      email: 'harsh.singhania@medtechdist.in',
      pan: 'BFTPS2910M',
      product: 'LOAN_AGAINST_PROPERTY',
      requestedAmount: 12000000,
      city: 'Mumbai',
      branch: 'Mumbai West',
      region: 'West',
      sourcingChannel: 'Connector',
      sourcingPartnerName: 'Westside Property Advisors',
      sourcingPartnerCode: 'CON-MH-119',
      assignedUserId: 'USR-SALES-01',
      assignedUserName: 'Rohan Kulkarni',
      status: 'CONVERTED',
      duplicateFlag: false,
      duplicateMatchIds: [],
      linkedApplicationId: 'LF-LAP-2026-0001',
      createdAt: daysAgo(12),
      updatedAt: daysAgo(10),
      ownershipHistory: [],
    },
    {
      id: 'LD-2026-1002',
      customerName: 'Meenakshi Sundaram',
      mobile: '9845221904',
      email: 'meenakshi.s@msprecision.in',
      pan: 'AAHCM7719E',
      product: 'BUSINESS_LOAN',
      requestedAmount: 4500000,
      city: 'Pune',
      branch: 'Mumbai West',
      region: 'West',
      sourcingChannel: 'DSA',
      sourcingPartnerName: 'Apex Finserv',
      sourcingPartnerCode: 'DSA-MH-408',
      assignedUserId: 'USR-SALES-01',
      assignedUserName: 'Rohan Kulkarni',
      status: 'CONVERTED',
      duplicateFlag: false,
      duplicateMatchIds: [],
      linkedApplicationId: 'LF-BL-2026-0002',
      createdAt: daysAgo(6),
      updatedAt: daysAgo(5),
      ownershipHistory: [],
    },
    {
      id: 'LD-2026-1003',
      customerName: 'Kunal Rameshwar Tiwari',
      mobile: '9820773145',
      email: 'kunal.tiwari@example.in',
      pan: 'CDTPT5492R',
      product: 'PERSONAL_LOAN',
      requestedAmount: 800000,
      city: 'Thane',
      branch: 'Mumbai West',
      region: 'West',
      sourcingChannel: 'Direct',
      sourcingPartnerName: 'Direct Branch Walk-in',
      sourcingPartnerCode: 'DIR-MW-01',
      assignedUserId: 'USR-SALES-01',
      assignedUserName: 'Rohan Kulkarni',
      status: 'CONVERTED',
      duplicateFlag: false,
      duplicateMatchIds: [],
      linkedApplicationId: 'LF-PL-2026-0003',
      createdAt: daysAgo(4),
      updatedAt: daysAgo(3),
      ownershipHistory: [],
    },
    {
      id: 'LD-2026-1004',
      customerName: 'Shruti & Nikhil Patwardhan',
      mobile: '9769503318',
      email: 'shruti.patwardhan@example.in',
      pan: 'CEKPP6104R',
      product: 'LOAN_AGAINST_PROPERTY',
      requestedAmount: 7500000,
      city: 'Thane',
      branch: 'Mumbai West',
      region: 'West',
      sourcingChannel: 'DSA',
      sourcingPartnerName: 'Apex Finserv',
      sourcingPartnerCode: 'DSA-MH-408',
      assignedUserId: 'USR-SALES-01',
      assignedUserName: 'Rohan Kulkarni',
      status: 'QUALIFIED',
      duplicateFlag: false,
      duplicateMatchIds: [],
      createdAt: daysAgo(2),
      updatedAt: daysAgo(1),
      ownershipHistory: [],
    },
  ];
}

function buildSeedApplications(): LoanApplication[] {
  return [
    // =========================================================================
    // DEMO SCENARIO 1: Clean LAP Approval (Secured, Legal & Tech CLEARED, 0 Deviations, Sanctioned)
    // =========================================================================
    {
      id: 'LF-LAP-2026-0001',
      leadId: 'LD-2026-1001',
      product: 'LOAN_AGAINST_PROPERTY',
      status: 'SANCTIONED',
      currentStage: 10,
      branch: 'Mumbai West',
      region: 'West',
      sourcingChannel: 'Connector',
      sourcingPartnerName: 'Westside Property Advisors',
      sourcingPartnerCode: 'CON-MH-119',
      createdByUserId: 'USR-SALES-01',
      createdByName: 'Rohan Kulkarni',
      assignedOwnerId: 'USR-DISB-01',
      assignedOwnerName: 'Meera Chatterjee',
      slaDueAt: hoursFromNow(30),
      createdAt: daysAgo(10),
      updatedAt: daysAgo(1),
      version: 2,
      parties: [
        {
          id: 'PTY-101',
          partyType: 'APPLICANT',
          fullName: 'Harshvardhan Singhania',
          fatherOrSpouseName: 'S/o Mahendra Singhania',
          motherName: 'Geeta Singhania',
          dob: '1981-08-19',
          age: 45,
          gender: 'Male',
          maritalStatus: 'Married',
          nationality: 'Indian',
          category: 'General',
          dependants: 3,
          currentAddress: {
            line1: '402, Sea Breeze Residency, Juhu Tara Road',
            landmark: 'Near Juhu Gymkhana',
            city: 'Mumbai',
            state: 'Maharashtra',
            pin: '400049',
            occupancyType: 'Owned',
            residenceDurationYears: 14,
          },
          permanentAddress: {
            line1: '402, Sea Breeze Residency, Juhu Tara Road',
            landmark: 'Near Juhu Gymkhana',
            city: 'Mumbai',
            state: 'Maharashtra',
            pin: '400049',
          },
          communicationAddressRef: 'CURRENT',
          phoneStd: '022-26184420',
          mobile: '9811349021',
          email: 'harsh.singhania@medtechdist.in',
          contactVerified: true,
          pan: 'BFTPS2910M',
          passportNo: 'K8192045',
          voterId: '',
          drivingLicence: 'MH0220080091823',
          aadhaar: '882341097723',
          nregaCard: '',
          ckycNumber: '40007722918234',
          tin: '27BFTPS2910M1Z8',
          tan: 'MUMS88421D',
          cin: '',
          occupation: 'Self-Employed Business',
          businessVintageMonths: 84,
          qualification: 'B.Com (Hons)',
          designation: 'Proprietor',
          retirementAge: 65,
          employeeNumber: '',
          employerName: 'Singhania MedTech Distributors',
          employerAddress: 'Gala 14, Shah Industrial Estate, Andheri West',
          employerLandmark: 'Off Veera Desai Road',
          employerState: 'Maharashtra',
          employerPin: '400053',
          employerPhone: '022-26731100',
          organisationType: 'Proprietorship',
          industry: 'Healthcare Distribution',
          declaredMonthlyIncome: 520000,
          declaredOtherIncome: 60000,
          otherIncomeSource: 'Fixed deposit & commercial rental',
          assessedMonthlyIncome: 495000,
          assessedOtherIncome: 45000,
          assessmentRemarks: '3-year audited ITR cash profit verified; 7-year continuous GST filing vintage.',
        },
      ],
      existingLoans: [
        {
          id: 'LIAB-101',
          loanType: 'Working Capital OD',
          institution: 'Kotak Mahindra Bank',
          loanAmount: 5000000,
          tenureMonths: 36,
          emisPaid: 14,
          declaredEmi: 48000,
          assessedEmi: 48000,
          includeInFoir: true,
        },
      ],
      bankAccounts: [
        {
          id: 'BNK-101',
          accountType: 'Current',
          bankName: 'Kotak Mahindra Bank',
          accountHolder: 'Singhania MedTech Distributors',
          accountNumber: '621104829104',
          bankingSince: '2018-02',
          statementVerified: true,
        },
      ],
      requestedAmount: 12000000,
      requestedTenureMonths: 156,
      monthlyHouseholdExpenditure: 85000,
      instalmentCapacity: 220000,
      loanUsage: 'Business Expansion',
      transactionType: 'Refinance',
      fundingRequirement: {
        landCost: 0,
        purchaseOrConstructionCost: 12000000,
        amenitiesCost: 0,
        otherCost: 0,
      },
      fundingSources: {
        loanRequested: 12000000,
        ownContribution: 0,
        amountAlreadyPaid: 0,
        amountToBePaid: 0,
        personalLoanOrOther: 0,
      },
      properties: [
        {
          id: 'PROP-101',
          address: '402, Sea Breeze Residency, Juhu Tara Road',
          dwellingUnit: '4 BHK Residential Apartment (2,140 sq.ft)',
          streetCity: 'Juhu, Mumbai',
          state: 'Maharashtra',
          pin: '400049',
          purchaseStatus: 'Self-Owned (LAP)',
          constructionStagePct: 100,
          completionEstimate: 'Completed',
          landAreaSqFt: 0,
          builtUpAreaSqFt: 2140,
          titleOwnership: 'Freehold',
          propertyType: 'Residential Flat',
          propertyUse: 'Self Occupied',
          propertyAgeYears: 11,
          declaredMarketValue: 26500000,
        },
      ],
      priorLoanFacApplication: false,
      priorApplicationDetails: '',
      references: [
        {
          name: 'Dr. Rameshwar Gokhale',
          relationship: 'Client / Hospital Director',
          pin: '400056',
          state: 'Maharashtra',
          telephone: '022-26142290',
          mobile: '9820118844',
        },
        {
          name: 'Nitin Bhandari',
          relationship: 'Chartered Accountant',
          pin: '400053',
          state: 'Maharashtra',
          telephone: '022-26319901',
          mobile: '9821044712',
        },
      ],
      acknowledgement: {
        applicantPhotoCaptured: true,
        applicantSignatureCaptured: true,
        processingFeeAmount: 23600,
        chequeOrRefNumber: 'UTR-KOT261201881',
        feeDate: '2026-12-02',
        feeBank: 'Kotak Mahindra Bank, Juhu',
      },
      consent: {
        version: 'CONSENT-RES-IN-v4.0',
        informationDeclarationAccepted: true,
        bureauConsentAccepted: true,
        kycConsentAccepted: true,
        acceptedAt: daysAgo(10),
        acceptedBy: 'Harshvardhan Singhania',
        channel: 'WEB_LOS',
      },
      documents: [
        {
          id: 'DOC-101',
          category: 'KYC',
          docType: 'PAN Card (Applicant)',
          mandatory: true,
          linkedEntity: 'APPLICANT',
          status: 'VERIFIED',
          verifierName: 'Priya Nair',
          verifiedAt: daysAgo(8),
          remarks: 'Verified against PAN registry.',
          versions: [
            {
              version: 1,
              fileName: 'harsh_singhania_pan.pdf',
              mimeType: 'application/pdf',
              fileSizeBytes: 210420,
              uploadedBy: 'Rohan Kulkarni',
              uploadedAt: daysAgo(9),
              malwareScanStatus: 'CLEAN',
              sha256Preview: '3b7c9e2a41f08d6c',
            },
          ],
          ocrStatus: 'REVIEWED',
          ocrExtractions: [],
        },
        {
          id: 'DOC-102',
          category: 'PROPERTY',
          docType: 'Existing Title Deed & Chain of Ownership',
          mandatory: true,
          linkedEntity: 'PROPERTY',
          status: 'VERIFIED',
          verifierName: 'Adv. Rajeshwari Iyer',
          verifiedAt: daysAgo(5),
          remarks: '30-year chain of title verified clear.',
          versions: [
            {
              version: 1,
              fileName: 'juhu_title_deed_chain.pdf',
              mimeType: 'application/pdf',
              fileSizeBytes: 5412000,
              uploadedBy: 'Rohan Kulkarni',
              uploadedAt: daysAgo(9),
              malwareScanStatus: 'CLEAN',
              sha256Preview: '8f12c7e09b4a62d1',
            },
          ],
          ocrStatus: 'EXTRACTED',
          ocrExtractions: [],
        },
        {
          id: 'DOC-103',
          category: 'INCOME_SELF_EMPLOYED',
          docType: 'Audited ITR, P&L & Balance Sheet (Last 3 Years)',
          mandatory: true,
          linkedEntity: 'APPLICANT',
          status: 'VERIFIED',
          verifierName: 'Priya Nair',
          verifiedAt: daysAgo(8),
          versions: [
            {
              version: 1,
              fileName: 'singhania_medtech_itr_3yrs.pdf',
              mimeType: 'application/pdf',
              fileSizeBytes: 3182000,
              uploadedBy: 'Rohan Kulkarni',
              uploadedAt: daysAgo(9),
              malwareScanStatus: 'CLEAN',
              sha256Preview: '7a4d2c9e10f8b63a',
            },
          ],
          ocrStatus: 'EXTRACTED',
          ocrExtractions: [],
        },
      ],
      externalChecks: [
        {
          id: 'CHK-101',
          providerCategory: 'PAN_VERIFICATION',
          providerLabel: 'Sandbox PAN Gateway',
          idempotencyKey: 'IDEM-PAN-LAP01',
          consentVersion: 'CONSENT-RES-IN-v4.0',
          requestRef: 'PAN-982341',
          status: 'SUCCESS',
          summary: 'PAN valid & active. Name match 99%.',
          scoreOrOutcome: 'ACTIVE_MATCH',
          triggeredBy: 'Priya Nair',
          timestamp: daysAgo(8),
          retryCount: 0,
        },
        {
          id: 'CHK-102',
          providerCategory: 'CREDIT_BUREAU',
          providerLabel: 'Sandbox Credit Bureau Adapter',
          idempotencyKey: 'IDEM-BUR-LAP01',
          consentVersion: 'CONSENT-RES-IN-v4.0',
          requestRef: 'BUR-772190',
          status: 'SUCCESS',
          summary: 'Clean repayment history; 0 DPD in 48 months.',
          scoreOrOutcome: '778',
          triggeredBy: 'Kavita Subramanian',
          timestamp: daysAgo(7),
          retryCount: 0,
        },
      ],
      creditAssessment: {
        bureauScore: 778,
        bureauRemarks: 'Strong CIBIL score (778) with zero delinquencies and low credit utilization.',
        proposedInterestRatePct: 9.85,
        proposedTenureMonths: 156,
        recommendedLoanAmount: 12000000,
        assessedMonthlyObligations: 48000,
        assessedEligibleIncome: 540000,
        creditManagerId: 'USR-CRED-01',
        creditManagerName: 'Kavita Subramanian',
        recommendation: 'RECOMMEND_APPROVE',
        recommendationNotes: 'Clean LAP case: FOIR 34.2% (<=55%), LTV 47.1% (<=65%), CIBIL 778 (>=700), Vintage 84m (>=36m). Legal & Technical both CLEARED.',
        decision: 'APPROVED',
        decisionByUserId: 'USR-REG-01',
        decisionByUserName: 'Deepak Malhotra',
        decisionByRole: 'REGIONAL_MANAGER',
        decisionAt: daysAgo(3),
        decisionReason: 'Clean LAP underwriting within all active policy_rules thresholds and independent Legal & Technical clearances verified.',
        policyVersionUsed: 'POL-LAP-2026.1',
      },
      legalAssessment: {
        assignedUserId: 'USR-LEG-01',
        assignedUserName: 'Adv. Rajeshwari Iyer',
        slaDueAt: daysAgo(4),
        status: 'CLEARED',
        titleSearchClear: true,
        encumbranceChecked: true,
        chainOfTitleYears: 30,
        opinionSummary: 'Clear and marketable freehold title verified over 30 years. Society share certificate and non-encumbrance certificate in order.',
        deficiencies: '',
        clearedBy: 'Adv. Rajeshwari Iyer',
        clearedAt: daysAgo(5),
      },
      technicalAssessment: {
        assignedUserId: 'USR-TECH-01',
        assignedUserName: 'Vikramaditya Joshi',
        slaDueAt: daysAgo(4),
        status: 'CLEARED',
        inspectionDate: '2026-12-06',
        sitePhotographsCount: 16,
        assessedFairMarketValue: 25500000,
        distressSaleValue: 21000000,
        constructionProgressPct: 100,
        valuationRemarks: 'Well-maintained Juhu residential flat; comparable market transactions support ₹2.55 Cr FMV.',
        deficiencies: '',
        clearedBy: 'Vikramaditya Joshi',
        clearedAt: daysAgo(5),
      },
      sanction: {
        sanctionNumber: 'LF-SANC-2026-0001',
        templateVersion: 'TPL-LOAN_AGAINST_PROPERTY-v1.0',
        sanctionedAmount: 12000000,
        interestRatePct: 9.85,
        tenureMonths: 156,
        emiAmount: 136841,
        processingFeePct: 0.5,
        validityDays: 90,
        issuedBy: 'Deepak Malhotra',
        issuedAt: daysAgo(2),
        conditions: [
          {
            id: 'CND-101',
            type: 'PRECEDENT',
            description: 'Execution of Loan Agreement, Equitable Mortgage Memorandum & NACH Mandate',
            ownerRole: 'OPERATIONS_EXECUTIVE',
            status: 'COMPLETED',
            completedBy: 'Priya Nair',
            completedAt: daysAgo(1),
          },
          {
            id: 'CND-102',
            type: 'PRECEDENT',
            description: 'Original Title Deed & Society NOC deposited with Legal Custody',
            ownerRole: 'LEGAL_EXECUTIVE',
            status: 'COMPLETED',
            completedBy: 'Adv. Rajeshwari Iyer',
            completedAt: daysAgo(1),
          },
          {
            id: 'CND-103',
            type: 'SUBSEQUENT',
            description: 'Submit CERSAI security interest filing receipt within 15 days of disbursement',
            ownerRole: 'OPERATIONS_EXECUTIVE',
            status: 'OPEN',
          },
        ],
      },
      disbursements: [],
      versionHistory: [
        {
          version: 1,
          savedAt: daysAgo(10),
          savedBy: 'Rohan Kulkarni',
          reason: 'Initial LAP application created from Lead LD-2026-1001',
          loanAmount: 12000000,
          tenureMonths: 156,
          applicantName: 'Harshvardhan Singhania',
        },
        {
          version: 2,
          savedAt: daysAgo(8),
          savedBy: 'Priya Nair',
          reason: 'Verified income & title deed checklist completed',
          loanAmount: 12000000,
          tenureMonths: 156,
          applicantName: 'Harshvardhan Singhania',
        },
      ],
      workflowHistory: [
        {
          id: 'WF-104',
          fromStatus: 'APPROVED',
          toStatus: 'SANCTIONED',
          stageId: 10,
          actorName: 'Deepak Malhotra',
          actorRole: 'REGIONAL_MANAGER',
          action: 'Sanction Generated',
          reason: 'Issued LF-SANC-2026-0001 for ₹1,20,00,000 @ 9.85% for 156m.',
          timestamp: daysAgo(2),
        },
        {
          id: 'WF-103',
          fromStatus: 'CREDIT_ASSESSMENT',
          toStatus: 'APPROVED',
          stageId: 9,
          actorName: 'Deepak Malhotra',
          actorRole: 'REGIONAL_MANAGER',
          action: 'Credit Decision: APPROVED',
          reason: 'Zero policy deviations; Legal and Technical clearances complete.',
          timestamp: daysAgo(3),
        },
        {
          id: 'WF-102',
          fromStatus: 'OPERATIONS_REVIEW',
          toStatus: 'CREDIT_ASSESSMENT',
          stageId: 6,
          actorName: 'Priya Nair',
          actorRole: 'OPERATIONS_EXECUTIVE',
          action: 'KYC & Document Scrutiny Complete',
          reason: 'Routed to Credit, Legal, and Technical parallel assessments.',
          timestamp: daysAgo(8),
        },
        {
          id: 'WF-101',
          fromStatus: 'DRAFT',
          toStatus: 'SUBMITTED',
          stageId: 3,
          actorName: 'Rohan Kulkarni',
          actorRole: 'SALES_EXECUTIVE',
          action: 'Submitted Application',
          reason: 'All mandatory LAP application fields and documents captured.',
          timestamp: daysAgo(9),
        },
      ],
    },

    // =========================================================================
    // DEMO SCENARIO 2: Unsecured Business Loan with FOIR Deviation (Legal/Tech BYPASSED, Sanction LOCKED)
    // =========================================================================
    {
      id: 'LF-BL-2026-0002',
      leadId: 'LD-2026-1002',
      product: 'BUSINESS_LOAN',
      status: 'CREDIT_ASSESSMENT',
      currentStage: 6,
      branch: 'Mumbai West',
      region: 'West',
      sourcingChannel: 'DSA',
      sourcingPartnerName: 'Apex Finserv',
      sourcingPartnerCode: 'DSA-MH-408',
      createdByUserId: 'USR-SALES-01',
      createdByName: 'Rohan Kulkarni',
      assignedOwnerId: 'USR-CRED-01',
      assignedOwnerName: 'Kavita Subramanian',
      slaDueAt: hoursFromNow(10),
      createdAt: daysAgo(5),
      updatedAt: daysAgo(1),
      version: 1,
      parties: [
        {
          id: 'PTY-201',
          partyType: 'APPLICANT',
          fullName: 'Meenakshi Sundaram',
          fatherOrSpouseName: 'W/o Balasubramanian Sundaram',
          motherName: 'Lakshmi Narayanan',
          dob: '1984-11-05',
          age: 42,
          gender: 'Female',
          maritalStatus: 'Married',
          nationality: 'Indian',
          category: 'General',
          dependants: 1,
          currentAddress: {
            line1: 'Villa 12, Baner Pashan Link Road',
            landmark: 'Near Orchid School',
            city: 'Pune',
            state: 'Maharashtra',
            pin: '411045',
            occupancyType: 'Owned',
            residenceDurationYears: 9,
          },
          permanentAddress: {
            line1: 'Villa 12, Baner Pashan Link Road',
            landmark: 'Near Orchid School',
            city: 'Pune',
            state: 'Maharashtra',
            pin: '411045',
          },
          communicationAddressRef: 'CURRENT',
          phoneStd: '020-27293011',
          mobile: '9845221904',
          email: 'meenakshi.s@msprecision.in',
          contactVerified: true,
          pan: 'AAHCM7719E',
          passportNo: 'M5510293',
          voterId: '',
          drivingLicence: 'MH1220100049812',
          aadhaar: '718293045561',
          nregaCard: '',
          ckycNumber: '40008811223344',
          tin: '27AAHCM7719E1Z5',
          tan: 'PNEM18294F',
          cin: 'U74999MH2021PTC258102',
          occupation: 'Self-Employed Business',
          businessVintageMonths: 60,
          qualification: 'B.E. Mechanical, MBA',
          designation: 'Managing Director',
          retirementAge: 65,
          employeeNumber: '',
          employerName: 'Meenakshi Precision Components Pvt Ltd',
          employerAddress: 'Plot D-42, MIDC Bhosari',
          employerLandmark: 'Near Telco Road',
          employerState: 'Maharashtra',
          employerPin: '411026',
          employerPhone: '020-27129900',
          organisationType: 'Private Limited',
          industry: 'Precision Manufacturing',
          declaredMonthlyIncome: 385000,
          declaredOtherIncome: 0,
          otherIncomeSource: '',
          assessedMonthlyIncome: 360000,
          assessedOtherIncome: 0,
          assessmentRemarks: 'Assessed monthly cash profit ₹3.60L based on 12M GST turnover & audited P&L.',
        },
      ],
      existingLoans: [
        {
          id: 'LIAB-201',
          loanType: 'CNC Machinery Term Loan',
          institution: 'Axis Bank',
          loanAmount: 5200000,
          tenureMonths: 60,
          emisPaid: 32,
          declaredEmi: 112000,
          assessedEmi: 112000,
          includeInFoir: true,
        },
      ],
      bankAccounts: [
        {
          id: 'BNK-201',
          accountType: 'Current',
          bankName: 'Axis Bank',
          accountHolder: 'Meenakshi Precision Components Pvt Ltd',
          accountNumber: '918020049182736',
          bankingSince: '2021-06',
          statementVerified: true,
        },
      ],
      requestedAmount: 4500000,
      requestedTenureMonths: 48,
      monthlyHouseholdExpenditure: 75000,
      instalmentCapacity: 130000,
      loanUsage: 'Working Capital',
      transactionType: 'Unsecured Fresh Facility',
      fundingRequirement: {
        landCost: 0,
        purchaseOrConstructionCost: 4500000,
        amenitiesCost: 0,
        otherCost: 0,
      },
      fundingSources: {
        loanRequested: 4500000,
        ownContribution: 0,
        amountAlreadyPaid: 0,
        amountToBePaid: 0,
        personalLoanOrOther: 0,
      },
      properties: [],
      priorLoanFacApplication: false,
      priorApplicationDetails: '',
      references: [
        {
          name: 'CA Shriram Deshmukh',
          relationship: 'Statutory Auditor',
          pin: '411005',
          state: 'Maharashtra',
          telephone: '020-25531290',
          mobile: '9822011890',
        },
        {
          name: 'Kiran Bhosale',
          relationship: 'OEM Supply Partner',
          pin: '411018',
          state: 'Maharashtra',
          telephone: '020-27451822',
          mobile: '9823077412',
        },
      ],
      acknowledgement: {
        applicantPhotoCaptured: true,
        applicantSignatureCaptured: true,
        processingFeeAmount: 17700,
        chequeOrRefNumber: 'UTR-AXS261209412',
        feeDate: '2026-12-08',
        feeBank: 'Axis Bank, Shivajinagar',
      },
      consent: {
        version: 'CONSENT-RES-IN-v4.0',
        informationDeclarationAccepted: true,
        bureauConsentAccepted: true,
        kycConsentAccepted: true,
        acceptedAt: daysAgo(5),
        acceptedBy: 'Meenakshi Sundaram',
        channel: 'WEB_LOS',
      },
      documents: [
        {
          id: 'DOC-201',
          category: 'KYC',
          docType: 'PAN Card (Applicant)',
          mandatory: true,
          linkedEntity: 'APPLICANT',
          status: 'VERIFIED',
          verifierName: 'Priya Nair',
          verifiedAt: daysAgo(3),
          versions: [
            {
              version: 1,
              fileName: 'meenakshi_pan.pdf',
              mimeType: 'application/pdf',
              fileSizeBytes: 184200,
              uploadedBy: 'Rohan Kulkarni',
              uploadedAt: daysAgo(5),
              malwareScanStatus: 'CLEAN',
              sha256Preview: '77a8b9c0d1e2f304',
            },
          ],
          ocrStatus: 'REVIEWED',
          ocrExtractions: [],
        },
        {
          id: 'DOC-202',
          category: 'INCOME_SELF_EMPLOYED',
          docType: 'Audited ITR, P&L & Balance Sheet (Last 3 Years)',
          mandatory: true,
          linkedEntity: 'APPLICANT',
          status: 'VERIFIED',
          verifierName: 'Priya Nair',
          verifiedAt: daysAgo(2),
          versions: [
            {
              version: 1,
              fileName: 'ms_precision_audited_fy24_26.pdf',
              mimeType: 'application/pdf',
              fileSizeBytes: 4210000,
              uploadedBy: 'Rohan Kulkarni',
              uploadedAt: daysAgo(5),
              malwareScanStatus: 'CLEAN',
              sha256Preview: 'a1b2c3d4e5f60718',
            },
          ],
          ocrStatus: 'EXTRACTED',
          ocrExtractions: [],
        },
        {
          id: 'DOC-203',
          category: 'INCOME_SELF_EMPLOYED',
          docType: 'GST Registration & Latest 12M Returns / Business Vintage Proof',
          mandatory: true,
          linkedEntity: 'APPLICANT',
          status: 'VERIFIED',
          verifierName: 'Priya Nair',
          verifiedAt: daysAgo(2),
          versions: [
            {
              version: 1,
              fileName: 'gst_12m_returns_2026.pdf',
              mimeType: 'application/pdf',
              fileSizeBytes: 1890000,
              uploadedBy: 'Rohan Kulkarni',
              uploadedAt: daysAgo(5),
              malwareScanStatus: 'CLEAN',
              sha256Preview: '91c8d7e6f5a4b321',
            },
          ],
          ocrStatus: 'EXTRACTED',
          ocrExtractions: [],
        },
      ],
      externalChecks: [
        {
          id: 'CHK-201',
          providerCategory: 'CREDIT_BUREAU',
          providerLabel: 'Sandbox Credit Bureau Adapter',
          idempotencyKey: 'IDEM-BUR-BL02',
          consentVersion: 'CONSENT-RES-IN-v4.0',
          requestRef: 'BUR-552019',
          status: 'SUCCESS',
          summary: 'Bureau score 742; clean machinery loan repayment over 32 instalments.',
          scoreOrOutcome: '742',
          triggeredBy: 'Priya Nair',
          timestamp: daysAgo(2),
          retryCount: 0,
        },
        {
          id: 'CHK-202',
          providerCategory: 'GST_MCA',
          providerLabel: 'Sandbox GST / MCA Registry',
          idempotencyKey: 'IDEM-GST-BL02',
          consentVersion: 'CONSENT-RES-IN-v4.0',
          requestRef: 'GST-284910',
          status: 'SUCCESS',
          summary: '60 months business vintage confirmed; 12M GST turnover ₹4.82 Cr.',
          scoreOrOutcome: 'GST_ACTIVE',
          triggeredBy: 'Priya Nair',
          timestamp: daysAgo(2),
          retryCount: 0,
        },
      ],
      creditAssessment: {
        bureauScore: 742,
        bureauRemarks: 'Good CIBIL score (742). Existing machinery loan matures in 28 months.',
        proposedInterestRatePct: 14.5,
        proposedTenureMonths: 48,
        recommendedLoanAmount: 4500000,
        assessedMonthlyObligations: 112000,
        assessedEligibleIncome: 360000,
        recommendation: 'REFER_DEVIATION',
        recommendationNotes: 'FOIR computes to 65.6% vs 50% Business Loan ceiling (DEV-FOIR). Legal & Technical bypassed automatically. Requires Credit Manager mitigant approval before sanction can unlock.',
        decisionReason: '',
        policyVersionUsed: 'POL-BL-2026.1',
      },
      legalAssessment: {
        assignedUserId: 'USR-LEG-01',
        assignedUserName: 'Adv. Rajeshwari Iyer',
        slaDueAt: hoursFromNow(72),
        status: 'BYPASSED',
        titleSearchClear: false,
        encumbranceChecked: false,
        chainOfTitleYears: 0,
        opinionSummary: 'Automatically bypassed — Business Loan policy has require_legal_technical = false.',
        deficiencies: '',
      },
      technicalAssessment: {
        assignedUserId: 'USR-TECH-01',
        assignedUserName: 'Vikramaditya Joshi',
        slaDueAt: hoursFromNow(72),
        status: 'BYPASSED',
        inspectionDate: '',
        sitePhotographsCount: 0,
        assessedFairMarketValue: 0,
        distressSaleValue: 0,
        constructionProgressPct: 0,
        valuationRemarks: 'Automatically bypassed — Business Loan policy has require_legal_technical = false.',
        deficiencies: '',
      },
      disbursements: [],
      versionHistory: [
        {
          version: 1,
          savedAt: daysAgo(5),
          savedBy: 'Rohan Kulkarni',
          reason: 'Unsecured Business Loan application submitted from Lead LD-2026-1002',
          loanAmount: 4500000,
          tenureMonths: 48,
          applicantName: 'Meenakshi Sundaram',
        },
      ],
      workflowHistory: [
        {
          id: 'WF-202',
          fromStatus: 'OPERATIONS_REVIEW',
          toStatus: 'CREDIT_ASSESSMENT',
          stageId: 6,
          actorName: 'Priya Nair',
          actorRole: 'OPERATIONS_EXECUTIVE',
          action: 'Routed to Credit Underwriting',
          reason: 'KYC, GST vintage (60m), and banking verified. Legal & Technical stages bypassed by product policy.',
          timestamp: daysAgo(2),
        },
        {
          id: 'WF-201',
          fromStatus: 'DRAFT',
          toStatus: 'OPERATIONS_REVIEW',
          stageId: 4,
          actorName: 'Rohan Kulkarni',
          actorRole: 'SALES_EXECUTIVE',
          action: 'Submitted Application',
          reason: 'Submitted for KYC and financial underwriting.',
          timestamp: daysAgo(5),
        },
      ],
    },

    // =========================================================================
    // DEMO SCENARIO 3: Personal Loan CIBIL Reject (CIBIL 618 < 720, Legal/Tech BYPASSED, REJECTED)
    // =========================================================================
    {
      id: 'LF-PL-2026-0003',
      leadId: 'LD-2026-1003',
      product: 'PERSONAL_LOAN',
      status: 'REJECTED',
      currentStage: 9,
      branch: 'Mumbai West',
      region: 'West',
      sourcingChannel: 'Direct',
      sourcingPartnerName: 'Direct Branch Walk-in',
      sourcingPartnerCode: 'DIR-MW-01',
      createdByUserId: 'USR-SALES-01',
      createdByName: 'Rohan Kulkarni',
      assignedOwnerId: 'USR-BM-01',
      assignedOwnerName: 'Siddharth Mehta',
      slaDueAt: hoursFromNow(24),
      createdAt: daysAgo(3),
      updatedAt: daysAgo(1),
      version: 1,
      parties: [
        {
          id: 'PTY-301',
          partyType: 'APPLICANT',
          fullName: 'Kunal Rameshwar Tiwari',
          fatherOrSpouseName: 'S/o Rameshwar Tiwari',
          motherName: 'Savita Tiwari',
          dob: '1995-04-12',
          age: 31,
          gender: 'Male',
          maritalStatus: 'Single',
          nationality: 'Indian',
          category: 'General',
          dependants: 1,
          currentAddress: {
            line1: 'Flat 602, Oakwood Residency, Ghodbunder Road',
            landmark: 'Near Hiranandani Estate',
            city: 'Thane',
            state: 'Maharashtra',
            pin: '400607',
            occupancyType: 'Rented',
            residenceDurationYears: 2,
          },
          permanentAddress: {
            line1: '24, Civil Lines',
            landmark: 'Near Collectorate',
            city: 'Nagpur',
            state: 'Maharashtra',
            pin: '440001',
          },
          communicationAddressRef: 'CURRENT',
          phoneStd: '',
          mobile: '9820773145',
          email: 'kunal.tiwari@example.in',
          contactVerified: true,
          pan: 'CDTPT5492R',
          passportNo: '',
          voterId: 'MH/21/094/118204',
          drivingLicence: 'MH0420180029184',
          aadhaar: '551092837461',
          nregaCard: '',
          ckycNumber: '40006612890123',
          tin: '',
          tan: '',
          cin: '',
          occupation: 'Salaried',
          businessVintageMonths: 0,
          qualification: 'B.Sc IT',
          designation: 'Senior Operations Analyst',
          retirementAge: 60,
          employeeNumber: 'EMP-44109',
          employerName: 'WestCoast Logistics India Pvt Ltd',
          employerAddress: 'Wagle Estate, Sector 4, Thane West',
          employerLandmark: 'Near Ashar IT Park',
          employerState: 'Maharashtra',
          employerPin: '400604',
          employerPhone: '022-41208800',
          organisationType: 'Private Limited',
          industry: 'Logistics',
          declaredMonthlyIncome: 118000,
          declaredOtherIncome: 0,
          otherIncomeSource: '',
          assessedMonthlyIncome: 115000,
          assessedOtherIncome: 0,
          assessmentRemarks: 'Net salary verified against 3M salary slips and bank statement.',
        },
      ],
      existingLoans: [
        {
          id: 'LIAB-301',
          loanType: 'Consumer Durable Loan',
          institution: 'Bajaj Finance',
          loanAmount: 120000,
          tenureMonths: 18,
          emisPaid: 7,
          declaredEmi: 8500,
          assessedEmi: 8500,
          includeInFoir: true,
        },
      ],
      bankAccounts: [
        {
          id: 'BNK-301',
          accountType: 'Savings',
          bankName: 'HDFC Bank',
          accountHolder: 'Kunal Rameshwar Tiwari',
          accountNumber: '50100991827451',
          bankingSince: '2019-08',
          statementVerified: true,
        },
      ],
      requestedAmount: 800000,
      requestedTenureMonths: 48,
      monthlyHouseholdExpenditure: 38000,
      instalmentCapacity: 40000,
      loanUsage: 'Personal / Consumer',
      transactionType: 'Unsecured Fresh Facility',
      fundingRequirement: {
        landCost: 0,
        purchaseOrConstructionCost: 800000,
        amenitiesCost: 0,
        otherCost: 0,
      },
      fundingSources: {
        loanRequested: 800000,
        ownContribution: 0,
        amountAlreadyPaid: 0,
        amountToBePaid: 0,
        personalLoanOrOther: 0,
      },
      properties: [],
      priorLoanFacApplication: false,
      priorApplicationDetails: '',
      references: [
        {
          name: 'Pratik Deshmukh',
          relationship: 'Colleague',
          pin: '400604',
          state: 'Maharashtra',
          telephone: '',
          mobile: '9820654120',
        },
        {
          name: 'Aarti Kulkarni',
          relationship: 'Neighbor',
          pin: '400607',
          state: 'Maharashtra',
          telephone: '',
          mobile: '9819204511',
        },
      ],
      acknowledgement: {
        applicantPhotoCaptured: true,
        applicantSignatureCaptured: true,
        processingFeeAmount: 2360,
        chequeOrRefNumber: 'UPI-992817263',
        feeDate: '2026-12-11',
        feeBank: 'HDFC Bank, Thane',
      },
      consent: {
        version: 'CONSENT-RES-IN-v4.0',
        informationDeclarationAccepted: true,
        bureauConsentAccepted: true,
        kycConsentAccepted: true,
        acceptedAt: daysAgo(3),
        acceptedBy: 'Kunal Rameshwar Tiwari',
        channel: 'WEB_LOS',
      },
      documents: [
        {
          id: 'DOC-301',
          category: 'KYC',
          docType: 'PAN Card (Applicant)',
          mandatory: true,
          linkedEntity: 'APPLICANT',
          status: 'VERIFIED',
          verifierName: 'Priya Nair',
          verifiedAt: daysAgo(2),
          versions: [
            {
              version: 1,
              fileName: 'kunal_tiwari_pan.jpg',
              mimeType: 'image/jpeg',
              fileSizeBytes: 152400,
              uploadedBy: 'Rohan Kulkarni',
              uploadedAt: daysAgo(3),
              malwareScanStatus: 'CLEAN',
              sha256Preview: '11a2b3c4d5e6f708',
            },
          ],
          ocrStatus: 'REVIEWED',
          ocrExtractions: [],
        },
        {
          id: 'DOC-302',
          category: 'INCOME_SALARIED',
          docType: 'Last 3 Months Salary Slips',
          mandatory: true,
          linkedEntity: 'APPLICANT',
          status: 'VERIFIED',
          verifierName: 'Priya Nair',
          verifiedAt: daysAgo(2),
          versions: [
            {
              version: 1,
              fileName: 'kunal_salary_slips_sep_nov.pdf',
              mimeType: 'application/pdf',
              fileSizeBytes: 512000,
              uploadedBy: 'Rohan Kulkarni',
              uploadedAt: daysAgo(3),
              malwareScanStatus: 'CLEAN',
              sha256Preview: '22b3c4d5e6f70819',
            },
          ],
          ocrStatus: 'EXTRACTED',
          ocrExtractions: [],
        },
      ],
      externalChecks: [
        {
          id: 'CHK-301',
          providerCategory: 'CREDIT_BUREAU',
          providerLabel: 'Sandbox Credit Bureau Adapter',
          idempotencyKey: 'IDEM-BUR-PL03',
          consentVersion: 'CONSENT-RES-IN-v4.0',
          requestRef: 'BUR-331094',
          status: 'SUCCESS',
          summary: 'CIBIL score 618 — 2 recent 60+ DPD delinquency markers on unsecured credit card.',
          scoreOrOutcome: '618',
          triggeredBy: 'Kavita Subramanian',
          timestamp: daysAgo(2),
          retryCount: 0,
        },
      ],
      creditAssessment: {
        bureauScore: 618,
        bureauRemarks: 'Adverse bureau score (618 vs 720 minimum). Two 60+ DPD instances within last 12 months.',
        proposedInterestRatePct: 13.25,
        proposedTenureMonths: 48,
        recommendedLoanAmount: 800000,
        assessedMonthlyObligations: 8500,
        assessedEligibleIncome: 115000,
        creditManagerId: 'USR-CRED-01',
        creditManagerName: 'Kavita Subramanian',
        recommendation: 'RECOMMEND_REJECT',
        recommendationNotes: 'Hard CIBIL policy breach (618 < 720) with recent 60+ DPD delinquency; mitigant not acceptable for unsecured Personal Loan.',
        decision: 'REJECTED',
        decisionByUserId: 'USR-BM-01',
        decisionByUserName: 'Siddharth Mehta',
        decisionByRole: 'BRANCH_MANAGER',
        decisionAt: daysAgo(1),
        decisionReason: 'CIBIL score 618 breaches Personal Loan minimum threshold of 720 (recent 60+ DPD on unsecured card). Declined per active policy_rules.',
        policyVersionUsed: 'POL-PL-2026.1',
      },
      legalAssessment: {
        assignedUserId: 'USR-LEG-01',
        assignedUserName: 'Adv. Rajeshwari Iyer',
        slaDueAt: hoursFromNow(72),
        status: 'BYPASSED',
        titleSearchClear: false,
        encumbranceChecked: false,
        chainOfTitleYears: 0,
        opinionSummary: 'Automatically bypassed — Personal Loan policy has require_legal_technical = false.',
        deficiencies: '',
      },
      technicalAssessment: {
        assignedUserId: 'USR-TECH-01',
        assignedUserName: 'Vikramaditya Joshi',
        slaDueAt: hoursFromNow(72),
        status: 'BYPASSED',
        inspectionDate: '',
        sitePhotographsCount: 0,
        assessedFairMarketValue: 0,
        distressSaleValue: 0,
        constructionProgressPct: 0,
        valuationRemarks: 'Automatically bypassed — Personal Loan policy has require_legal_technical = false.',
        deficiencies: '',
      },
      disbursements: [],
      versionHistory: [
        {
          version: 1,
          savedAt: daysAgo(3),
          savedBy: 'Rohan Kulkarni',
          reason: 'Personal Loan application created from Lead LD-2026-1003',
          loanAmount: 800000,
          tenureMonths: 48,
          applicantName: 'Kunal Rameshwar Tiwari',
        },
      ],
      workflowHistory: [
        {
          id: 'WF-303',
          fromStatus: 'CREDIT_ASSESSMENT',
          toStatus: 'REJECTED',
          stageId: 9,
          actorName: 'Siddharth Mehta',
          actorRole: 'BRANCH_MANAGER',
          action: 'Credit Decision: REJECTED',
          reason: 'CIBIL score 618 below minimum policy threshold of 720 with recent 60+ DPD.',
          timestamp: daysAgo(1),
        },
        {
          id: 'WF-302',
          fromStatus: 'OPERATIONS_REVIEW',
          toStatus: 'CREDIT_ASSESSMENT',
          stageId: 6,
          actorName: 'Priya Nair',
          actorRole: 'OPERATIONS_EXECUTIVE',
          action: 'KYC Verified & Routed to Credit',
          reason: 'Salary verified; Legal & Technical bypassed by Personal Loan policy.',
          timestamp: daysAgo(2),
        },
        {
          id: 'WF-301',
          fromStatus: 'DRAFT',
          toStatus: 'OPERATIONS_REVIEW',
          stageId: 4,
          actorName: 'Rohan Kulkarni',
          actorRole: 'SALES_EXECUTIVE',
          action: 'Submitted Application',
          reason: 'Initial KYC & 3M salary slips uploaded.',
          timestamp: daysAgo(3),
        },
      ],
    },
  ];
}

function buildSeedAuditEvents(): AuditEvent[] {
  return [
    {
      id: 'AUD-1001',
      timestamp: daysAgo(1),
      actorId: 'USR-BM-01',
      actorName: 'Siddharth Mehta',
      actorRole: 'BRANCH_MANAGER',
      action: 'CREDIT_REJECTED',
      entityType: 'CREDIT',
      entityId: 'LF-PL-2026-0003',
      summary: 'Declined Personal Loan LF-PL-2026-0003 due to CIBIL breach (618 < 720 min).',
      before: 'CREDIT_ASSESSMENT',
      after: 'REJECTED',
    },
    {
      id: 'AUD-1002',
      timestamp: daysAgo(2),
      actorId: 'USR-REG-01',
      actorName: 'Deepak Malhotra',
      actorRole: 'REGIONAL_MANAGER',
      action: 'SANCTION_ISSUED',
      entityType: 'SANCTION',
      entityId: 'LF-LAP-2026-0001',
      summary: 'Issued Sanction LF-SANC-2026-0001 for ₹1,20,00,000 after clean underwriting and Legal/Technical clearances.',
    },
    {
      id: 'AUD-1003',
      timestamp: daysAgo(2),
      actorId: 'USR-OPS-01',
      actorName: 'Priya Nair',
      actorRole: 'OPERATIONS_EXECUTIVE',
      action: 'WORKFLOW_TRANSITION',
      entityType: 'APPLICATION',
      entityId: 'LF-BL-2026-0002',
      summary: 'Routed Business Loan LF-BL-2026-0002 to Credit Underwriting (FOIR 65.6% deviation flagged; Legal/Tech bypassed).',
    },
    {
      id: 'AUD-1004',
      timestamp: daysAgo(10),
      actorId: 'USR-ADMIN-01',
      actorName: 'Arjun Sengupta',
      actorRole: 'SYSTEM_ADMIN',
      action: 'POLICY_ENGINE_INITIALIZED',
      entityType: 'POLICY',
      entityId: 'policy_rules',
      summary: 'Initialized persistent SQL policy_rules table for LAP, Business Loan, and Personal Loan.',
    },
  ];
}

interface PolicyRow {
  product: string;
  version: string;
  effective_date: string;
  status: string;
  max_foir_pct: number;
  max_ltv_pct: number;
  min_cibil_score: number;
  min_business_vintage_months: number;
  require_legal_technical: number;
  deviation_approval_role: string;
  base_interest_rate_pct: number;
  min_age_years: number;
  max_age_at_maturity_salaried: number;
  max_age_at_maturity_self_employed: number;
  max_tenure_months: number;
  max_loan_amount_lakhs: number;
  allow_partial_disbursement: number;
  max_funding_variance_amount: number;
  allow_automated_final_approval: number;
}

interface UserRow {
  id: string;
  name: string;
  email: string;
  role: string;
  employee_id: string | null;
  phone: string | null;
  employment_status: string | null;
  location: string | null;
  business_unit: string | null;
  reporting_manager: string | null;
  branch: string;
  region: string;
  products_json: string;
  status: string;
  mfa_enabled: number;
  mfa_enrolled: number | null;
  must_change_password: number | null;
  last_login_at: string | null;
  failed_login_count: number | null;
  locked_until: string | null;
  is_synthetic: number | null;
  created_at: string | null;
  updated_at: string | null;
  approval_limit_lakhs: number;
  dsa_code: string | null;
}

interface CredentialRow {
  user_id: string;
  password_hash: string;
  salt_hex: string;
  hash_algorithm: string;
  totp_secret: string | null;
  totp_enrolled: number;
  changed_at: string;
}

interface PasswordResetRow {
  id: string;
  user_id: string;
  token_hash: string;
  initiated_by_id: string;
  initiated_by_name: string;
  expires_at: string;
  used_at: string | null;
  created_at: string;
}

interface AuthEventRow {
  id: string;
  timestamp: string;
  event_type: string;
  outcome: string;
  actor_id: string;
  actor_name: string;
  actor_role: string;
  target_user_id: string | null;
  target_identifier: string | null;
  correlation_id: string;
  source_ip: string | null;
  summary: string;
}

interface ReleaseGateRow {
  id: string;
  name: string;
  scope: string;
  exit_criteria: string;
  status: string;
  verified_by: string | null;
  verified_at: string | null;
  notes: string | null;
}

interface AuditRow {
  id: string;
  timestamp: string;
  actor_id: string;
  actor_name: string;
  actor_role: string;
  action: string;
  entity_type: string;
  entity_id: string;
  summary: string;
  before_val: string | null;
  after_val: string | null;
}

function mapPolicyRow(row: PolicyRow): ProductPolicyRule {
  return {
    product: row.product as LoanProduct,
    version: row.version,
    effectiveDate: row.effective_date,
    status: row.status as ProductPolicyRule['status'],
    maxFoirPct: Number(row.max_foir_pct),
    maxLtvPct: Number(row.max_ltv_pct),
    minCibilScore: Number(row.min_cibil_score),
    minBusinessVintageMonths: Number(row.min_business_vintage_months),
    requireLegalTechnical: Boolean(Number(row.require_legal_technical)),
    deviationApprovalRole: row.deviation_approval_role as UserRole,
    baseInterestRatePct: Number(row.base_interest_rate_pct),
    minAgeYears: Number(row.min_age_years),
    maxAgeAtMaturitySalaried: Number(row.max_age_at_maturity_salaried),
    maxAgeAtMaturitySelfEmployed: Number(row.max_age_at_maturity_self_employed),
    maxTenureMonths: Number(row.max_tenure_months),
    maxLoanAmountLakhs: Number(row.max_loan_amount_lakhs),
    allowPartialDisbursement: Boolean(Number(row.allow_partial_disbursement)),
    maxFundingVarianceAmount: Number(row.max_funding_variance_amount),
    allowAutomatedFinalApproval: Boolean(Number(row.allow_automated_final_approval)),
  };
}

function mapUserRow(row: UserRow): UserAccount {
  return {
    id: row.id,
    name: row.name,
    email: row.email,
    role: row.role as UserRole,
    employeeId: row.employee_id || undefined,
    phone: row.phone || undefined,
    employmentStatus: (row.employment_status as EmploymentStatus) || 'ACTIVE_EMPLOYEE',
    location: row.location || undefined,
    businessUnit: row.business_unit || undefined,
    reportingManager: row.reporting_manager || undefined,
    branch: row.branch,
    region: row.region,
    products: JSON.parse(row.products_json) as LoanProduct[],
    status: row.status as UserAccountStatus,
    mfaEnabled: Boolean(Number(row.mfa_enabled)),
    mfaEnrolled: Boolean(Number(row.mfa_enrolled ?? 0)),
    mustChangePassword: Boolean(Number(row.must_change_password ?? 0)),
    lastLoginAt: row.last_login_at || undefined,
    failedLoginCount: Number(row.failed_login_count ?? 0),
    lockedUntil: row.locked_until || undefined,
    isSynthetic: Boolean(Number(row.is_synthetic ?? 0)),
    createdAt: row.created_at || undefined,
    updatedAt: row.updated_at || undefined,
    approvalLimitLakhs: Number(row.approval_limit_lakhs),
    dsaCode: row.dsa_code || undefined,
  };
}

function mapCredentialRow(row: CredentialRow): CredentialRecord {
  return {
    userId: row.user_id,
    passwordHash: row.password_hash,
    saltHex: row.salt_hex,
    hashAlgorithm: row.hash_algorithm,
    totpSecret: row.totp_secret,
    totpEnrolled: Boolean(Number(row.totp_enrolled)),
    changedAt: row.changed_at,
  };
}

function mapPasswordResetRow(row: PasswordResetRow): PasswordResetRecord {
  return {
    id: row.id,
    userId: row.user_id,
    tokenHash: row.token_hash,
    initiatedById: row.initiated_by_id,
    initiatedByName: row.initiated_by_name,
    expiresAt: row.expires_at,
    usedAt: row.used_at,
    createdAt: row.created_at,
  };
}

function mapAuthEventRow(row: AuthEventRow): AuthenticationEvent {
  return {
    id: row.id,
    timestamp: row.timestamp,
    eventType: row.event_type as AuthenticationEvent['eventType'],
    outcome: row.outcome as AuthenticationEvent['outcome'],
    actorId: row.actor_id,
    actorName: row.actor_name,
    actorRole: row.actor_role,
    targetUserId: row.target_user_id || undefined,
    targetIdentifier: row.target_identifier || undefined,
    correlationId: row.correlation_id,
    sourceIp: row.source_ip || undefined,
    summary: row.summary,
  };
}

function mapReleaseGateRow(row: ReleaseGateRow): ReleaseGateItem {
  return {
    id: row.id,
    name: row.name,
    scope: row.scope as ReleaseGateItem['scope'],
    exitCriteria: row.exit_criteria,
    status: row.status as ReleaseGateItem['status'],
    verifiedBy: row.verified_by || undefined,
    verifiedAt: row.verified_at || undefined,
    notes: row.notes || undefined,
  };
}

function mapAuditRow(row: AuditRow): AuditEvent {
  return {
    id: row.id,
    timestamp: row.timestamp,
    actorId: row.actor_id,
    actorName: row.actor_name,
    actorRole: row.actor_role as UserRole,
    action: row.action,
    entityType: row.entity_type as AuditEvent['entityType'],
    entityId: row.entity_id,
    summary: row.summary,
    before: row.before_val || undefined,
    after: row.after_val || undefined,
  };
}

export class LoanFacDatabase {
  private driver: SqlDriver;
  private initialized = false;
  private initPromise: Promise<void> | null = null;

  constructor(driverOrUrl?: SqlDriver | string) {
    if (typeof driverOrUrl === 'object' && driverOrUrl !== null) {
      this.driver = driverOrUrl;
    } else {
      this.driver = createSqlDriver(driverOrUrl);
    }
  }

  public getEngineKind(): 'postgres' | 'sqlite' {
    return this.driver.kind;
  }

  public getDriver(): SqlDriver {
    return this.driver;
  }

  public async close(): Promise<void> {
    await this.driver.close();
  }

  public async ensureReady(): Promise<void> {
    if (this.initialized) return;
    if (!this.initPromise) {
      this.initPromise = this.initSchemaAndSeed();
    }
    await this.initPromise;
    this.initialized = true;
  }

  private resolveMigrationsDir(): string {
    const moduleDir = path.dirname(fileURLToPath(import.meta.url));
    const candidates = [
      path.resolve(moduleDir, '..', 'migrations'),
      path.resolve(process.cwd(), 'migrations'),
    ];
    for (const dir of candidates) {
      if (fs.existsSync(dir) && fs.statSync(dir).isDirectory()) {
        return dir;
      }
    }
    throw new Error(`LoanFAC SQL migrations directory not found. Checked: ${candidates.join(', ')}`);
  }

  private splitSqlStatements(sqlContent: string): string[] {
    const cleaned = sqlContent
      .split(/\r?\n/)
      .filter((line) => !line.trim().startsWith('--'))
      .join('\n');
    return cleaned
      .split(';')
      .map((stmt) => stmt.trim())
      .filter((stmt) => stmt.length > 0);
  }

  private async initSchemaAndSeed(): Promise<void> {
    const migrationsDir = this.resolveMigrationsDir();
    const migrationFiles = fs
      .readdirSync(migrationsDir)
      .filter((f) => f.endsWith('.sql'))
      .sort((a, b) => a.localeCompare(b));

    for (const fileName of migrationFiles) {
      const fullPath = path.join(migrationsDir, fileName);
      const sqlContent = fs.readFileSync(fullPath, 'utf8');
      const statements = this.splitSqlStatements(sqlContent);
      for (const stmt of statements) {
        await this.driver.exec(stmt);
      }
    }

    // Safe additive migrations for pre-existing databases upgrading from v1.0 / M1 -> M2
    const userMigrations = [
      "ALTER TABLE users ADD COLUMN status TEXT NOT NULL DEFAULT 'ACTIVE'",
      'ALTER TABLE users ADD COLUMN employee_id TEXT',
      'ALTER TABLE users ADD COLUMN phone TEXT',
      'ALTER TABLE users ADD COLUMN employment_status TEXT',
      'ALTER TABLE users ADD COLUMN location TEXT',
      'ALTER TABLE users ADD COLUMN business_unit TEXT',
      'ALTER TABLE users ADD COLUMN reporting_manager TEXT',
      'ALTER TABLE users ADD COLUMN mfa_enrolled INTEGER NOT NULL DEFAULT 0',
      'ALTER TABLE users ADD COLUMN must_change_password INTEGER NOT NULL DEFAULT 0',
      'ALTER TABLE users ADD COLUMN last_login_at TEXT',
      'ALTER TABLE users ADD COLUMN failed_login_count INTEGER NOT NULL DEFAULT 0',
      'ALTER TABLE users ADD COLUMN locked_until TEXT',
      'ALTER TABLE users ADD COLUMN is_synthetic INTEGER NOT NULL DEFAULT 0',
      'ALTER TABLE users ADD COLUMN created_at TEXT',
      'ALTER TABLE users ADD COLUMN updated_at TEXT',
    ];
    for (const alterSql of userMigrations) {
      try {
        await this.driver.exec(alterSql);
      } catch {
        // Column already exists
      }
    }
    try {
      await this.driver.exec(
        "UPDATE users SET status = CASE WHEN active = 0 THEN 'INACTIVE' ELSE 'ACTIVE' END WHERE status IS NULL OR status = ''"
      );
    } catch {
      // Ignore if legacy active column is absent
    }

    const nowIso = new Date().toISOString();
    const migrationDescriptions: Record<string, string> = {
      '001_initial_schema.sql': 'Core LoanFAC operational, workflow, policy, and governance tables',
      '002_iam_credentials_and_audit.sql':
        'IAM credentials, single-use password resets, and auth audit tables with foreign-key constraints',
      '003_m2_sessions_and_hardening.sql':
        'Milestone M2 persistent hashed sessions table, indexes, and migration registry',
      '004_totp_replay_protection.sql':
        'Milestone M2.1 concurrency-safe single-use TOTP time-step replay protection table',
    };
    const recordedMigrations: Array<{ id: string; description: string }> = [
      ...migrationFiles.map((fileName) => ({
        id: fileName,
        description: migrationDescriptions[fileName] || `Applied SQL migration ${fileName}`,
      })),
      { id: '2026-12-m1-iam-baseline', description: 'Zero-cost IAM baseline tables and additive user columns' },
      { id: '2026-12-m2-hardening', description: 'SQL-backed hashed sessions, atomic bootstrap/reset, encrypted TOTP storage' },
      { id: '2026-12-m2.1-totp-replay-protection', description: 'Atomic single-use RFC 6238 TOTP time-step replay guard' },
    ];
    for (const mig of recordedMigrations) {
      await this.driver.run(
        `INSERT INTO schema_migrations (id, description, applied_at) VALUES (?, ?, ?) ON CONFLICT(id) DO NOTHING`,
        [mig.id, mig.description, nowIso]
      );
    }

    const existingPolicies = await this.driver.get<{ cnt: number }>('SELECT COUNT(*) AS cnt FROM policy_rules');
    if (!existingPolicies || Number(existingPolicies.cnt) === 0) {
      for (const policy of buildSeedPolicies()) {
        await this.upsertPolicy(policy);
      }
    }

    const existingUsers = await this.driver.get<{ cnt: number }>('SELECT COUNT(*) AS cnt FROM users');
    if (!existingUsers || Number(existingUsers.cnt) === 0) {
      for (const user of buildSeedUsers()) {
        await this.upsertUser(user);
      }
    }

    const existingGates = await this.driver.get<{ cnt: number }>('SELECT COUNT(*) AS cnt FROM release_gates');
    if (!existingGates || Number(existingGates.cnt) === 0) {
      for (const gate of buildSeedReleaseGates()) {
        await this.upsertReleaseGate(gate);
      }
    }

    const existingSecSettings = await this.driver.get<{ value_json: string }>(
      'SELECT value_json FROM app_config WHERE key = ?',
      ['security_settings']
    );
    if (!existingSecSettings) {
      await this.driver.run(
        `INSERT INTO app_config (key, value_json, updated_at) VALUES (?, ?, ?) ON CONFLICT(key) DO NOTHING`,
        ['security_settings', JSON.stringify(DEFAULT_SECURITY_SETTINGS), new Date().toISOString()]
      );
    }

    const existingDecisions = await this.driver.get<{ cnt: number }>('SELECT COUNT(*) AS cnt FROM open_decisions');
    if (!existingDecisions || Number(existingDecisions.cnt) === 0) {
      for (const dec of buildSeedOpenDecisions()) {
        await this.upsertOpenDecision(dec);
      }
    }

    const existingLeads = await this.driver.get<{ cnt: number }>('SELECT COUNT(*) AS cnt FROM leads');
    if (!existingLeads || Number(existingLeads.cnt) === 0) {
      for (const lead of buildSeedLeads()) {
        await this.upsertLead(lead);
      }
    }

    const existingApps = await this.driver.get<{ cnt: number }>('SELECT COUNT(*) AS cnt FROM applications');
    if (!existingApps || Number(existingApps.cnt) === 0) {
      for (const application of buildSeedApplications()) {
        await this.upsertApplication(application);
      }
    }

    const existingAudits = await this.driver.get<{ cnt: number }>('SELECT COUNT(*) AS cnt FROM audit_events');
    if (!existingAudits || Number(existingAudits.cnt) === 0) {
      for (const ev of buildSeedAuditEvents()) {
        await this.driver.run(
          `INSERT INTO audit_events (id, timestamp, actor_id, actor_name, actor_role, action, entity_type, entity_id, summary, before_val, after_val)
           VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
          [
            ev.id,
            ev.timestamp,
            ev.actorId,
            ev.actorName,
            ev.actorRole,
            ev.action,
            ev.entityType,
            ev.entityId,
            ev.summary,
            ev.before ?? null,
            ev.after ?? null,
          ]
        );
      }
    }
  }

  // ---------------- POLICY RULES ----------------
  public async getPolicies(): Promise<ProductPolicyRule[]> {
    await this.ensureReady();
    const rows = await this.driver.all<PolicyRow>('SELECT * FROM policy_rules');
    const order: Record<string, number> = {
      LOAN_AGAINST_PROPERTY: 1,
      BUSINESS_LOAN: 2,
      PERSONAL_LOAN: 3,
    };
    return rows.map(mapPolicyRow).sort((a, b) => (order[a.product] || 9) - (order[b.product] || 9));
  }

  public async getPolicy(product: LoanProduct): Promise<ProductPolicyRule | undefined> {
    await this.ensureReady();
    const row = await this.driver.get<PolicyRow>('SELECT * FROM policy_rules WHERE product = ?', [product]);
    return row ? mapPolicyRow(row) : undefined;
  }

  public async upsertPolicy(policy: ProductPolicyRule): Promise<void> {
    const now = new Date().toISOString();
    await this.driver.run(
      `INSERT INTO policy_rules (
        product, version, effective_date, status, max_foir_pct, max_ltv_pct,
        min_cibil_score, min_business_vintage_months, require_legal_technical,
        deviation_approval_role, base_interest_rate_pct, min_age_years,
        max_age_at_maturity_salaried, max_age_at_maturity_self_employed,
        max_tenure_months, max_loan_amount_lakhs, allow_partial_disbursement,
        max_funding_variance_amount, allow_automated_final_approval, updated_at
      ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
      ON CONFLICT(product) DO UPDATE SET
        version = excluded.version,
        effective_date = excluded.effective_date,
        status = excluded.status,
        max_foir_pct = excluded.max_foir_pct,
        max_ltv_pct = excluded.max_ltv_pct,
        min_cibil_score = excluded.min_cibil_score,
        min_business_vintage_months = excluded.min_business_vintage_months,
        require_legal_technical = excluded.require_legal_technical,
        deviation_approval_role = excluded.deviation_approval_role,
        base_interest_rate_pct = excluded.base_interest_rate_pct,
        min_age_years = excluded.min_age_years,
        max_age_at_maturity_salaried = excluded.max_age_at_maturity_salaried,
        max_age_at_maturity_self_employed = excluded.max_age_at_maturity_self_employed,
        max_tenure_months = excluded.max_tenure_months,
        max_loan_amount_lakhs = excluded.max_loan_amount_lakhs,
        allow_partial_disbursement = excluded.allow_partial_disbursement,
        max_funding_variance_amount = excluded.max_funding_variance_amount,
        allow_automated_final_approval = excluded.allow_automated_final_approval,
        updated_at = excluded.updated_at`,
      [
        policy.product,
        policy.version,
        policy.effectiveDate,
        policy.status,
        policy.maxFoirPct,
        policy.maxLtvPct,
        policy.minCibilScore,
        policy.minBusinessVintageMonths,
        policy.requireLegalTechnical ? 1 : 0,
        policy.deviationApprovalRole,
        policy.baseInterestRatePct,
        policy.minAgeYears,
        policy.maxAgeAtMaturitySalaried,
        policy.maxAgeAtMaturitySelfEmployed,
        policy.maxTenureMonths,
        policy.maxLoanAmountLakhs,
        policy.allowPartialDisbursement ? 1 : 0,
        policy.maxFundingVarianceAmount,
        policy.allowAutomatedFinalApproval ? 1 : 0,
        now,
      ]
    );
  }

  // ---------------- USERS ----------------
  public async getUsers(): Promise<UserAccount[]> {
    await this.ensureReady();
    const rows = await this.driver.all<UserRow>('SELECT * FROM users ORDER BY id ASC');
    return rows.map(mapUserRow);
  }

  public async getUserById(id: string): Promise<UserAccount | undefined> {
    await this.ensureReady();
    const row = await this.driver.get<UserRow>('SELECT * FROM users WHERE id = ?', [id]);
    return row ? mapUserRow(row) : undefined;
  }

  public async getUserByEmail(email: string): Promise<UserAccount | undefined> {
    await this.ensureReady();
    const row = await this.driver.get<UserRow>('SELECT * FROM users WHERE LOWER(email) = LOWER(?)', [email]);
    return row ? mapUserRow(row) : undefined;
  }

  public async getUserByIdentifier(identifier: string): Promise<UserAccount | undefined> {
    await this.ensureReady();
    const trimmed = identifier.trim();
    const row = await this.driver.get<UserRow>(
      'SELECT * FROM users WHERE LOWER(id) = LOWER(?) OR LOWER(email) = LOWER(?)',
      [trimmed, trimmed]
    );
    return row ? mapUserRow(row) : undefined;
  }

  public async countActiveSystemAdmins(): Promise<number> {
    await this.ensureReady();
    const row = await this.driver.get<{ cnt: number }>(
      `SELECT COUNT(*) AS cnt FROM users WHERE role = 'SYSTEM_ADMIN' AND status = 'ACTIVE'`
    );
    return Number(row?.cnt || 0);
  }

  public async upsertUser(user: UserAccount): Promise<void> {
    const now = new Date().toISOString();
    const createdAt = user.createdAt || now;
    const updatedAt = now;
    await this.driver.run(
      `INSERT INTO users (
         id, name, email, role, employee_id, phone, employment_status,
         location, business_unit, reporting_manager, branch, region,
         products_json, status, mfa_enabled, mfa_enrolled, must_change_password,
         last_login_at, failed_login_count, locked_until, is_synthetic,
         created_at, updated_at, approval_limit_lakhs, dsa_code
       )
       VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
       ON CONFLICT(id) DO UPDATE SET
         name = excluded.name,
         email = excluded.email,
         role = excluded.role,
         employee_id = excluded.employee_id,
         phone = excluded.phone,
         employment_status = excluded.employment_status,
         location = excluded.location,
         business_unit = excluded.business_unit,
         reporting_manager = excluded.reporting_manager,
         branch = excluded.branch,
         region = excluded.region,
         products_json = excluded.products_json,
         status = excluded.status,
         mfa_enabled = excluded.mfa_enabled,
         mfa_enrolled = excluded.mfa_enrolled,
         must_change_password = excluded.must_change_password,
         last_login_at = excluded.last_login_at,
         failed_login_count = excluded.failed_login_count,
         locked_until = excluded.locked_until,
         is_synthetic = excluded.is_synthetic,
         updated_at = excluded.updated_at,
         approval_limit_lakhs = excluded.approval_limit_lakhs,
         dsa_code = excluded.dsa_code`,
      [
        user.id,
        user.name,
        user.email,
        user.role,
        user.employeeId ?? null,
        user.phone ?? null,
        user.employmentStatus ?? 'ACTIVE_EMPLOYEE',
        user.location ?? null,
        user.businessUnit ?? null,
        user.reportingManager ?? null,
        user.branch,
        user.region,
        JSON.stringify(user.products),
        user.status,
        user.mfaEnabled ? 1 : 0,
        user.mfaEnrolled ? 1 : 0,
        user.mustChangePassword ? 1 : 0,
        user.lastLoginAt ?? null,
        user.failedLoginCount ?? 0,
        user.lockedUntil ?? null,
        user.isSynthetic ? 1 : 0,
        createdAt,
        updatedAt,
        user.approvalLimitLakhs,
        user.dsaCode ?? null,
      ]
    );
  }

  // ---------------- CREDENTIALS (HASH ONLY — NEVER PLAINTEXT) ----------------
  public async getCredential(userId: string): Promise<CredentialRecord | undefined> {
    await this.ensureReady();
    const row = await this.driver.get<CredentialRow>('SELECT * FROM credentials WHERE user_id = ?', [userId]);
    return row ? mapCredentialRow(row) : undefined;
  }

  public async upsertCredential(cred: CredentialRecord): Promise<void> {
    await this.ensureReady();
    await this.driver.run(
      `INSERT INTO credentials (user_id, password_hash, salt_hex, hash_algorithm, totp_secret, totp_enrolled, changed_at)
       VALUES (?, ?, ?, ?, ?, ?, ?)
       ON CONFLICT(user_id) DO UPDATE SET
         password_hash = excluded.password_hash,
         salt_hex = excluded.salt_hex,
         hash_algorithm = excluded.hash_algorithm,
         totp_secret = excluded.totp_secret,
         totp_enrolled = excluded.totp_enrolled,
         changed_at = excluded.changed_at`,
      [
        cred.userId,
        cred.passwordHash,
        cred.saltHex,
        cred.hashAlgorithm,
        cred.totpSecret ?? null,
        cred.totpEnrolled ? 1 : 0,
        cred.changedAt,
      ]
    );
  }

  public async updateTotp(userId: string, totpSecret: string | null, totpEnrolled: boolean): Promise<void> {
    await this.ensureReady();
    const nowIso = new Date().toISOString();
    await this.driver.transaction(async (tx) => {
      await tx.run(
        `UPDATE credentials SET totp_secret = ?, totp_enrolled = ?, changed_at = ? WHERE user_id = ?`,
        [totpSecret, totpEnrolled ? 1 : 0, nowIso, userId]
      );
      await tx.run(
        `UPDATE users SET mfa_enrolled = ?, mfa_enabled = ?, updated_at = ? WHERE id = ?`,
        [totpEnrolled ? 1 : 0, totpEnrolled ? 1 : 0, nowIso, userId]
      );
      if (!totpEnrolled) {
        // Clear prior time-step replay state when starting fresh enrollment or disabling MFA
        await tx.run('DELETE FROM totp_used_steps WHERE user_id = ?', [userId]);
      }
    });
  }

  /**
   * M2.1 Gate Closure (DEF-M2.1-003):
   * Atomically claims a verified RFC 6238 TOTP 30-second time step for a user.
   * Rejects same-step and older-step replays across both sequential and concurrent requests.
   */
  public async consumeTotpTimeStepAtomic(userId: string, timeStep: number): Promise<boolean> {
    await this.ensureReady();
    const nowIso = new Date().toISOString();
    return this.driver.transaction(async (tx) => {
      const row = await tx.get<{ max_step: number | string | null }>(
        'SELECT MAX(time_step) AS max_step FROM totp_used_steps WHERE user_id = ?',
        [userId]
      );
      if (row && row.max_step !== null && row.max_step !== undefined) {
        const maxStep = Number(row.max_step);
        if (Number.isFinite(maxStep) && timeStep <= maxStep) {
          return false;
        }
      }
      const insertRes = await tx.run(
        `INSERT INTO totp_used_steps (user_id, time_step, used_at) VALUES (?, ?, ?) ON CONFLICT(user_id, time_step) DO NOTHING`,
        [userId, timeStep, nowIso]
      );
      if (insertRes.changes !== 1) {
        return false;
      }
      await tx.run('DELETE FROM totp_used_steps WHERE user_id = ? AND time_step < ?', [userId, timeStep - 5]);
      return true;
    });
  }

  // ---------------- PASSWORD RESETS (SINGLE-USE, EXPIRING) ----------------
  public async createPasswordReset(rec: PasswordResetRecord): Promise<void> {
    await this.ensureReady();
    await this.driver.run(
      `INSERT INTO password_resets (id, user_id, token_hash, initiated_by_id, initiated_by_name, expires_at, used_at, created_at)
       VALUES (?, ?, ?, ?, ?, ?, ?, ?)`,
      [
        rec.id,
        rec.userId,
        rec.tokenHash,
        rec.initiatedById,
        rec.initiatedByName,
        rec.expiresAt,
        rec.usedAt ?? null,
        rec.createdAt,
      ]
    );
  }

  public async invalidateActiveResetsForUser(userId: string): Promise<void> {
    await this.ensureReady();
    await this.driver.run(
      `UPDATE password_resets SET used_at = ? WHERE user_id = ? AND used_at IS NULL`,
      [new Date().toISOString(), userId]
    );
  }

  public async getPasswordResetByTokenHash(tokenHash: string): Promise<PasswordResetRecord | undefined> {
    await this.ensureReady();
    const row = await this.driver.get<PasswordResetRow>(
      'SELECT * FROM password_resets WHERE token_hash = ?',
      [tokenHash]
    );
    return row ? mapPasswordResetRow(row) : undefined;
  }

  public async markPasswordResetUsed(id: string): Promise<void> {
    await this.ensureReady();
    await this.driver.run('UPDATE password_resets SET used_at = ? WHERE id = ?', [
      new Date().toISOString(),
      id,
    ]);
  }

  /**
   * Workstream 3: Atomic single-use, non-expired password reset redemption.
   * Ensures concurrent redemptions or expired tokens can never succeed, replaces stored hash,
   * clears lockouts, and revokes all existing user sessions inside one transaction.
   */
  public async consumePasswordResetAtomic(params: {
    userId: string;
    tokenHash: string;
    nowIso: string;
    passwordHash: string;
    saltHex: string;
    hashAlgorithm: string;
  }): Promise<{ resetRecord: PasswordResetRecord; user: UserAccount; revokedSessions: number }> {
    await this.ensureReady();
    return this.driver.transaction(async (tx) => {
      const existingRow = await tx.get<PasswordResetRow>(
        'SELECT * FROM password_resets WHERE token_hash = ? AND user_id = ?',
        [params.tokenHash, params.userId]
      );
      if (!existingRow) {
        throw new ResetTokenInvalidOrExpiredError('Invalid password reset token or user identifier.');
      }
      const existingReset = mapPasswordResetRow(existingRow);
      if (existingReset.usedAt) {
        throw new ResetTokenInvalidOrExpiredError('This password reset token has already been used.');
      }
      if (new Date(existingReset.expiresAt).getTime() <= new Date(params.nowIso).getTime()) {
        throw new ResetTokenInvalidOrExpiredError(
          'This password reset token has expired. Request a new reset from System Administration.'
        );
      }

      const consumeRes = await tx.run(
        `UPDATE password_resets SET used_at = ? WHERE id = ? AND user_id = ? AND used_at IS NULL AND expires_at > ?`,
        [params.nowIso, existingReset.id, params.userId, params.nowIso]
      );
      if (consumeRes.changes !== 1) {
        throw new ResetTokenInvalidOrExpiredError('This password reset token has already been used or expired.');
      }

      const existingCredRow = await tx.get<CredentialRow>('SELECT * FROM credentials WHERE user_id = ?', [
        params.userId,
      ]);
      const existingCred = existingCredRow ? mapCredentialRow(existingCredRow) : undefined;
      await tx.run(
        `INSERT INTO credentials (user_id, password_hash, salt_hex, hash_algorithm, totp_secret, totp_enrolled, changed_at)
         VALUES (?, ?, ?, ?, ?, ?, ?)
         ON CONFLICT(user_id) DO UPDATE SET
           password_hash = excluded.password_hash,
           salt_hex = excluded.salt_hex,
           hash_algorithm = excluded.hash_algorithm,
           totp_secret = excluded.totp_secret,
           totp_enrolled = excluded.totp_enrolled,
           changed_at = excluded.changed_at`,
        [
          params.userId,
          params.passwordHash,
          params.saltHex,
          params.hashAlgorithm,
          existingCred?.totpSecret ?? null,
          existingCred?.totpEnrolled ? 1 : 0,
          params.nowIso,
        ]
      );

      await tx.run(
        `UPDATE users SET status = 'ACTIVE', failed_login_count = 0, locked_until = NULL, must_change_password = 0, updated_at = ? WHERE id = ?`,
        [params.nowIso, params.userId]
      );

      const revokedRes = await tx.run(
        `DELETE FROM sessions WHERE user_id = ? OR origin_admin_user_id = ?`,
        [params.userId, params.userId]
      );

      const updatedUserRow = await tx.get<UserRow>('SELECT * FROM users WHERE id = ?', [params.userId]);
      if (!updatedUserRow) {
        throw new ResetTokenInvalidOrExpiredError('Target user record not found.');
      }

      return {
        resetRecord: { ...existingReset, usedAt: params.nowIso },
        user: mapUserRow(updatedUserRow),
        revokedSessions: revokedRes.changes,
      };
    });
  }

  // ---------------- SQL-BACKED HASHED SESSIONS (WORKSTREAM 2 & 4) ----------------
  public async createSession(session: SessionDbRecord): Promise<void> {
    await this.ensureReady();
    await this.driver.run(
      `INSERT INTO sessions (token_hash, user_id, origin_admin_user_id, mfa_verified, created_at, expires_at, source_ip)
       VALUES (?, ?, ?, ?, ?, ?, ?)`,
      [
        session.tokenHash,
        session.userId,
        session.originAdminUserId ?? null,
        session.mfaVerified ? 1 : 0,
        session.createdAt,
        session.expiresAt,
        session.sourceIp ?? null,
      ]
    );
  }

  public async getSessionByTokenHash(tokenHash: string): Promise<SessionDbRecord | undefined> {
    await this.ensureReady();
    const row = await this.driver.get<{
      token_hash: string;
      user_id: string;
      origin_admin_user_id: string | null;
      mfa_verified: number;
      created_at: string;
      expires_at: string;
      source_ip: string | null;
    }>('SELECT * FROM sessions WHERE token_hash = ?', [tokenHash]);
    if (!row) return undefined;
    return {
      tokenHash: row.token_hash,
      userId: row.user_id,
      originAdminUserId: row.origin_admin_user_id || undefined,
      mfaVerified: Boolean(row.mfa_verified),
      createdAt: row.created_at,
      expiresAt: row.expires_at,
      sourceIp: row.source_ip || undefined,
    };
  }

  public async deleteSessionByTokenHash(tokenHash: string): Promise<number> {
    await this.ensureReady();
    const res = await this.driver.run('DELETE FROM sessions WHERE token_hash = ?', [tokenHash]);
    return res.changes;
  }

  public async revokeAllSessionsForUser(userId: string): Promise<number> {
    await this.ensureReady();
    const res = await this.driver.run(
      'DELETE FROM sessions WHERE user_id = ? OR origin_admin_user_id = ?',
      [userId, userId]
    );
    return res.changes;
  }

  public async purgeExpiredSessions(nowIso = new Date().toISOString()): Promise<number> {
    await this.ensureReady();
    const res = await this.driver.run('DELETE FROM sessions WHERE expires_at <= ?', [nowIso]);
    return res.changes;
  }

  public async countActiveSessionsForUser(userId: string, nowIso = new Date().toISOString()): Promise<number> {
    await this.ensureReady();
    const row = await this.driver.get<{ cnt: number }>(
      'SELECT COUNT(*) AS cnt FROM sessions WHERE user_id = ? AND expires_at > ?',
      [userId, nowIso]
    );
    return Number(row?.cnt || 0);
  }

  public async getSchemaMigrations(): Promise<SchemaMigrationRecord[]> {
    await this.ensureReady();
    const rows = await this.driver.all<{ id: string; description: string; applied_at: string }>(
      'SELECT id, description, applied_at FROM schema_migrations ORDER BY id ASC'
    );
    return rows.map((r) => ({ id: r.id, description: r.description, appliedAt: r.applied_at }));
  }

  /**
   * Workstream 1: Atomic, concurrency-safe First System Administrator provisioning.
   * Permanently writes bootstrap_metadata using ON CONFLICT(key) DO NOTHING so only
   * one concurrent request can ever succeed, and bootstrap can never be overwritten.
   */
  public async bootstrapFirstAdminAtomic(
    adminUser: UserAccount,
    credential: CredentialRecord,
    meta: BootstrapMetadata
  ): Promise<void> {
    await this.ensureReady();
    await this.driver.transaction(async (tx) => {
      if (tx.kind === 'postgres') {
        await tx.exec('SELECT pg_advisory_xact_lock(76263221)');
      }

      const existingMeta = await tx.get<{ value_json: string }>(
        'SELECT value_json FROM app_config WHERE key = ?',
        ['bootstrap_metadata']
      );
      if (existingMeta) {
        throw new AlreadyBootstrappedError();
      }

      const existingById = await tx.get<{ id: string }>('SELECT id FROM users WHERE LOWER(id) = LOWER(?)', [
        adminUser.id,
      ]);
      if (existingById) {
        throw new Error(`DUPLICATE_ID:${adminUser.id}`);
      }
      const existingByEmail = await tx.get<{ id: string }>('SELECT id FROM users WHERE LOWER(email) = LOWER(?)', [
        adminUser.email,
      ]);
      if (existingByEmail) {
        throw new Error(`DUPLICATE_EMAIL:${adminUser.email}`);
      }

      const now = meta.completedAt || new Date().toISOString();
      const lockInsert = await tx.run(
        `INSERT INTO app_config (key, value_json, updated_at) VALUES (?, ?, ?) ON CONFLICT(key) DO NOTHING`,
        ['bootstrap_metadata', JSON.stringify(meta), now]
      );
      if (lockInsert.changes !== 1) {
        throw new AlreadyBootstrappedError();
      }

      await tx.run(
        `INSERT INTO users (
           id, name, email, role, employee_id, phone, employment_status,
           location, business_unit, reporting_manager, branch, region,
           products_json, status, mfa_enabled, mfa_enrolled, must_change_password,
           last_login_at, failed_login_count, locked_until, is_synthetic,
           created_at, updated_at, approval_limit_lakhs, dsa_code
         )
         VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
        [
          adminUser.id,
          adminUser.name,
          adminUser.email,
          adminUser.role,
          adminUser.employeeId ?? null,
          adminUser.phone ?? null,
          adminUser.employmentStatus ?? 'ACTIVE_EMPLOYEE',
          adminUser.location ?? null,
          adminUser.businessUnit ?? null,
          adminUser.reportingManager ?? null,
          adminUser.branch,
          adminUser.region,
          JSON.stringify(adminUser.products),
          adminUser.status,
          adminUser.mfaEnabled ? 1 : 0,
          adminUser.mfaEnrolled ? 1 : 0,
          adminUser.mustChangePassword ? 1 : 0,
          adminUser.lastLoginAt ?? null,
          adminUser.failedLoginCount ?? 0,
          adminUser.lockedUntil ?? null,
          adminUser.isSynthetic ? 1 : 0,
          adminUser.createdAt || now,
          now,
          adminUser.approvalLimitLakhs,
          adminUser.dsaCode ?? null,
        ]
      );

      await tx.run(
        `INSERT INTO credentials (user_id, password_hash, salt_hex, hash_algorithm, totp_secret, totp_enrolled, changed_at)
         VALUES (?, ?, ?, ?, ?, ?, ?)`,
        [
          credential.userId,
          credential.passwordHash,
          credential.saltHex,
          credential.hashAlgorithm,
          credential.totpSecret ?? null,
          credential.totpEnrolled ? 1 : 0,
          credential.changedAt,
        ]
      );
    });
  }

  /**
   * Workstream 4: Transactional user lifecycle & role update with atomic Last Active System Admin guard
   * and automatic session revocation on deactivation/suspension/lockout/role change.
   */
  public async updateUserAccountAtomic(
    targetUserId: string,
    mutate: (current: UserAccount) => UserAccount
  ): Promise<{ previous: UserAccount; updated: UserAccount; revokedSessions: number }> {
    await this.ensureReady();
    return this.driver.transaction(async (tx) => {
      const currentRow = await tx.get<UserRow>('SELECT * FROM users WHERE id = ?', [targetUserId]);
      if (!currentRow) {
        throw new Error('USER_NOT_FOUND');
      }
      const previous = mapUserRow(currentRow);
      const updated = mutate({ ...previous, products: [...previous.products] });

      const targetIsActiveAdmin = previous.role === 'SYSTEM_ADMIN' && previous.status === 'ACTIVE';
      const wouldRemoveActiveAdmin = updated.role !== 'SYSTEM_ADMIN' || updated.status !== 'ACTIVE';
      if (targetIsActiveAdmin && wouldRemoveActiveAdmin) {
        const cntRow = await tx.get<{ cnt: number }>(
          `SELECT COUNT(*) AS cnt FROM users WHERE role = 'SYSTEM_ADMIN' AND status = 'ACTIVE'`
        );
        if (Number(cntRow?.cnt || 0) <= 1) {
          throw new LastSystemAdminError();
        }
      }

      if (updated.email.toLowerCase() !== previous.email.toLowerCase()) {
        const existingEmail = await tx.get<{ id: string }>(
          'SELECT id FROM users WHERE LOWER(email) = LOWER(?) AND id != ?',
          [updated.email, targetUserId]
        );
        if (existingEmail) {
          throw new Error(`DUPLICATE_EMAIL:${updated.email}`);
        }
      }

      const now = new Date().toISOString();
      updated.updatedAt = now;
      await tx.run(
        `UPDATE users SET
           name = ?, email = ?, role = ?, employee_id = ?, phone = ?, employment_status = ?,
           location = ?, business_unit = ?, reporting_manager = ?, branch = ?, region = ?,
           products_json = ?, status = ?, mfa_enabled = ?, mfa_enrolled = ?, must_change_password = ?,
           last_login_at = ?, failed_login_count = ?, locked_until = ?, is_synthetic = ?,
           updated_at = ?, approval_limit_lakhs = ?, dsa_code = ?
         WHERE id = ?`,
        [
          updated.name,
          updated.email,
          updated.role,
          updated.employeeId ?? null,
          updated.phone ?? null,
          updated.employmentStatus ?? 'ACTIVE_EMPLOYEE',
          updated.location ?? null,
          updated.businessUnit ?? null,
          updated.reportingManager ?? null,
          updated.branch,
          updated.region,
          JSON.stringify(updated.products),
          updated.status,
          updated.mfaEnabled ? 1 : 0,
          updated.mfaEnrolled ? 1 : 0,
          updated.mustChangePassword ? 1 : 0,
          updated.lastLoginAt ?? null,
          updated.failedLoginCount ?? 0,
          updated.lockedUntil ?? null,
          updated.isSynthetic ? 1 : 0,
          now,
          updated.approvalLimitLakhs,
          updated.dsaCode ?? null,
          targetUserId,
        ]
      );

      let revokedSessions = 0;
      if (updated.status !== 'ACTIVE' || updated.role !== previous.role) {
        const res = await tx.run(
          'DELETE FROM sessions WHERE user_id = ? OR origin_admin_user_id = ?',
          [targetUserId, targetUserId]
        );
        revokedSessions = res.changes;
      }

      return { previous, updated, revokedSessions };
    });
  }

  /**
   * Sequence 3 & 5: Controlled, local-shell-only System Administrator account recovery.
   * Never exposed over HTTP. Unlocks/reactivates a SYSTEM_ADMIN account, replaces its salted password hash,
   * optionally resets MFA, revokes all active sessions, and writes immutable audit records inside one transaction.
   */
  public async recoverSystemAdminAtomic(params: {
    targetUserId: string;
    passwordHash: string;
    saltHex: string;
    hashAlgorithm: string;
    resetMfa: boolean;
    reason: string;
    operatorHost: string;
  }): Promise<{
    user: UserAccount;
    previousStatus: UserAccountStatus;
    revokedSessions: number;
    mfaReset: boolean;
  }> {
    await this.ensureReady();
    const nowIso = new Date().toISOString();
    const correlationId = `REC-${crypto.randomBytes(4).toString('hex').toUpperCase()}`;

    return this.driver.transaction(async (tx) => {
      const userRow = await tx.get<UserRow>(
        'SELECT * FROM users WHERE LOWER(id) = LOWER(?)',
        [params.targetUserId.trim()]
      );
      if (!userRow) {
        throw new Error(`System Administrator account "${params.targetUserId}" not found.`);
      }
      const user = mapUserRow(userRow);
      if (user.role !== 'SYSTEM_ADMIN') {
        throw new Error(
          `Account "${user.id}" has role "${user.role}". Local administrator recovery is strictly limited to SYSTEM_ADMIN accounts.`
        );
      }

      const existingCredRow = await tx.get<CredentialRow>(
        'SELECT * FROM credentials WHERE user_id = ?',
        [user.id]
      );
      const existingCred = existingCredRow ? mapCredentialRow(existingCredRow) : undefined;
      const nextTotpSecret = params.resetMfa ? null : (existingCred?.totpSecret ?? null);
      const nextTotpEnrolled = params.resetMfa ? 0 : existingCred?.totpEnrolled ? 1 : 0;

      await tx.run(
        `INSERT INTO credentials (user_id, password_hash, salt_hex, hash_algorithm, totp_secret, totp_enrolled, changed_at)
         VALUES (?, ?, ?, ?, ?, ?, ?)
         ON CONFLICT(user_id) DO UPDATE SET
           password_hash = excluded.password_hash,
           salt_hex = excluded.salt_hex,
           hash_algorithm = excluded.hash_algorithm,
           totp_secret = excluded.totp_secret,
           totp_enrolled = excluded.totp_enrolled,
           changed_at = excluded.changed_at`,
        [
          user.id,
          params.passwordHash,
          params.saltHex,
          params.hashAlgorithm,
          nextTotpSecret,
          nextTotpEnrolled,
          nowIso,
        ]
      );

      if (params.resetMfa) {
        await tx.run('DELETE FROM totp_used_steps WHERE user_id = ?', [user.id]);
      }

      await tx.run(
        `UPDATE users SET
           status = 'ACTIVE',
           failed_login_count = 0,
           locked_until = NULL,
           must_change_password = 1,
           mfa_enabled = ?,
           mfa_enrolled = ?,
           updated_at = ?
         WHERE id = ?`,
        [
          params.resetMfa ? 0 : user.mfaEnabled ? 1 : 0,
          params.resetMfa ? 0 : user.mfaEnrolled ? 1 : 0,
          nowIso,
          user.id,
        ]
      );

      await tx.run(
        `UPDATE password_resets SET used_at = ? WHERE user_id = ? AND used_at IS NULL`,
        [nowIso, user.id]
      );

      const revokedRes = await tx.run(
        `DELETE FROM sessions WHERE user_id = ? OR origin_admin_user_id = ?`,
        [user.id, user.id]
      );

      const summary =
        `Local host-audited System Administrator recovery for ${user.id} (previous status: ${user.status}; ` +
        `revoked ${revokedRes.changes} session(s); MFA ${params.resetMfa ? 'reset' : 'preserved'}; ` +
        `mustChangePassword enforced). Reason: ${params.reason}`;

      await tx.run(
        `INSERT INTO authentication_events (
          id, timestamp, event_type, outcome, actor_id, actor_name, actor_role,
          target_user_id, target_identifier, correlation_id, source_ip, summary
        ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
        [
          `AUTHEV-${Date.now().toString(36).toUpperCase()}-${crypto.randomBytes(2).toString('hex').toUpperCase()}`,
          nowIso,
          'ADMIN_RECOVERY',
          'SUCCESS',
          'LOCAL-RECOVERY-CLI',
          `Local Host Operator (${params.operatorHost})`,
          'LOCAL_HOST_OPERATOR',
          user.id,
          user.email,
          correlationId,
          'local-cli',
          summary,
        ]
      );

      await tx.run(
        `INSERT INTO audit_events (
          id, timestamp, actor_id, actor_name, actor_role, action, entity_type, entity_id, summary, before_val, after_val
        ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
        [
          `AUD-${Date.now().toString(36).toUpperCase()}-${crypto.randomBytes(2).toString('hex').toUpperCase()}`,
          nowIso,
          'LOCAL-RECOVERY-CLI',
          `Local Host Operator (${params.operatorHost})`,
          'LOCAL_HOST_OPERATOR',
          'LOCAL_ADMIN_RECOVERY',
          'SECURITY',
          user.id,
          summary,
          `status=${user.status}, mfaEnrolled=${Boolean(user.mfaEnrolled)}`,
          `status=ACTIVE, mfaEnrolled=${params.resetMfa ? false : Boolean(user.mfaEnrolled)}, mustChangePassword=true`,
        ]
      );

      const updatedRow = await tx.get<UserRow>('SELECT * FROM users WHERE id = ?', [user.id]);
      return {
        user: mapUserRow(updatedRow!),
        previousStatus: user.status,
        revokedSessions: revokedRes.changes,
        mfaReset: params.resetMfa,
      };
    });
  }

  // ---------------- AUTHENTICATION EVENTS (SECURITY AUDIT) ----------------
  public async addAuthEvent(
    ev: Omit<AuthenticationEvent, 'id' | 'timestamp' | 'correlationId'> & { correlationId?: string }
  ): Promise<AuthenticationEvent> {
    await this.ensureReady();
    const full: AuthenticationEvent = {
      ...ev,
      id: `AUTHEV-${Date.now().toString(36).toUpperCase()}-${crypto.randomBytes(2).toString('hex').toUpperCase()}`,
      timestamp: new Date().toISOString(),
      correlationId: ev.correlationId || `COR-${crypto.randomBytes(4).toString('hex').toUpperCase()}`,
    };
    await this.driver.run(
      `INSERT INTO authentication_events (
        id, timestamp, event_type, outcome, actor_id, actor_name, actor_role,
        target_user_id, target_identifier, correlation_id, source_ip, summary
      ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
      [
        full.id,
        full.timestamp,
        full.eventType,
        full.outcome,
        full.actorId,
        full.actorName,
        full.actorRole,
        full.targetUserId ?? null,
        full.targetIdentifier ?? null,
        full.correlationId,
        full.sourceIp ?? null,
        full.summary,
      ]
    );
    return full;
  }

  public async getAuthEvents(limit = 200): Promise<AuthenticationEvent[]> {
    await this.ensureReady();
    const rows = await this.driver.all<AuthEventRow>(
      'SELECT * FROM authentication_events ORDER BY timestamp DESC LIMIT ?',
      [limit]
    );
    return rows.map(mapAuthEventRow);
  }

  // ---------------- RELEASE GATES (G0-G6) ----------------
  public async getReleaseGates(): Promise<ReleaseGateItem[]> {
    await this.ensureReady();
    const rows = await this.driver.all<ReleaseGateRow>('SELECT * FROM release_gates ORDER BY id ASC');
    return rows.map(mapReleaseGateRow);
  }

  public async getReleaseGateById(id: string): Promise<ReleaseGateItem | undefined> {
    await this.ensureReady();
    const row = await this.driver.get<ReleaseGateRow>('SELECT * FROM release_gates WHERE id = ?', [id]);
    return row ? mapReleaseGateRow(row) : undefined;
  }

  public async upsertReleaseGate(gate: ReleaseGateItem): Promise<void> {
    await this.driver.run(
      `INSERT INTO release_gates (id, name, scope, exit_criteria, status, verified_by, verified_at, notes)
       VALUES (?, ?, ?, ?, ?, ?, ?, ?)
       ON CONFLICT(id) DO UPDATE SET
         name = excluded.name,
         scope = excluded.scope,
         exit_criteria = excluded.exit_criteria,
         status = excluded.status,
         verified_by = excluded.verified_by,
         verified_at = excluded.verified_at,
         notes = excluded.notes`,
      [
        gate.id,
        gate.name,
        gate.scope,
        gate.exitCriteria,
        gate.status,
        gate.verifiedBy ?? null,
        gate.verifiedAt ?? null,
        gate.notes ?? null,
      ]
    );
  }

  // ---------------- LEADS ----------------
  public async getLeads(): Promise<Lead[]> {
    await this.ensureReady();
    const rows = await this.driver.all<{ payload_json: string }>(
      'SELECT payload_json FROM leads ORDER BY created_at DESC'
    );
    return rows.map((r) => JSON.parse(r.payload_json) as Lead);
  }

  public async getLeadById(id: string): Promise<Lead | undefined> {
    await this.ensureReady();
    const row = await this.driver.get<{ payload_json: string }>('SELECT payload_json FROM leads WHERE id = ?', [id]);
    return row ? (JSON.parse(row.payload_json) as Lead) : undefined;
  }

  public async upsertLead(lead: Lead): Promise<void> {
    await this.driver.run(
      `INSERT INTO leads (id, product, status, created_at, updated_at, payload_json)
       VALUES (?, ?, ?, ?, ?, ?)
       ON CONFLICT(id) DO UPDATE SET
         product = excluded.product,
         status = excluded.status,
         updated_at = excluded.updated_at,
         payload_json = excluded.payload_json`,
      [lead.id, lead.product, lead.status, lead.createdAt, lead.updatedAt, JSON.stringify(lead)]
    );
  }

  // ---------------- APPLICATIONS ----------------
  public async getApplications(): Promise<LoanApplication[]> {
    await this.ensureReady();
    const rows = await this.driver.all<{ payload_json: string }>(
      'SELECT payload_json FROM applications ORDER BY created_at DESC'
    );
    return rows.map((r) => JSON.parse(r.payload_json) as LoanApplication);
  }

  public async getApplicationById(id: string): Promise<LoanApplication | undefined> {
    await this.ensureReady();
    const row = await this.driver.get<{ payload_json: string }>(
      'SELECT payload_json FROM applications WHERE id = ?',
      [id]
    );
    return row ? (JSON.parse(row.payload_json) as LoanApplication) : undefined;
  }

  public async countApplications(): Promise<number> {
    await this.ensureReady();
    const row = await this.driver.get<{ cnt: number }>('SELECT COUNT(*) AS cnt FROM applications');
    return Number(row?.cnt || 0);
  }

  public async upsertApplication(application: LoanApplication): Promise<void> {
    await this.driver.run(
      `INSERT INTO applications (id, lead_id, product, status, current_stage, branch, region, created_at, updated_at, payload_json)
       VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
       ON CONFLICT(id) DO UPDATE SET
         lead_id = excluded.lead_id,
         product = excluded.product,
         status = excluded.status,
         current_stage = excluded.current_stage,
         branch = excluded.branch,
         region = excluded.region,
         updated_at = excluded.updated_at,
         payload_json = excluded.payload_json`,
      [
        application.id,
        application.leadId ?? null,
        application.product,
        application.status,
        application.currentStage,
        application.branch,
        application.region,
        application.createdAt,
        application.updatedAt,
        JSON.stringify(application),
      ]
    );
  }

  // ---------------- OPEN DECISIONS ----------------
  public async getOpenDecisions(): Promise<OpenDecisionItem[]> {
    await this.ensureReady();
    const rows = await this.driver.all<{ payload_json: string }>(
      'SELECT payload_json FROM open_decisions ORDER BY id ASC'
    );
    return rows.map((r) => JSON.parse(r.payload_json) as OpenDecisionItem);
  }

  public async getOpenDecisionById(id: string): Promise<OpenDecisionItem | undefined> {
    await this.ensureReady();
    const row = await this.driver.get<{ payload_json: string }>(
      'SELECT payload_json FROM open_decisions WHERE id = ?',
      [id]
    );
    return row ? (JSON.parse(row.payload_json) as OpenDecisionItem) : undefined;
  }

  public async upsertOpenDecision(decision: OpenDecisionItem): Promise<void> {
    await this.driver.run(
      `INSERT INTO open_decisions (id, status, payload_json)
       VALUES (?, ?, ?)
       ON CONFLICT(id) DO UPDATE SET
         status = excluded.status,
         payload_json = excluded.payload_json`,
      [decision.id, decision.status, JSON.stringify(decision)]
    );
  }

  // ---------------- AUDIT EVENTS ----------------
  public async getAuditEvents(limit = 150): Promise<AuditEvent[]> {
    await this.ensureReady();
    const rows = await this.driver.all<AuditRow>(
      'SELECT * FROM audit_events ORDER BY timestamp DESC LIMIT ?',
      [limit]
    );
    return rows.map(mapAuditRow);
  }

  public async addAudit(event: Omit<AuditEvent, 'id' | 'timestamp'>): Promise<AuditEvent> {
    await this.ensureReady();
    const full: AuditEvent = {
      ...event,
      id: `AUD-${Date.now().toString(36).toUpperCase()}-${crypto.randomBytes(2).toString('hex').toUpperCase()}`,
      timestamp: new Date().toISOString(),
    };
    await this.driver.run(
      `INSERT INTO audit_events (id, timestamp, actor_id, actor_name, actor_role, action, entity_type, entity_id, summary, before_val, after_val)
       VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
      [
        full.id,
        full.timestamp,
        full.actorId,
        full.actorName,
        full.actorRole,
        full.action,
        full.entityType,
        full.entityId,
        full.summary,
        full.before ?? null,
        full.after ?? null,
      ]
    );
    return full;
  }

  // ---------------- APP CONFIG (BOOTSTRAP & SECURITY SETTINGS) ----------------
  public async getBootstrapMetadata(): Promise<BootstrapMetadata | undefined> {
    await this.ensureReady();
    const row = await this.driver.get<{ value_json: string }>(
      'SELECT value_json FROM app_config WHERE key = ?',
      ['bootstrap_metadata']
    );
    return row ? (JSON.parse(row.value_json) as BootstrapMetadata) : undefined;
  }

  public async isBootstrapped(): Promise<boolean> {
    const meta = await this.getBootstrapMetadata();
    return Boolean(meta?.completed);
  }

  public async markBootstrapped(meta: BootstrapMetadata): Promise<void> {
    await this.ensureReady();
    const res = await this.driver.run(
      `INSERT INTO app_config (key, value_json, updated_at)
       VALUES (?, ?, ?)
       ON CONFLICT(key) DO NOTHING`,
      ['bootstrap_metadata', JSON.stringify(meta), new Date().toISOString()]
    );
    if (res.changes !== 1) {
      throw new AlreadyBootstrappedError();
    }
  }

  public async getSecuritySettings(): Promise<SecuritySettings> {
    await this.ensureReady();
    const row = await this.driver.get<{ value_json: string }>(
      'SELECT value_json FROM app_config WHERE key = ?',
      ['security_settings']
    );
    if (!row) return { ...DEFAULT_SECURITY_SETTINGS };
    return { ...DEFAULT_SECURITY_SETTINGS, ...(JSON.parse(row.value_json) as Partial<SecuritySettings>) };
  }

  public async saveSecuritySettings(settings: SecuritySettings): Promise<void> {
    await this.ensureReady();
    await this.driver.run(
      `INSERT INTO app_config (key, value_json, updated_at)
       VALUES (?, ?, ?)
       ON CONFLICT(key) DO UPDATE SET
         value_json = excluded.value_json,
         updated_at = excluded.updated_at`,
      ['security_settings', JSON.stringify(settings), new Date().toISOString()]
    );
  }

  public async getAdminCredential(): Promise<AdminCredentialRecord | undefined> {
    await this.ensureReady();
    const row = await this.driver.get<{ value_json: string }>(
      'SELECT value_json FROM app_config WHERE key = ?',
      ['admin_credential']
    );
    return row ? (JSON.parse(row.value_json) as AdminCredentialRecord) : undefined;
  }

  public async setAdminCredential(cred: AdminCredentialRecord): Promise<void> {
    await this.ensureReady();
    await this.driver.run(
      `INSERT INTO app_config (key, value_json, updated_at)
       VALUES (?, ?, ?)
       ON CONFLICT(key) DO UPDATE SET
         value_json = excluded.value_json,
         updated_at = excluded.updated_at`,
      ['admin_credential', JSON.stringify(cred), new Date().toISOString()]
    );
  }

  // ---------------- BACKUP & SYNTHETIC RESET (SECTION 21.7 & 21.10) ----------------
  public async exportLogicalBackup(): Promise<{
    schemaVersion: string;
    exportedAt: string;
    dbEngine: 'postgres' | 'sqlite';
    secretsExcluded: true;
    counts: Record<string, number>;
    data: {
      policyRules: ProductPolicyRule[];
      users: UserAccount[];
      leads: Lead[];
      applications: LoanApplication[];
      openDecisions: OpenDecisionItem[];
      releaseGates: ReleaseGateItem[];
      securitySettings: SecuritySettings;
      auditEvents: AuditEvent[];
    };
    sha256Checksum: string;
  }> {
    const [policyRules, users, leads, applications, openDecisions, releaseGates, securitySettings, auditEvents] =
      await Promise.all([
        this.getPolicies(),
        this.getUsers(),
        this.getLeads(),
        this.getApplications(),
        this.getOpenDecisions(),
        this.getReleaseGates(),
        this.getSecuritySettings(),
        this.getAuditEvents(500),
      ]);

    const data = {
      policyRules,
      users,
      leads,
      applications,
      openDecisions,
      releaseGates,
      securitySettings,
      auditEvents,
    };
    const canonical = JSON.stringify(data);
    const sha256Checksum = crypto.createHash('sha256').update(canonical).digest('hex');

    return {
      schemaVersion: '1.1.0-zero-cost',
      exportedAt: new Date().toISOString(),
      dbEngine: this.driver.kind,
      secretsExcluded: true,
      counts: {
        policyRules: policyRules.length,
        users: users.length,
        leads: leads.length,
        applications: applications.length,
        openDecisions: openDecisions.length,
        releaseGates: releaseGates.length,
        auditEvents: auditEvents.length,
      },
      data,
      sha256Checksum,
    };
  }

  public async restoreLogicalBackup(snapshot: LogicalBackupSnapshot): Promise<{
    policiesRestored: number;
    leadsRestored: number;
    applicationsRestored: number;
    openDecisionsRestored: number;
    releaseGatesRestored: number;
    checksumVerified: string;
  }> {
    await this.ensureReady();
    if (!snapshot || typeof snapshot !== 'object' || !snapshot.data || typeof snapshot.sha256Checksum !== 'string') {
      throw new Error('Invalid backup snapshot format.');
    }
    const canonical = JSON.stringify(snapshot.data);
    const recomputed = crypto.createHash('sha256').update(canonical).digest('hex');
    if (recomputed !== snapshot.sha256Checksum) {
      throw new Error('SHA-256 checksum mismatch: backup snapshot appears corrupted or tampered.');
    }
    if (
      !Array.isArray(snapshot.data.policyRules) ||
      !Array.isArray(snapshot.data.leads) ||
      !Array.isArray(snapshot.data.applications)
    ) {
      throw new Error('Backup snapshot is missing required tables.');
    }

    const now = new Date().toISOString();
    return this.driver.transaction(async (tx) => {
      // Strictly preserves credentials, sessions, bootstrap_metadata, and active admin accounts
      await tx.run('DELETE FROM policy_rules');
      await tx.run('DELETE FROM leads');
      await tx.run('DELETE FROM applications');
      await tx.run('DELETE FROM open_decisions');
      await tx.run('DELETE FROM idempotency_keys');

      for (const policy of snapshot.data.policyRules) {
        await tx.run(
          `INSERT INTO policy_rules (
            product, version, effective_date, status, max_foir_pct, max_ltv_pct,
            min_cibil_score, min_business_vintage_months, require_legal_technical,
            deviation_approval_role, base_interest_rate_pct, min_age_years,
            max_age_at_maturity_salaried, max_age_at_maturity_self_employed,
            max_tenure_months, max_loan_amount_lakhs, allow_partial_disbursement,
            max_funding_variance_amount, allow_automated_final_approval, updated_at
          ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
          [
            policy.product,
            policy.version,
            policy.effectiveDate,
            policy.status,
            policy.maxFoirPct,
            policy.maxLtvPct,
            policy.minCibilScore,
            policy.minBusinessVintageMonths,
            policy.requireLegalTechnical ? 1 : 0,
            policy.deviationApprovalRole,
            policy.baseInterestRatePct,
            policy.minAgeYears,
            policy.maxAgeAtMaturitySalaried,
            policy.maxAgeAtMaturitySelfEmployed,
            policy.maxTenureMonths,
            policy.maxLoanAmountLakhs,
            policy.allowPartialDisbursement ? 1 : 0,
            policy.maxFundingVarianceAmount,
            policy.allowAutomatedFinalApproval ? 1 : 0,
            now,
          ]
        );
      }

      for (const lead of snapshot.data.leads) {
        await tx.run(
          `INSERT INTO leads (id, product, status, created_at, updated_at, payload_json)
           VALUES (?, ?, ?, ?, ?, ?)`,
          [lead.id, lead.product, lead.status, lead.createdAt, lead.updatedAt, JSON.stringify(lead)]
        );
      }

      for (const application of snapshot.data.applications) {
        await tx.run(
          `INSERT INTO applications (id, lead_id, product, status, current_stage, branch, region, created_at, updated_at, payload_json)
           VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
          [
            application.id,
            application.leadId ?? null,
            application.product,
            application.status,
            application.currentStage,
            application.branch,
            application.region,
            application.createdAt,
            application.updatedAt,
            JSON.stringify(application),
          ]
        );
      }

      const openDecisions = Array.isArray(snapshot.data.openDecisions) ? snapshot.data.openDecisions : [];
      for (const dec of openDecisions) {
        await tx.run(
          `INSERT INTO open_decisions (id, status, payload_json) VALUES (?, ?, ?)`,
          [dec.id, dec.status, JSON.stringify(dec)]
        );
      }

      const releaseGates = Array.isArray(snapshot.data.releaseGates) ? snapshot.data.releaseGates : [];
      if (releaseGates.length > 0) {
        await tx.run('DELETE FROM release_gates');
        for (const gate of releaseGates) {
          await tx.run(
            `INSERT INTO release_gates (id, name, scope, exit_criteria, status, verified_by, verified_at, notes)
             VALUES (?, ?, ?, ?, ?, ?, ?, ?)`,
            [
              gate.id,
              gate.name,
              gate.scope,
              gate.exitCriteria,
              gate.id === 'G6' && gate.status === 'PASSED' ? 'DEFERRED_PRE_PROD' : gate.status,
              gate.verifiedBy ?? null,
              gate.verifiedAt ?? null,
              gate.notes ?? null,
            ]
          );
        }
      }

      return {
        policiesRestored: snapshot.data.policyRules.length,
        leadsRestored: snapshot.data.leads.length,
        applicationsRestored: snapshot.data.applications.length,
        openDecisionsRestored: openDecisions.length,
        releaseGatesRestored: releaseGates.length,
        checksumVerified: recomputed,
      };
    });
  }

  public async resetSyntheticDemoData(): Promise<{
    policiesRestored: number;
    leadsRestored: number;
    applicationsRestored: number;
    openDecisionsRestored: number;
  }> {
    await this.ensureReady();
    // Preserves real users, credentials, bootstrap state, security settings, and audit trail
    return this.driver.transaction(async (tx) => {
      await tx.run('DELETE FROM leads');
      await tx.run('DELETE FROM applications');
      await tx.run('DELETE FROM policy_rules');
      await tx.run('DELETE FROM open_decisions');
      await tx.run('DELETE FROM idempotency_keys');

      const policies = buildSeedPolicies();
      const now = new Date().toISOString();
      for (const policy of policies) {
        await tx.run(
          `INSERT INTO policy_rules (
            product, version, effective_date, status, max_foir_pct, max_ltv_pct,
            min_cibil_score, min_business_vintage_months, require_legal_technical,
            deviation_approval_role, base_interest_rate_pct, min_age_years,
            max_age_at_maturity_salaried, max_age_at_maturity_self_employed,
            max_tenure_months, max_loan_amount_lakhs, allow_partial_disbursement,
            max_funding_variance_amount, allow_automated_final_approval, updated_at
          ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
          [
            policy.product,
            policy.version,
            policy.effectiveDate,
            policy.status,
            policy.maxFoirPct,
            policy.maxLtvPct,
            policy.minCibilScore,
            policy.minBusinessVintageMonths,
            policy.requireLegalTechnical ? 1 : 0,
            policy.deviationApprovalRole,
            policy.baseInterestRatePct,
            policy.minAgeYears,
            policy.maxAgeAtMaturitySalaried,
            policy.maxAgeAtMaturitySelfEmployed,
            policy.maxTenureMonths,
            policy.maxLoanAmountLakhs,
            policy.allowPartialDisbursement ? 1 : 0,
            policy.maxFundingVarianceAmount,
            policy.allowAutomatedFinalApproval ? 1 : 0,
            now,
          ]
        );
      }

      const leads = buildSeedLeads();
      for (const lead of leads) {
        await tx.run(
          `INSERT INTO leads (id, product, status, created_at, updated_at, payload_json)
           VALUES (?, ?, ?, ?, ?, ?)`,
          [lead.id, lead.product, lead.status, lead.createdAt, lead.updatedAt, JSON.stringify(lead)]
        );
      }

      const apps = buildSeedApplications();
      for (const application of apps) {
        await tx.run(
          `INSERT INTO applications (id, lead_id, product, status, current_stage, branch, region, created_at, updated_at, payload_json)
           VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
          [
            application.id,
            application.leadId ?? null,
            application.product,
            application.status,
            application.currentStage,
            application.branch,
            application.region,
            application.createdAt,
            application.updatedAt,
            JSON.stringify(application),
          ]
        );
      }

      const decisions = buildSeedOpenDecisions();
      for (const decision of decisions) {
        await tx.run(
          `INSERT INTO open_decisions (id, status, payload_json) VALUES (?, ?, ?)`,
          [decision.id, decision.status, JSON.stringify(decision)]
        );
      }

      return {
        policiesRestored: policies.length,
        leadsRestored: leads.length,
        applicationsRestored: apps.length,
        openDecisionsRestored: decisions.length,
      };
    });
  }

  // ---------------- IDEMPOTENCY KEYS ----------------
  public async getIdempotencyRecord(key: string): Promise<{ applicationId: string; createdAt: string } | undefined> {
    await this.ensureReady();
    const row = await this.driver.get<{ application_id: string; created_at: string }>(
      'SELECT application_id, created_at FROM idempotency_keys WHERE idempotency_key = ?',
      [key]
    );
    return row ? { applicationId: row.application_id, createdAt: row.created_at } : undefined;
  }

  public async saveIdempotencyRecord(key: string, applicationId: string): Promise<void> {
    await this.ensureReady();
    await this.driver.run(
      `INSERT INTO idempotency_keys (idempotency_key, application_id, created_at)
       VALUES (?, ?, ?)
       ON CONFLICT(idempotency_key) DO NOTHING`,
      [key, applicationId, new Date().toISOString()]
    );
  }
}

export function createLoanFacDatabase(driverOrUrl?: SqlDriver | string): LoanFacDatabase {
  return new LoanFacDatabase(driverOrUrl);
}

export const db = new LoanFacDatabase();
