import fs from 'fs';
import path from 'path';
import crypto from 'crypto';
import { DatabaseSync } from 'node:sqlite';
import { Pool } from 'pg';
import type {
  AuditEvent,
  Lead,
  LoanApplication,
  LoanProduct,
  OpenDecisionItem,
  ProductPolicyRule,
  UserAccount,
  UserRole,
} from '../src/shared/types.ts';

export interface AdminCredentialRecord {
  saltHex: string;
  hashHex: string;
  claimedAt: string;
}

type SqlParam = string | number | null;

interface SqlDriver {
  kind: 'postgres' | 'sqlite';
  exec(sql: string): Promise<void>;
  all<T = Record<string, unknown>>(sql: string, params?: SqlParam[]): Promise<T[]>;
  get<T = Record<string, unknown>>(sql: string, params?: SqlParam[]): Promise<T | undefined>;
  run(sql: string, params?: SqlParam[]): Promise<void>;
}

function toPostgresPlaceholders(sql: string): string {
  let idx = 0;
  return sql.replace(/\?/g, () => `$${++idx}`);
}

function resolveSqlitePath(databaseUrl?: string): string {
  if (!databaseUrl || !databaseUrl.trim()) {
    return path.resolve(process.cwd(), 'data', 'loanfac.sqlite');
  }
  const trimmed = databaseUrl.trim();
  const stripped = trimmed.replace(/^(file:|sqlite:)/i, '');
  if (stripped === ':memory:') return ':memory:';
  return path.isAbsolute(stripped) ? stripped : path.resolve(process.cwd(), stripped);
}

function createSqlDriver(): SqlDriver {
  const databaseUrl = process.env.DATABASE_URL?.trim();
  if (databaseUrl && /^postgres(ql)?:\/\//i.test(databaseUrl)) {
    const useSsl = !/localhost|127\.0\.0\.1/i.test(databaseUrl);
    const pool = new Pool({
      connectionString: databaseUrl,
      ssl: useSsl ? { rejectUnauthorized: false } : undefined,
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
        return (result.rows[0] as T | undefined);
      },
      async run(sql: string, params: SqlParam[] = []) {
        await pool.query(toPostgresPlaceholders(sql), params);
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

  return {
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
      stmt.run(...params);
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
  const allProducts: LoanProduct[] = ['LOAN_AGAINST_PROPERTY', 'BUSINESS_LOAN', 'PERSONAL_LOAN'];
  return [
    {
      id: 'USR-SALES-01',
      name: 'Rohan Kulkarni',
      email: 'rohan.kulkarni@loanfac.in',
      role: 'SALES_EXECUTIVE',
      branch: 'Mumbai West',
      region: 'West',
      products: allProducts,
      status: 'ACTIVE',
      mfaEnabled: false,
      approvalLimitLakhs: 0,
    },
    {
      id: 'USR-DSA-01',
      name: 'Neha Deshmukh (Apex Finserv)',
      email: 'neha@apexfinserv.in',
      role: 'DSA_CONNECTOR',
      branch: 'Mumbai West',
      region: 'West',
      products: ['LOAN_AGAINST_PROPERTY', 'BUSINESS_LOAN'],
      status: 'ACTIVE',
      mfaEnabled: true,
      approvalLimitLakhs: 0,
      dsaCode: 'DSA-MH-408',
    },
    {
      id: 'USR-BM-01',
      name: 'Siddharth Mehta',
      email: 'siddharth.mehta@loanfac.in',
      role: 'BRANCH_MANAGER',
      branch: 'Mumbai West',
      region: 'West',
      products: allProducts,
      status: 'ACTIVE',
      mfaEnabled: true,
      approvalLimitLakhs: 35,
    },
    {
      id: 'USR-OPS-01',
      name: 'Priya Nair',
      email: 'priya.nair@loanfac.in',
      role: 'OPERATIONS_EXECUTIVE',
      branch: 'Mumbai West',
      region: 'West',
      products: allProducts,
      status: 'ACTIVE',
      mfaEnabled: true,
      approvalLimitLakhs: 0,
    },
    {
      id: 'USR-OPSMGR-01',
      name: 'Anil Gokhale',
      email: 'anil.gokhale@loanfac.in',
      role: 'OPERATIONS_MANAGER',
      branch: 'Mumbai West',
      region: 'West',
      products: allProducts,
      status: 'ACTIVE',
      mfaEnabled: true,
      approvalLimitLakhs: 0,
    },
    {
      id: 'USR-CRED-01',
      name: 'Kavita Subramanian',
      email: 'kavita.subramanian@loanfac.in',
      role: 'CREDIT_MANAGER',
      branch: 'Mumbai West',
      region: 'West',
      products: allProducts,
      status: 'ACTIVE',
      mfaEnabled: true,
      approvalLimitLakhs: 100,
    },
    {
      id: 'USR-LEG-01',
      name: 'Adv. Rajeshwari Iyer',
      email: 'rajeshwari.iyer@loanfac.in',
      role: 'LEGAL_EXECUTIVE',
      branch: 'Mumbai West',
      region: 'West',
      products: allProducts,
      status: 'ACTIVE',
      mfaEnabled: true,
      approvalLimitLakhs: 0,
    },
    {
      id: 'USR-TECH-01',
      name: 'Vikramaditya Joshi',
      email: 'vikram.joshi@loanfac.in',
      role: 'TECHNICAL_EXECUTIVE',
      branch: 'Mumbai West',
      region: 'West',
      products: allProducts,
      status: 'ACTIVE',
      mfaEnabled: true,
      approvalLimitLakhs: 0,
    },
    {
      id: 'USR-REG-01',
      name: 'Deepak Malhotra',
      email: 'deepak.malhotra@loanfac.in',
      role: 'REGIONAL_MANAGER',
      branch: 'Mumbai Regional Office',
      region: 'West',
      products: allProducts,
      status: 'ACTIVE',
      mfaEnabled: true,
      approvalLimitLakhs: 500,
    },
    {
      id: 'USR-DISB-01',
      name: 'Meera Chatterjee',
      email: 'meera.chatterjee@loanfac.in',
      role: 'DISBURSEMENT_EXECUTIVE',
      branch: 'Mumbai West',
      region: 'West',
      products: allProducts,
      status: 'ACTIVE',
      mfaEnabled: true,
      approvalLimitLakhs: 0,
    },
    {
      id: 'USR-FIN-01',
      name: 'Suresh Raghavan',
      email: 'suresh.raghavan@loanfac.in',
      role: 'FINANCE_MANAGER',
      branch: 'Mumbai Regional Office',
      region: 'West',
      products: allProducts,
      status: 'ACTIVE',
      mfaEnabled: true,
      approvalLimitLakhs: 500,
    },
    {
      id: 'USR-ADMIN-01',
      name: 'Arjun Sengupta',
      email: 'arjun.sengupta@loanfac.in',
      role: 'SYSTEM_ADMIN',
      branch: 'Head Office',
      region: 'All',
      products: allProducts,
      status: 'ACTIVE',
      mfaEnabled: true,
      approvalLimitLakhs: 0,
    },
    {
      id: 'USR-AUD-01',
      name: 'Sunita Bansal',
      email: 'sunita.bansal@loanfac.in',
      role: 'AUDITOR',
      branch: 'Head Office',
      region: 'All',
      products: allProducts,
      status: 'ACTIVE',
      mfaEnabled: true,
      approvalLimitLakhs: 0,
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
  branch: string;
  region: string;
  products_json: string;
  status: string;
  mfa_enabled: number;
  approval_limit_lakhs: number;
  dsa_code: string | null;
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
    branch: row.branch,
    region: row.region,
    products: JSON.parse(row.products_json) as LoanProduct[],
    status: row.status as UserAccount['status'],
    mfaEnabled: Boolean(Number(row.mfa_enabled)),
    approvalLimitLakhs: Number(row.approval_limit_lakhs),
    dsaCode: row.dsa_code || undefined,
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

class LoanFacDatabase {
  private driver: SqlDriver;
  private initialized = false;
  private initPromise: Promise<void> | null = null;

  constructor() {
    this.driver = createSqlDriver();
  }

  public getEngineKind(): 'postgres' | 'sqlite' {
    return this.driver.kind;
  }

  public async ensureReady(): Promise<void> {
    if (this.initialized) return;
    if (!this.initPromise) {
      this.initPromise = this.initSchemaAndSeed();
    }
    await this.initPromise;
    this.initialized = true;
  }

  private async initSchemaAndSeed(): Promise<void> {
    const ddlStatements = [
      `CREATE TABLE IF NOT EXISTS policy_rules (
        product TEXT PRIMARY KEY,
        version TEXT NOT NULL,
        effective_date TEXT NOT NULL,
        status TEXT NOT NULL,
        max_foir_pct REAL NOT NULL,
        max_ltv_pct REAL NOT NULL,
        min_cibil_score INTEGER NOT NULL,
        min_business_vintage_months INTEGER NOT NULL,
        require_legal_technical INTEGER NOT NULL,
        deviation_approval_role TEXT NOT NULL,
        base_interest_rate_pct REAL NOT NULL,
        min_age_years INTEGER NOT NULL,
        max_age_at_maturity_salaried INTEGER NOT NULL,
        max_age_at_maturity_self_employed INTEGER NOT NULL,
        max_tenure_months INTEGER NOT NULL,
        max_loan_amount_lakhs REAL NOT NULL,
        allow_partial_disbursement INTEGER NOT NULL,
        max_funding_variance_amount REAL NOT NULL,
        allow_automated_final_approval INTEGER NOT NULL,
        updated_at TEXT NOT NULL
      )`,
      `CREATE TABLE IF NOT EXISTS users (
        id TEXT PRIMARY KEY,
        name TEXT NOT NULL,
        email TEXT NOT NULL UNIQUE,
        role TEXT NOT NULL,
        branch TEXT NOT NULL,
        region TEXT NOT NULL,
        products_json TEXT NOT NULL,
        status TEXT NOT NULL,
        mfa_enabled INTEGER NOT NULL,
        approval_limit_lakhs REAL NOT NULL,
        dsa_code TEXT
      )`,
      `CREATE TABLE IF NOT EXISTS leads (
        id TEXT PRIMARY KEY,
        product TEXT NOT NULL,
        status TEXT NOT NULL,
        created_at TEXT NOT NULL,
        updated_at TEXT NOT NULL,
        payload_json TEXT NOT NULL
      )`,
      `CREATE TABLE IF NOT EXISTS applications (
        id TEXT PRIMARY KEY,
        lead_id TEXT,
        product TEXT NOT NULL,
        status TEXT NOT NULL,
        current_stage INTEGER NOT NULL,
        branch TEXT NOT NULL,
        region TEXT NOT NULL,
        created_at TEXT NOT NULL,
        updated_at TEXT NOT NULL,
        payload_json TEXT NOT NULL
      )`,
      `CREATE TABLE IF NOT EXISTS open_decisions (
        id TEXT PRIMARY KEY,
        status TEXT NOT NULL,
        payload_json TEXT NOT NULL
      )`,
      `CREATE TABLE IF NOT EXISTS audit_events (
        id TEXT PRIMARY KEY,
        timestamp TEXT NOT NULL,
        actor_id TEXT NOT NULL,
        actor_name TEXT NOT NULL,
        actor_role TEXT NOT NULL,
        action TEXT NOT NULL,
        entity_type TEXT NOT NULL,
        entity_id TEXT NOT NULL,
        summary TEXT NOT NULL,
        before_val TEXT,
        after_val TEXT
      )`,
      `CREATE TABLE IF NOT EXISTS app_config (
        key TEXT PRIMARY KEY,
        value_json TEXT NOT NULL,
        updated_at TEXT NOT NULL
      )`,
      `CREATE TABLE IF NOT EXISTS idempotency_keys (
        idempotency_key TEXT PRIMARY KEY,
        application_id TEXT NOT NULL,
        created_at TEXT NOT NULL
      )`,
    ];

    for (const stmt of ddlStatements) {
      await this.driver.exec(stmt);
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

  public async upsertUser(user: UserAccount): Promise<void> {
    await this.driver.run(
      `INSERT INTO users (id, name, email, role, branch, region, products_json, status, mfa_enabled, approval_limit_lakhs, dsa_code)
       VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
       ON CONFLICT(id) DO UPDATE SET
         name = excluded.name,
         email = excluded.email,
         role = excluded.role,
         branch = excluded.branch,
         region = excluded.region,
         products_json = excluded.products_json,
         status = excluded.status,
         mfa_enabled = excluded.mfa_enabled,
         approval_limit_lakhs = excluded.approval_limit_lakhs,
         dsa_code = excluded.dsa_code`,
      [
        user.id,
        user.name,
        user.email,
        user.role,
        user.branch,
        user.region,
        JSON.stringify(user.products),
        user.status,
        user.mfaEnabled ? 1 : 0,
        user.approvalLimitLakhs,
        user.dsaCode ?? null,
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

  // ---------------- APP CONFIG (ADMIN CREDENTIAL) ----------------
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

export const db = new LoanFacDatabase();
