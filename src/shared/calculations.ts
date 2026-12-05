import type {
  DocumentItem,
  FundingRequirement,
  FundingSources,
  LoanApplication,
  LoanProduct,
  OccupationType,
  ProductPolicyRule,
  UserRole,
} from './types';

export interface AmortizationRow {
  month: number;
  openingBalance: number;
  emi: number;
  principalComponent: number;
  interestComponent: number;
  closingBalance: number;
}

export interface EligibilityEvaluation {
  eligibleMonthlyIncome: number;
  existingMonthlyObligations: number;
  proposedEmi: number;
  totalMonthlyObligations: number;
  foirPct: number;
  eligiblePropertyValue: number;
  ltvPct: number;
  totalFundingRequirement: number;
  totalFundingSources: number;
  fundingVariance: number;
  applicantAgeAtMaturity: number;
  maxAllowedAgeAtMaturity: number;
  deviations: {
    code: string;
    metric: string;
    actual: string;
    threshold: string;
    severity: 'MODERATE' | 'MAJOR';
    requiredAuthority: string;
  }[];
  requiredApprovalRole: UserRole;
  policyApproved: boolean;
  automatedDecisionBlocked: boolean;
}

/**
 * Standard reducing-balance EMI calculation (Section 8)
 */
export function calculateEMI(principal: number, annualRatePct: number, tenureMonths: number): number {
  if (principal <= 0 || tenureMonths <= 0) return 0;
  const r = annualRatePct / 12 / 100;
  if (r === 0) return Math.round(principal / tenureMonths);
  const factor = Math.pow(1 + r, tenureMonths);
  return Math.round((principal * r * factor) / (factor - 1));
}

export function generateAmortizationPreview(
  principal: number,
  annualRatePct: number,
  tenureMonths: number,
  maxRows = 12
): AmortizationRow[] {
  const emi = calculateEMI(principal, annualRatePct, tenureMonths);
  const r = annualRatePct / 12 / 100;
  let balance = principal;
  const rows: AmortizationRow[] = [];
  const limit = Math.min(tenureMonths, maxRows);

  for (let month = 1; month <= limit; month++) {
    const interest = Math.round(balance * r);
    const principalPart = Math.min(balance, Math.max(0, emi - interest));
    const closing = Math.max(0, balance - principalPart);
    rows.push({
      month,
      openingBalance: balance,
      emi: principalPart + interest,
      principalComponent: principalPart,
      interestComponent: interest,
      closingBalance: closing,
    });
    balance = closing;
  }
  return rows;
}

export function calculateFundingTotals(req: FundingRequirement, src: FundingSources) {
  const totalRequirement =
    (Number(req.landCost) || 0) +
    (Number(req.purchaseOrConstructionCost) || 0) +
    (Number(req.amenitiesCost) || 0) +
    (Number(req.otherCost) || 0);

  const totalSources =
    (Number(src.loanRequested) || 0) +
    (Number(src.ownContribution) || 0) +
    (Number(src.amountAlreadyPaid) || 0) +
    (Number(src.amountToBePaid) || 0) +
    (Number(src.personalLoanOrOther) || 0);

  return {
    totalRequirement,
    totalSources,
    variance: totalSources - totalRequirement,
  };
}

export function evaluateEligibility(
  app: LoanApplication,
  policy: ProductPolicyRule
): EligibilityEvaluation {
  const eligibleMonthlyIncome = app.parties.reduce((sum, p) => {
    const base = p.assessedMonthlyIncome !== null ? p.assessedMonthlyIncome : p.declaredMonthlyIncome;
    const other = p.assessedOtherIncome !== null ? p.assessedOtherIncome : p.declaredOtherIncome;
    return sum + (Number(base) || 0) + (Number(other) || 0);
  }, 0);

  const existingMonthlyObligations = app.existingLoans.reduce((sum, l) => {
    if (!l.includeInFoir) return sum;
    const emi = l.assessedEmi !== null ? l.assessedEmi : l.declaredEmi;
    return sum + (Number(emi) || 0);
  }, 0);

  const principal = app.creditAssessment.recommendedLoanAmount || app.requestedAmount;
  const rate = app.creditAssessment.proposedInterestRatePct || policy.baseInterestRatePct;
  const tenure = app.creditAssessment.proposedTenureMonths || app.requestedTenureMonths;
  const proposedEmi = calculateEMI(principal, rate, tenure);

  const totalMonthlyObligations = existingMonthlyObligations + proposedEmi;
  const foirPct =
    eligibleMonthlyIncome > 0
      ? Number(((totalMonthlyObligations / eligibleMonthlyIncome) * 100).toFixed(2))
      : 100;

  // Valuation basis: use Technical Assessed Fair Market Value if available, otherwise declared market value
  const declaredPropVal = app.properties.reduce((s, p) => s + (Number(p.declaredMarketValue) || 0), 0);
  const eligiblePropertyValue =
    app.technicalAssessment.assessedFairMarketValue > 0
      ? app.technicalAssessment.assessedFairMarketValue
      : declaredPropVal;

  const ltvPct =
    eligiblePropertyValue > 0
      ? Number(((principal / eligiblePropertyValue) * 100).toFixed(2))
      : 100;

  const { totalRequirement, totalSources, variance } = calculateFundingTotals(
    app.fundingRequirement,
    app.fundingSources
  );

  const primary = app.parties[0];
  const ageNow = primary?.age || 35;
  const applicantAgeAtMaturity = Number((ageNow + tenure / 12).toFixed(1));
  const maxAllowedAgeAtMaturity =
    primary?.occupation === 'Salaried'
      ? policy.maxAgeAtMaturitySalaried
      : policy.maxAgeAtMaturitySelfEmployed;

  const deviations: EligibilityEvaluation['deviations'] = [];

  if (foirPct > policy.maxFoirPct) {
    const excess = foirPct - policy.maxFoirPct;
    deviations.push({
      code: 'DEV-FOIR',
      metric: 'FOIR Ratio',
      actual: `${foirPct.toFixed(1)}%`,
      threshold: `Max ${policy.maxFoirPct}%`,
      severity: excess > 5 ? 'MAJOR' : 'MODERATE',
      requiredAuthority: excess > 5 ? 'Regional Manager' : 'Credit Manager',
    });
  }

  if (ltvPct > policy.maxLtvPct) {
    const excess = ltvPct - policy.maxLtvPct;
    deviations.push({
      code: 'DEV-LTV',
      metric: 'LTV Ratio',
      actual: `${ltvPct.toFixed(1)}%`,
      threshold: `Max ${policy.maxLtvPct}%`,
      severity: excess > 5 ? 'MAJOR' : 'MODERATE',
      requiredAuthority: 'Regional Manager',
    });
  }

  if (
    app.creditAssessment.bureauScore !== null &&
    app.creditAssessment.bureauScore < policy.minBureauScore
  ) {
    deviations.push({
      code: 'DEV-BUREAU',
      metric: 'Credit Bureau Score',
      actual: `${app.creditAssessment.bureauScore}`,
      threshold: `Min ${policy.minBureauScore}`,
      severity: 'MAJOR',
      requiredAuthority: 'Regional Manager',
    });
  }

  if (applicantAgeAtMaturity > maxAllowedAgeAtMaturity) {
    deviations.push({
      code: 'DEV-AGE',
      metric: 'Age at Maturity',
      actual: `${applicantAgeAtMaturity} yrs`,
      threshold: `Max ${maxAllowedAgeAtMaturity} yrs`,
      severity: 'MODERATE',
      requiredAuthority: 'Regional Manager',
    });
  }

  if (tenure > policy.maxTenureMonths) {
    deviations.push({
      code: 'DEV-TENURE',
      metric: 'Loan Tenure',
      actual: `${tenure} mos`,
      threshold: `Max ${policy.maxTenureMonths} mos`,
      severity: 'MODERATE',
      requiredAuthority: 'Regional Manager',
    });
  }

  if (principal / 100000 > policy.maxLoanAmountLakhs) {
    deviations.push({
      code: 'DEV-AMT',
      metric: 'Loan Amount Cap',
      actual: formatINR(principal),
      threshold: `Max ₹${policy.maxLoanAmountLakhs}L`,
      severity: 'MAJOR',
      requiredAuthority: 'Regional Manager',
    });
  }

  if (Math.abs(variance) > policy.maxFundingVarianceAmount && totalRequirement > 0) {
    deviations.push({
      code: 'DEV-FUND',
      metric: 'Funding Reconciliation',
      actual: `Variance ${formatINR(variance)}`,
      threshold: `Within ±${formatINR(policy.maxFundingVarianceAmount)}`,
      severity: 'MODERATE',
      requiredAuthority: 'Credit Manager',
    });
  }

  const hasMajor = deviations.some((d) => d.severity === 'MAJOR');
  const loanLakhs = principal / 100000;
  let requiredApprovalRole: UserRole = 'CREDIT_MANAGER';
  if (hasMajor || loanLakhs > 100) {
    requiredApprovalRole = 'REGIONAL_MANAGER';
  } else if (loanLakhs <= 35 && deviations.length === 0) {
    requiredApprovalRole = 'BRANCH_MANAGER';
  }

  return {
    eligibleMonthlyIncome,
    existingMonthlyObligations,
    proposedEmi,
    totalMonthlyObligations,
    foirPct,
    eligiblePropertyValue,
    ltvPct,
    totalFundingRequirement: totalRequirement,
    totalFundingSources: totalSources,
    fundingVariance: variance,
    applicantAgeAtMaturity,
    maxAllowedAgeAtMaturity,
    deviations,
    requiredApprovalRole,
    policyApproved: policy.status === 'APPROVED',
    automatedDecisionBlocked: policy.status !== 'APPROVED' || !policy.allowAutomatedFinalApproval,
  };
}

/**
 * FR-APP-008: Application completeness & outstanding fields/documents
 */
export function calculateCompleteness(app: LoanApplication): {
  scorePct: number;
  missingFields: string[];
  missingMandatoryDocs: string[];
} {
  const missingFields: string[] = [];
  const primary = app.parties[0];

  if (!primary) {
    missingFields.push('Primary Applicant Identity');
  } else {
    if (!primary.fullName.trim()) missingFields.push('Applicant Full Name');
    if (!primary.dob) missingFields.push('Applicant Date of Birth');
    if (!primary.pan.trim()) missingFields.push('Applicant PAN');
    if (!primary.mobile.trim()) missingFields.push('Applicant Mobile');
    if (!primary.currentAddress.line1.trim() || !primary.currentAddress.pin.trim()) {
      missingFields.push('Current Address & PIN');
    }
    if (!primary.employerName.trim()) missingFields.push('Employer / Business Name');
    if (!primary.declaredMonthlyIncome || primary.declaredMonthlyIncome <= 0) {
      missingFields.push('Monthly Income');
    }
  }

  if (!app.requestedAmount || app.requestedAmount <= 0) missingFields.push('Requested Loan Amount');
  if (!app.requestedTenureMonths || app.requestedTenureMonths <= 0) missingFields.push('Requested Tenure');
  if (app.bankAccounts.length === 0) missingFields.push('At Least One Bank Account');
  if (app.properties.length === 0 || !app.properties[0].address.trim()) {
    missingFields.push('Property Address & Details');
  }
  if (app.references.filter((r) => r.name.trim() && r.mobile.trim()).length < 2) {
    missingFields.push('Two Unrelated References');
  }
  if (!app.consent.informationDeclarationAccepted || !app.consent.bureauConsentAccepted) {
    missingFields.push('Signed Information & Bureau Consent');
  }

  const missingMandatoryDocs = app.documents
    .filter((d) => d.mandatory && d.versions.length === 0)
    .map((d) => d.docType);

  const totalChecks = 13 + app.documents.filter((d) => d.mandatory).length;
  const completedChecks = Math.max(0, totalChecks - missingFields.length - missingMandatoryDocs.length);
  const scorePct = totalChecks > 0 ? Math.round((completedChecks / totalChecks) * 100) : 100;

  return { scorePct, missingFields, missingMandatoryDocs };
}

/**
 * FR-DOC-001: Dynamic document checklist by product & applicant occupation
 */
export function generateDynamicChecklist(
  product: LoanProduct,
  occupation: OccupationType
): DocumentItem[] {
  const base: Omit<DocumentItem, 'id'>[] = [
    {
      category: 'KYC',
      docType: 'PAN Card (Applicant)',
      mandatory: true,
      linkedEntity: 'APPLICANT',
      status: 'PENDING',
      versions: [],
      ocrStatus: 'NOT_RUN',
      ocrExtractions: [],
    },
    {
      category: 'KYC',
      docType: 'Address Proof (Aadhaar / Passport / Voter ID)',
      mandatory: true,
      linkedEntity: 'APPLICANT',
      status: 'PENDING',
      versions: [],
      ocrStatus: 'NOT_RUN',
      ocrExtractions: [],
    },
    {
      category: 'BANKING',
      docType: 'Last 6 Months Primary Bank Statement',
      mandatory: true,
      linkedEntity: 'APPLICATION',
      status: 'PENDING',
      versions: [],
      ocrStatus: 'NOT_RUN',
      ocrExtractions: [],
    },
    {
      category: 'PROPERTY',
      docType:
        product === 'LOAN_AGAINST_PROPERTY'
          ? 'Existing Title Deed & Chain of Ownership'
          : 'Sale Agreement / Allotment Letter & Title Chain',
      mandatory: true,
      linkedEntity: 'PROPERTY',
      status: 'PENDING',
      versions: [],
      ocrStatus: 'NOT_RUN',
      ocrExtractions: [],
    },
  ];

  if (occupation === 'Salaried') {
    base.push(
      {
        category: 'INCOME_SALARIED',
        docType: 'Last 3 Months Salary Slips',
        mandatory: true,
        linkedEntity: 'APPLICANT',
        status: 'PENDING',
        versions: [],
        ocrStatus: 'NOT_RUN',
        ocrExtractions: [],
      },
      {
        category: 'INCOME_SALARIED',
        docType: 'Form 16 (Latest 2 Assessment Years)',
        mandatory: true,
        linkedEntity: 'APPLICANT',
        status: 'PENDING',
        versions: [],
        ocrStatus: 'NOT_RUN',
        ocrExtractions: [],
      }
    );
  } else {
    base.push(
      {
        category: 'INCOME_SELF_EMPLOYED',
        docType: 'Audited ITR, P&L & Balance Sheet (Last 3 Years)',
        mandatory: true,
        linkedEntity: 'APPLICANT',
        status: 'PENDING',
        versions: [],
        ocrStatus: 'NOT_RUN',
        ocrExtractions: [],
      },
      {
        category: 'INCOME_SELF_EMPLOYED',
        docType: 'GST Registration & Latest 12M Returns / Shop Act',
        mandatory: true,
        linkedEntity: 'APPLICANT',
        status: 'PENDING',
        versions: [],
        ocrStatus: 'NOT_RUN',
        ocrExtractions: [],
      }
    );
  }

  if (product === 'COMMERCIAL_PROPERTY') {
    base.push({
      category: 'PROPERTY',
      docType: 'Commercial Zoning Approval & Municipal Sanction Plan',
      mandatory: true,
      linkedEntity: 'PROPERTY',
      status: 'PENDING',
      versions: [],
      ocrStatus: 'NOT_RUN',
      ocrExtractions: [],
    });
  }

  return base.map((item, idx) => ({
    ...item,
    id: `DOC-${idx + 1}-${Date.now().toString(36)}`,
  }));
}

/**
 * Role-based PII masking helpers (Section 14)
 */
export function canViewUnmaskedPII(role: UserRole): boolean {
  return (
    role === 'OPERATIONS_EXECUTIVE' ||
    role === 'OPERATIONS_MANAGER' ||
    role === 'CREDIT_MANAGER' ||
    role === 'DISBURSEMENT_EXECUTIVE' ||
    role === 'FINANCE_MANAGER'
  );
}

export function maskPAN(pan: string, role: UserRole): string {
  if (!pan) return '—';
  if (canViewUnmaskedPII(role)) return pan;
  if (pan.length < 5) return 'XXXXX';
  return `${pan.slice(0, 2)}XXXXX${pan.slice(-3)}`;
}

export function maskAadhaar(aadhaar: string): string {
  // Always mask first 8 digits per Aadhaar regulatory restrictions (Section 14)
  if (!aadhaar) return '—';
  const digits = aadhaar.replace(/\D/g, '');
  if (digits.length < 4) return 'XXXX-XXXX-XXXX';
  return `XXXX-XXXX-${digits.slice(-4)}`;
}

export function maskAccountNumber(acc: string, role: UserRole): string {
  if (!acc) return '—';
  if (role === 'DISBURSEMENT_EXECUTIVE' || role === 'FINANCE_MANAGER' || role === 'OPERATIONS_MANAGER') {
    return acc;
  }
  const clean = acc.replace(/\s+/g, '');
  if (clean.length <= 4) return 'XXXX';
  return `${'X'.repeat(Math.max(4, clean.length - 4))}${clean.slice(-4)}`;
}

export function formatINR(amount: number | null | undefined): string {
  if (amount === null || amount === undefined || Number.isNaN(amount)) return '₹0';
  const sign = amount < 0 ? '-' : '';
  const abs = Math.abs(Math.round(amount));
  return `${sign}₹${abs.toLocaleString('en-IN')}`;
}

export function formatLakhsOrCrores(amount: number): string {
  if (amount >= 10000000) {
    return `₹${(amount / 10000000).toFixed(2)} Cr`;
  }
  if (amount >= 100000) {
    return `₹${(amount / 100000).toFixed(2)} L`;
  }
  return formatINR(amount);
}

export function getSlaStatus(slaDueAt: string): {
  label: string;
  state: 'ON_TRACK' | 'APPROACHING' | 'BREACHED';
  hoursRemaining: number;
} {
  const diffMs = new Date(slaDueAt).getTime() - Date.now();
  const hours = Math.round(diffMs / (1000 * 60 * 60));
  if (hours < 0) {
    return { label: `Breached (${Math.abs(hours)}h overdue)`, state: 'BREACHED', hoursRemaining: hours };
  }
  if (hours <= 8) {
    return { label: `Due in ${hours}h`, state: 'APPROACHING', hoursRemaining: hours };
  }
  return { label: `On Track (${hours}h left)`, state: 'ON_TRACK', hoursRemaining: hours };
}
