import {
  USER_ROLE_LABELS,
  type DocumentItem,
  type FundingRequirement,
  type FundingSources,
  type LoanApplication,
  type LoanProduct,
  type OccupationType,
  type ProductPolicyRule,
  type UserRole,
} from './types';

export interface AmortizationRow {
  month: number;
  openingBalance: number;
  emi: number;
  principalComponent: number;
  interestComponent: number;
  closingBalance: number;
}

export interface PolicyDeviationItem {
  code: string;
  metric: string;
  actual: string;
  threshold: string;
  severity: 'MODERATE' | 'MAJOR';
  requiredAuthority: string;
}

export interface EligibilityEvaluation {
  eligibleMonthlyIncome: number;
  existingMonthlyObligations: number;
  proposedEmi: number;
  totalMonthlyObligations: number;
  foirPct: number;
  eligiblePropertyValue: number;
  ltvPct: number | null;
  businessVintageMonths: number;
  totalFundingRequirement: number;
  totalFundingSources: number;
  fundingVariance: number;
  applicantAgeAtMaturity: number;
  maxAllowedAgeAtMaturity: number;
  requireLegalTechnical: boolean;
  deviations: PolicyDeviationItem[];
  hasPolicyDeviation: boolean;
  deviationApprovalRole: UserRole;
  deviationApproved: boolean;
  sanctionLockedByDeviation: boolean;
  requiredApprovalRole: UserRole;
  policyApproved: boolean;
  automatedDecisionBlocked: boolean;
}

/**
 * Standard reducing-balance EMI calculation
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

  // Valuation basis for secured products
  const declaredPropVal = app.properties.reduce((s, p) => s + (Number(p.declaredMarketValue) || 0), 0);
  const eligiblePropertyValue =
    app.technicalAssessment.assessedFairMarketValue > 0
      ? app.technicalAssessment.assessedFairMarketValue
      : declaredPropVal;

  const isLtvApplicable = policy.requireLegalTechnical || policy.maxLtvPct > 0;
  const ltvPct = isLtvApplicable
    ? eligiblePropertyValue > 0
      ? Number(((principal / eligiblePropertyValue) * 100).toFixed(2))
      : 100
    : null;

  const { totalRequirement, totalSources, variance } = calculateFundingTotals(
    app.fundingRequirement,
    app.fundingSources
  );

  const primary = app.parties[0];
  const ageNow = primary?.age || 35;
  const businessVintageMonths = Number(primary?.businessVintageMonths || 0);
  const applicantAgeAtMaturity = Number((ageNow + tenure / 12).toFixed(1));
  const maxAllowedAgeAtMaturity =
    primary?.occupation === 'Salaried'
      ? policy.maxAgeAtMaturitySalaried
      : policy.maxAgeAtMaturitySelfEmployed;

  const deviations: PolicyDeviationItem[] = [];
  const devAuthLabel = USER_ROLE_LABELS[policy.deviationApprovalRole];

  if (foirPct > policy.maxFoirPct) {
    const excess = foirPct - policy.maxFoirPct;
    deviations.push({
      code: 'DEV-FOIR',
      metric: 'FOIR Ratio',
      actual: `${foirPct.toFixed(1)}%`,
      threshold: `Max ${policy.maxFoirPct}%`,
      severity: excess > 5 ? 'MAJOR' : 'MODERATE',
      requiredAuthority: devAuthLabel,
    });
  }

  if (isLtvApplicable && ltvPct !== null && policy.maxLtvPct > 0 && ltvPct > policy.maxLtvPct) {
    const excess = ltvPct - policy.maxLtvPct;
    deviations.push({
      code: 'DEV-LTV',
      metric: 'LTV Ratio',
      actual: `${ltvPct.toFixed(1)}%`,
      threshold: `Max ${policy.maxLtvPct}%`,
      severity: excess > 5 ? 'MAJOR' : 'MODERATE',
      requiredAuthority: devAuthLabel,
    });
  }

  if (
    app.creditAssessment.bureauScore !== null &&
    app.creditAssessment.bureauScore < policy.minCibilScore
  ) {
    deviations.push({
      code: 'DEV-CIBIL',
      metric: 'CIBIL / Credit Score',
      actual: `${app.creditAssessment.bureauScore}`,
      threshold: `Min ${policy.minCibilScore}`,
      severity: 'MAJOR',
      requiredAuthority: devAuthLabel,
    });
  }

  if (
    policy.minBusinessVintageMonths > 0 &&
    businessVintageMonths < policy.minBusinessVintageMonths
  ) {
    deviations.push({
      code: 'DEV-VINTAGE',
      metric: 'Business Vintage',
      actual: `${businessVintageMonths} mos`,
      threshold: `Min ${policy.minBusinessVintageMonths} mos`,
      severity: 'MODERATE',
      requiredAuthority: devAuthLabel,
    });
  }

  if (applicantAgeAtMaturity > maxAllowedAgeAtMaturity) {
    deviations.push({
      code: 'DEV-AGE',
      metric: 'Age at Maturity',
      actual: `${applicantAgeAtMaturity} yrs`,
      threshold: `Max ${maxAllowedAgeAtMaturity} yrs`,
      severity: 'MODERATE',
      requiredAuthority: devAuthLabel,
    });
  }

  if (tenure > policy.maxTenureMonths) {
    deviations.push({
      code: 'DEV-TENURE',
      metric: 'Loan Tenure',
      actual: `${tenure} mos`,
      threshold: `Max ${policy.maxTenureMonths} mos`,
      severity: 'MODERATE',
      requiredAuthority: devAuthLabel,
    });
  }

  if (principal / 100000 > policy.maxLoanAmountLakhs) {
    deviations.push({
      code: 'DEV-AMT',
      metric: 'Loan Amount Cap',
      actual: formatINR(principal),
      threshold: `Max ₹${policy.maxLoanAmountLakhs}L`,
      severity: 'MAJOR',
      requiredAuthority: devAuthLabel,
    });
  }

  const hasPolicyDeviation = deviations.length > 0;
  const currentCodes = deviations.map((d) => d.code);
  const existingDevApproval = app.creditAssessment.deviationApproval;
  const deviationApproved = Boolean(
    hasPolicyDeviation &&
      existingDevApproval?.approved &&
      existingDevApproval.approvedByRole === policy.deviationApprovalRole &&
      existingDevApproval.mitigant.trim().length >= 5 &&
      currentCodes.every((code) => existingDevApproval.deviationCodesSnapshot.includes(code))
  );

  const sanctionLockedByDeviation = hasPolicyDeviation && !deviationApproved;

  const loanLakhs = principal / 100000;
  let requiredApprovalRole: UserRole = 'CREDIT_MANAGER';
  if (hasPolicyDeviation) {
    requiredApprovalRole = policy.deviationApprovalRole;
  } else if (loanLakhs > 100) {
    requiredApprovalRole = 'REGIONAL_MANAGER';
  } else if (loanLakhs <= 35) {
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
    businessVintageMonths,
    totalFundingRequirement: totalRequirement,
    totalFundingSources: totalSources,
    fundingVariance: variance,
    applicantAgeAtMaturity,
    maxAllowedAgeAtMaturity,
    requireLegalTechnical: policy.requireLegalTechnical,
    deviations,
    hasPolicyDeviation,
    deviationApprovalRole: policy.deviationApprovalRole,
    deviationApproved,
    sanctionLockedByDeviation,
    requiredApprovalRole,
    policyApproved: policy.status === 'APPROVED',
    automatedDecisionBlocked: policy.status !== 'APPROVED' || !policy.allowAutomatedFinalApproval,
  };
}

/**
 * Application completeness & outstanding fields/documents
 */
export function calculateCompleteness(
  app: LoanApplication,
  policy?: ProductPolicyRule
): {
  scorePct: number;
  missingFields: string[];
  missingMandatoryDocs: string[];
} {
  const missingFields: string[] = [];
  const primary = app.parties[0];
  const requiresProperty = policy ? policy.requireLegalTechnical : app.product === 'LOAN_AGAINST_PROPERTY';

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
  if (requiresProperty && (app.properties.length === 0 || !app.properties[0].address.trim())) {
    missingFields.push('Collateral Property Address & Details');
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

  const totalChecks = (requiresProperty ? 13 : 12) + app.documents.filter((d) => d.mandatory).length;
  const completedChecks = Math.max(0, totalChecks - missingFields.length - missingMandatoryDocs.length);
  const scorePct = totalChecks > 0 ? Math.round((completedChecks / totalChecks) * 100) : 100;

  return { scorePct, missingFields, missingMandatoryDocs };
}

/**
 * Dynamic document checklist by product & applicant occupation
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
  ];

  if (product === 'LOAN_AGAINST_PROPERTY') {
    base.push({
      category: 'PROPERTY',
      docType: 'Existing Title Deed & Chain of Ownership',
      mandatory: true,
      linkedEntity: 'PROPERTY',
      status: 'PENDING',
      versions: [],
      ocrStatus: 'NOT_RUN',
      ocrExtractions: [],
    });
  }

  if (occupation === 'Salaried' || product === 'PERSONAL_LOAN') {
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
        docType: 'GST Registration & Latest 12M Returns / Business Vintage Proof',
        mandatory: true,
        linkedEntity: 'APPLICANT',
        status: 'PENDING',
        versions: [],
        ocrStatus: 'NOT_RUN',
        ocrExtractions: [],
      }
    );
  }

  return base.map((item, idx) => ({
    ...item,
    id: `DOC-${idx + 1}-${Date.now().toString(36)}`,
  }));
}

/**
 * Role-based PII masking helpers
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
