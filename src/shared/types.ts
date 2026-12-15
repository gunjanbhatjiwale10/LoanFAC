export type LoanProduct =
  | 'LOAN_AGAINST_PROPERTY'
  | 'BUSINESS_LOAN'
  | 'PERSONAL_LOAN';

export const ALL_LOAN_PRODUCTS: LoanProduct[] = [
  'LOAN_AGAINST_PROPERTY',
  'BUSINESS_LOAN',
  'PERSONAL_LOAN',
];

export const LOAN_PRODUCT_LABELS: Record<LoanProduct, string> = {
  LOAN_AGAINST_PROPERTY: 'Loan Against Property (LAP)',
  BUSINESS_LOAN: 'Business Loan',
  PERSONAL_LOAN: 'Personal Loan',
};

export type UserRole =
  | 'SALES_EXECUTIVE'
  | 'DSA_CONNECTOR'
  | 'BRANCH_MANAGER'
  | 'OPERATIONS_EXECUTIVE'
  | 'OPERATIONS_MANAGER'
  | 'CREDIT_MANAGER'
  | 'LEGAL_EXECUTIVE'
  | 'TECHNICAL_EXECUTIVE'
  | 'REGIONAL_MANAGER'
  | 'DISBURSEMENT_EXECUTIVE'
  | 'FINANCE_MANAGER'
  | 'SYSTEM_ADMIN'
  | 'AUDITOR';

export const USER_ROLE_LABELS: Record<UserRole, string> = {
  SALES_EXECUTIVE: 'Sales Executive',
  DSA_CONNECTOR: 'DSA / Connector',
  BRANCH_MANAGER: 'Branch Manager',
  OPERATIONS_EXECUTIVE: 'Operations Executive',
  OPERATIONS_MANAGER: 'Operations Manager',
  CREDIT_MANAGER: 'Credit Manager',
  LEGAL_EXECUTIVE: 'Legal Executive',
  TECHNICAL_EXECUTIVE: 'Technical Executive',
  REGIONAL_MANAGER: 'Regional Manager',
  DISBURSEMENT_EXECUTIVE: 'Disbursement Executive',
  FINANCE_MANAGER: 'Finance Manager',
  SYSTEM_ADMIN: 'System Administrator',
  AUDITOR: 'Auditor',
};

export const DEVIATION_APPROVER_ROLES: UserRole[] = [
  'BRANCH_MANAGER',
  'CREDIT_MANAGER',
  'REGIONAL_MANAGER',
  'FINANCE_MANAGER',
];

export type ApplicationStatus =
  | 'DRAFT'
  | 'SUBMITTED'
  | 'PENDING_KYC'
  | 'PENDING_DOCUMENTS'
  | 'OPERATIONS_REVIEW'
  | 'PENDING_CREDIT'
  | 'CREDIT_ASSESSMENT'
  | 'PENDING_LEGAL'
  | 'PENDING_TECHNICAL'
  | 'REFERRED_REWORK'
  | 'APPROVED'
  | 'CONDITIONAL_APPROVAL'
  | 'REJECTED'
  | 'SANCTIONED'
  | 'PENDING_DOCUMENTATION'
  | 'PENDING_DISBURSEMENT'
  | 'PARTIALLY_DISBURSED'
  | 'DISBURSED'
  | 'CANCELLED';

export const APPLICATION_STATUS_LABELS: Record<ApplicationStatus, string> = {
  DRAFT: 'Draft',
  SUBMITTED: 'Submitted',
  PENDING_KYC: 'Pending KYC',
  PENDING_DOCUMENTS: 'Pending Documents',
  OPERATIONS_REVIEW: 'Operations Review',
  PENDING_CREDIT: 'Pending Credit',
  CREDIT_ASSESSMENT: 'Credit Assessment',
  PENDING_LEGAL: 'Pending Legal',
  PENDING_TECHNICAL: 'Pending Technical',
  REFERRED_REWORK: 'Referred / Rework',
  APPROVED: 'Approved',
  CONDITIONAL_APPROVAL: 'Conditional Approval',
  REJECTED: 'Rejected',
  SANCTIONED: 'Sanctioned',
  PENDING_DOCUMENTATION: 'Pending Documentation',
  PENDING_DISBURSEMENT: 'Pending Disbursement',
  PARTIALLY_DISBURSED: 'Partially Disbursed',
  DISBURSED: 'Disbursed',
  CANCELLED: 'Cancelled / Withdrawn',
};

export type WorkflowStageId =
  | 1 | 2 | 3 | 4 | 5 | 6 | 7 | 8 | 9 | 10 | 11 | 12;

export const WORKFLOW_STAGES: {
  id: WorkflowStageId;
  name: string;
  owner: string;
  parallelGroup?: string;
  isLegalTechnical?: boolean;
}[] = [
  { id: 1, name: 'Lead Creation', owner: 'Sales' },
  { id: 2, name: 'Application Initiation', owner: 'Sales' },
  { id: 3, name: 'Application Submission', owner: 'Sales' },
  { id: 4, name: 'KYC & Document Verification', owner: 'Operations / KYC' },
  { id: 5, name: 'Financial Assessment', owner: 'Operations / Credit' },
  { id: 6, name: 'Credit Assessment', owner: 'Credit' },
  { id: 7, name: 'Legal Assessment', owner: 'Legal', parallelGroup: 'Property Clearance', isLegalTechnical: true },
  { id: 8, name: 'Technical Assessment', owner: 'Technical', parallelGroup: 'Property Clearance', isLegalTechnical: true },
  { id: 9, name: 'Credit Decision', owner: 'Authorised Approver' },
  { id: 10, name: 'Sanction', owner: 'Credit / Operations' },
  { id: 11, name: 'Documentation', owner: 'Operations / Legal' },
  { id: 12, name: 'Disbursement', owner: 'Disbursement / Finance' },
];

export type SourcingChannel = 'DSA' | 'DST' | 'Direct' | 'Connector' | 'Others';

export type OccupationType = 'Salaried' | 'Self-Employed Professional' | 'Self-Employed Business';

export type LoanUsage =
  | 'Purchase'
  | 'Construction'
  | 'Improvement'
  | 'Business Expansion'
  | 'Working Capital'
  | 'Personal / Consumer'
  | 'Others';

export type TransactionType =
  | 'Resale'
  | 'Refinance'
  | 'Direct from Builder / Authority'
  | 'Balance Transfer'
  | 'Unsecured Fresh Facility';

export type UserAccountStatus = 'ACTIVE' | 'INACTIVE' | 'SUSPENDED' | 'LOCKED' | 'ARCHIVED';

export type EmploymentStatus = 'ACTIVE_EMPLOYEE' | 'CONTRACTOR' | 'EXTERNAL_DSA';

export interface UserAccount {
  id: string;
  name: string;
  email: string;
  role: UserRole;
  employeeId?: string;
  phone?: string;
  employmentStatus?: EmploymentStatus;
  location?: string;
  businessUnit?: string;
  reportingManager?: string;
  branch: string;
  region: string;
  products: LoanProduct[];
  status: UserAccountStatus;
  mfaEnabled: boolean;
  mfaEnrolled?: boolean;
  mustChangePassword?: boolean;
  lastLoginAt?: string;
  failedLoginCount?: number;
  lockedUntil?: string;
  isSynthetic?: boolean;
  createdAt?: string;
  updatedAt?: string;
  approvalLimitLakhs: number;
  dsaCode?: string;
}

export interface SecuritySettings {
  minPasswordLength: number;
  requireUppercase: boolean;
  requireNumber: boolean;
  requireSpecialChar: boolean;
  rejectCommonPasswords: boolean;
  mfaPolicy: 'OPTIONAL' | 'PRIVILEGED_ROLES' | 'ALL_USERS';
  maxFailedLoginAttempts: number;
  lockoutDurationMinutes: number;
  sessionDurationMinutes: number;
  passwordResetExpiryMinutes: number;
  allowTestRoleSimulation: boolean;
  updatedAt?: string;
  updatedBy?: string;
}

export interface BootstrapStatus {
  bootstrapped: boolean;
  bootstrapSecretRequired: boolean;
  bootstrapSecretConfigured: boolean;
  bootstrapConfigError?: string;
  totpEncryptionKeyConfigured: boolean;
  releaseBuild: boolean;
  dbEngine: 'postgres' | 'sqlite';
  environmentMode: 'LOCAL_ZERO_COST_DEV';
  securitySettings: SecuritySettings;
}

export type AuthEventType =
  | 'BOOTSTRAP_COMPLETED'
  | 'BOOTSTRAP_REJECTED'
  | 'LOGIN_SUCCESS'
  | 'LOGIN_FAILED'
  | 'LOGIN_BLOCKED'
  | 'ACCOUNT_LOCKED'
  | 'ACCOUNT_UNLOCKED'
  | 'LOGOUT'
  | 'SESSION_REVOKED'
  | 'MFA_ENROLLED'
  | 'MFA_VERIFIED'
  | 'MFA_FAILED'
  | 'MFA_REPLAY_BLOCKED'
  | 'MFA_DECRYPT_FAILED'
  | 'MFA_DISABLED'
  | 'PASSWORD_CHANGED'
  | 'PASSWORD_RESET_INITIATED'
  | 'PASSWORD_RESET_COMPLETED'
  | 'REAUTH_SUCCESS'
  | 'REAUTH_FAILED'
  | 'ROLE_SIMULATION_SWITCH'
  | 'SECURITY_SETTINGS_UPDATED'
  | 'ADMIN_RECOVERY';

export interface AuthenticationEvent {
  id: string;
  timestamp: string;
  eventType: AuthEventType;
  outcome: 'SUCCESS' | 'FAILURE' | 'BLOCKED';
  actorId: string;
  actorName: string;
  actorRole: string;
  targetUserId?: string;
  targetIdentifier?: string;
  correlationId: string;
  sourceIp?: string;
  summary: string;
}

export interface ReleaseGateItem {
  id: string;
  name: string;
  scope: 'LOCAL_UAT_BASELINE' | 'PRODUCTION_READINESS';
  exitCriteria: string;
  status: 'NOT_STARTED' | 'IN_PROGRESS' | 'PASSED' | 'DEFERRED_PRE_PROD';
  verifiedBy?: string;
  verifiedAt?: string;
  notes?: string;
}

export interface ZeroCostToolItem {
  layer: string;
  toolName: string;
  licenseType: string;
  deploymentMode: 'LOCAL_OPEN_SOURCE' | 'FREE_TIER_NO_CARD' | 'APPROVED_EXCEPTION';
  monthlyCostInr: number;
  controlRule: string;
}

export interface Lead {
  id: string;
  customerName: string;
  mobile: string;
  email: string;
  pan?: string;
  product: LoanProduct;
  requestedAmount: number;
  city: string;
  branch: string;
  region: string;
  sourcingChannel: SourcingChannel;
  sourcingPartnerName: string;
  sourcingPartnerCode: string;
  assignedUserId: string;
  assignedUserName: string;
  status: 'NEW' | 'CONTACTED' | 'QUALIFIED' | 'CONVERTED' | 'DROPPED';
  duplicateFlag: boolean;
  duplicateMatchIds: string[];
  linkedApplicationId?: string;
  createdAt: string;
  updatedAt: string;
  ownershipHistory: {
    fromUser: string;
    toUser: string;
    reason: string;
    changedBy: string;
    changedAt: string;
  }[];
}

export interface AddressRecord {
  line1: string;
  landmark: string;
  city: string;
  state: string;
  pin: string;
  phone?: string;
  occupancyType?: 'Owned' | 'Rented' | 'Parental' | 'Company Provided';
  residenceDurationYears?: number;
}

export interface PartyRecord {
  id: string;
  partyType: 'APPLICANT' | 'CO_APPLICANT';
  relationshipToApplicant?: string;
  fullName: string;
  fatherOrSpouseName: string;
  motherName: string;
  dob: string;
  age: number;
  gender: 'Male' | 'Female' | 'Other';
  maritalStatus: 'Single' | 'Married' | 'Widowed' | 'Divorced';
  nationality: string;
  category: 'General' | 'SC' | 'ST' | 'OBC' | 'Other';
  dependants: number;
  currentAddress: AddressRecord;
  permanentAddress: AddressRecord;
  communicationAddressRef: 'CURRENT' | 'PERMANENT' | 'EMPLOYER';
  phoneStd: string;
  mobile: string;
  email: string;
  contactVerified: boolean;
  pan: string;
  passportNo: string;
  voterId: string;
  drivingLicence: string;
  aadhaar: string;
  nregaCard: string;
  ckycNumber: string;
  tin: string;
  tan: string;
  cin: string;
  occupation: OccupationType;
  businessVintageMonths: number;
  qualification: string;
  designation: string;
  retirementAge: number;
  employeeNumber: string;
  employerName: string;
  employerAddress: string;
  employerLandmark: string;
  employerState: string;
  employerPin: string;
  employerPhone: string;
  organisationType: string;
  industry: string;
  declaredMonthlyIncome: number;
  declaredOtherIncome: number;
  otherIncomeSource: string;
  assessedMonthlyIncome: number | null;
  assessedOtherIncome: number | null;
  assessmentRemarks?: string;
}

export interface ExistingLoanLiability {
  id: string;
  loanType: string;
  institution: string;
  loanAmount: number;
  tenureMonths: number;
  emisPaid: number;
  declaredEmi: number;
  assessedEmi: number | null;
  includeInFoir: boolean;
}

export interface BankAccountRecord {
  id: string;
  accountType: 'Savings' | 'Current' | 'Overdraft' | 'Cash Credit';
  bankName: string;
  accountHolder: string;
  accountNumber: string;
  bankingSince: string;
  statementVerified: boolean;
}

export interface PropertyRecord {
  id: string;
  address: string;
  dwellingUnit: string;
  streetCity: string;
  state: string;
  pin: string;
  purchaseStatus: 'Ready to Move' | 'Under Construction' | 'Resale' | 'Self-Owned (LAP)';
  constructionStagePct: number;
  completionEstimate: string;
  landAreaSqFt: number;
  builtUpAreaSqFt: number;
  titleOwnership: 'Freehold' | 'Leasehold' | 'Co-op Society' | 'Joint Ownership';
  propertyType: 'Residential Flat' | 'Independent House' | 'Commercial Office' | 'Commercial Shop' | 'Industrial / Mixed';
  propertyUse: 'Self Occupied' | 'Rented' | 'Commercial Business' | 'Vacant';
  propertyAgeYears: number;
  declaredMarketValue: number;
}

export interface FundingRequirement {
  landCost: number;
  purchaseOrConstructionCost: number;
  amenitiesCost: number;
  otherCost: number;
}

export interface FundingSources {
  loanRequested: number;
  ownContribution: number;
  amountAlreadyPaid: number;
  amountToBePaid: number;
  personalLoanOrOther: number;
}

export interface ReferenceRecord {
  name: string;
  relationship: string;
  pin: string;
  state: string;
  telephone: string;
  mobile: string;
}

export interface AcknowledgementRecord {
  applicantPhotoCaptured: boolean;
  applicantSignatureCaptured: boolean;
  processingFeeAmount: number;
  chequeOrRefNumber: string;
  feeDate: string;
  feeBank: string;
}

export interface ConsentRecord {
  version: string;
  informationDeclarationAccepted: boolean;
  bureauConsentAccepted: boolean;
  kycConsentAccepted: boolean;
  acceptedAt?: string;
  acceptedBy?: string;
  channel: 'WEB_LOS' | 'ANDROID_SALES';
}

export interface DocumentVersion {
  version: number;
  fileName: string;
  mimeType: string;
  fileSizeBytes: number;
  uploadedBy: string;
  uploadedAt: string;
  malwareScanStatus: 'CLEAN' | 'QUARANTINED' | 'PENDING';
  sha256Preview: string;
}

export interface OcrFieldExtraction {
  fieldKey: string;
  label: string;
  ocrValue: string;
  applicationValue: string;
  confidence: number;
  mismatch: boolean;
  resolved: boolean;
  resolutionChoice?: 'KEEP_APP' | 'ACCEPT_OCR';
  resolvedBy?: string;
  resolvedAt?: string;
}

export interface DocumentItem {
  id: string;
  category: 'KYC' | 'INCOME_SALARIED' | 'INCOME_SELF_EMPLOYED' | 'BANKING' | 'PROPERTY' | 'OTHER';
  docType: string;
  mandatory: boolean;
  linkedEntity: 'APPLICANT' | 'CO_APPLICANT' | 'APPLICATION' | 'PROPERTY';
  status: 'PENDING' | 'UPLOADED' | 'VERIFIED' | 'DEFICIENT' | 'REJECTED';
  verifierName?: string;
  verifiedAt?: string;
  remarks?: string;
  versions: DocumentVersion[];
  ocrStatus: 'NOT_RUN' | 'EXTRACTED' | 'MISMATCH_FLAGGED' | 'REVIEWED';
  ocrExtractions: OcrFieldExtraction[];
}

export type MockIntegrationTestMode =
  | 'SUCCESS'
  | 'TIMEOUT'
  | 'INVALID_RESPONSE'
  | 'PROVIDER_UNAVAILABLE';

export interface ExternalCheckRecord {
  id: string;
  providerCategory: 'PAN_VERIFICATION' | 'CKYC' | 'CREDIT_BUREAU' | 'BANK_ANALYSIS' | 'GST_MCA' | 'OCR_ENGINE';
  providerLabel: string;
  environment?: 'SANDBOX_MOCK';
  simulated?: boolean;
  correlationId?: string;
  idempotencyKey: string;
  consentVersion: string;
  requestRef: string;
  status: 'SUCCESS' | 'FAILED' | 'TIMEOUT' | 'INVALID_RESPONSE' | 'PROVIDER_UNAVAILABLE' | 'PENDING';
  summary: string;
  scoreOrOutcome?: string;
  triggeredBy: string;
  timestamp: string;
  retryCount: number;
}

export interface LegalAssessment {
  assignedUserId: string;
  assignedUserName: string;
  slaDueAt: string;
  status: 'PENDING' | 'IN_PROGRESS' | 'CLEARED' | 'DEFICIENT' | 'REJECTED' | 'BYPASSED';
  titleSearchClear: boolean;
  encumbranceChecked: boolean;
  chainOfTitleYears: number;
  opinionSummary: string;
  deficiencies: string;
  clearedBy?: string;
  clearedAt?: string;
}

export interface TechnicalAssessment {
  assignedUserId: string;
  assignedUserName: string;
  slaDueAt: string;
  status: 'PENDING' | 'IN_PROGRESS' | 'CLEARED' | 'DEFICIENT' | 'REJECTED' | 'BYPASSED';
  inspectionDate: string;
  sitePhotographsCount: number;
  assessedFairMarketValue: number;
  distressSaleValue: number;
  constructionProgressPct: number;
  valuationRemarks: string;
  deficiencies: string;
  clearedBy?: string;
  clearedAt?: string;
}

export interface PolicyDeviationApproval {
  approved: boolean;
  mitigant: string;
  approvedByUserId: string;
  approvedByName: string;
  approvedByRole: UserRole;
  approvedAt: string;
  policyVersion: string;
  deviationCodesSnapshot: string[];
}

export interface CreditAssessmentRecord {
  bureauScore: number | null;
  bureauRemarks: string;
  proposedInterestRatePct: number;
  proposedTenureMonths: number;
  recommendedLoanAmount: number;
  assessedMonthlyObligations: number;
  assessedEligibleIncome: number;
  creditManagerId?: string;
  creditManagerName?: string;
  recommendation?: 'RECOMMEND_APPROVE' | 'RECOMMEND_CONDITIONAL' | 'REFER_DEVIATION' | 'RECOMMEND_REJECT';
  recommendationNotes: string;
  deviationApproval?: PolicyDeviationApproval;
  decision?: 'APPROVED' | 'CONDITIONAL_APPROVAL' | 'REFERRED' | 'REJECTED';
  decisionByUserId?: string;
  decisionByUserName?: string;
  decisionByRole?: UserRole;
  decisionAt?: string;
  decisionReason: string;
  policyVersionUsed: string;
}

export interface ConditionItem {
  id: string;
  type: 'PRECEDENT' | 'SUBSEQUENT';
  description: string;
  ownerRole: UserRole;
  status: 'OPEN' | 'COMPLETED' | 'WAIVED';
  completedBy?: string;
  completedAt?: string;
}

export interface SanctionRecord {
  sanctionNumber: string;
  templateVersion: string;
  sanctionedAmount: number;
  interestRatePct: number;
  tenureMonths: number;
  emiAmount: number;
  processingFeePct: number;
  validityDays: number;
  issuedBy: string;
  issuedAt: string;
  conditions: ConditionItem[];
}

export interface DisbursementTranche {
  id: string;
  trancheNumber: number;
  amount: number;
  beneficiaryName: string;
  beneficiaryBank: string;
  beneficiaryAccountNumber: string;
  ifscCode: string;
  paymentMode: 'NEFT' | 'RTGS' | 'DD';
  paymentReference: string;
  disbursementDate: string;
  status: 'PENDING_FINANCE_APPROVAL' | 'DISBURSED' | 'REJECTED';
  createdByUserId: string;
  createdByName: string;
  approvedByUserId?: string;
  approvedByName?: string;
  approvedAt?: string;
  remarks?: string;
}

export interface ApplicationVersionSnapshot {
  version: number;
  savedAt: string;
  savedBy: string;
  reason: string;
  loanAmount: number;
  tenureMonths: number;
  applicantName: string;
}

export interface WorkflowTransitionRecord {
  id: string;
  fromStatus: ApplicationStatus;
  toStatus: ApplicationStatus;
  stageId: WorkflowStageId;
  actorName: string;
  actorRole: UserRole;
  action: string;
  reason: string;
  timestamp: string;
}

export interface LoanApplication {
  id: string;
  leadId?: string;
  product: LoanProduct;
  status: ApplicationStatus;
  currentStage: WorkflowStageId;
  branch: string;
  region: string;
  sourcingChannel: SourcingChannel;
  sourcingPartnerName: string;
  sourcingPartnerCode: string;
  createdByUserId: string;
  createdByName: string;
  assignedOwnerId: string;
  assignedOwnerName: string;
  slaDueAt: string;
  createdAt: string;
  updatedAt: string;
  version: number;
  parties: PartyRecord[];
  existingLoans: ExistingLoanLiability[];
  bankAccounts: BankAccountRecord[];
  requestedAmount: number;
  requestedTenureMonths: number;
  monthlyHouseholdExpenditure: number;
  instalmentCapacity: number;
  loanUsage: LoanUsage;
  transactionType: TransactionType;
  fundingRequirement: FundingRequirement;
  fundingSources: FundingSources;
  properties: PropertyRecord[];
  priorLoanFacApplication: boolean;
  priorApplicationDetails: string;
  references: ReferenceRecord[];
  acknowledgement: AcknowledgementRecord;
  consent: ConsentRecord;
  documents: DocumentItem[];
  externalChecks: ExternalCheckRecord[];
  creditAssessment: CreditAssessmentRecord;
  legalAssessment: LegalAssessment;
  technicalAssessment: TechnicalAssessment;
  sanction?: SanctionRecord;
  disbursements: DisbursementTranche[];
  versionHistory: ApplicationVersionSnapshot[];
  workflowHistory: WorkflowTransitionRecord[];
}

export interface ProductPolicyRule {
  product: LoanProduct;
  version: string;
  effectiveDate: string;
  status: 'PLACEHOLDER_UNAPPROVED' | 'APPROVED';
  maxFoirPct: number;
  maxLtvPct: number;
  minCibilScore: number;
  minBusinessVintageMonths: number;
  requireLegalTechnical: boolean;
  deviationApprovalRole: UserRole;
  baseInterestRatePct: number;
  minAgeYears: number;
  maxAgeAtMaturitySalaried: number;
  maxAgeAtMaturitySelfEmployed: number;
  maxTenureMonths: number;
  maxLoanAmountLakhs: number;
  allowPartialDisbursement: boolean;
  maxFundingVarianceAmount: number;
  allowAutomatedFinalApproval: boolean;
}

export interface OpenDecisionItem {
  id: string;
  decisionRequired: string;
  ownerToConfirm: string;
  blockingArea: string;
  status: 'PENDING_SIGN_OFF' | 'SIGNED_OFF';
  signedOffBy?: string;
  signedOffAt?: string;
  notes?: string;
}

export interface AuditEvent {
  id: string;
  timestamp: string;
  actorId: string;
  actorName: string;
  actorRole: UserRole;
  action: string;
  entityType:
    | 'AUTH'
    | 'IAM'
    | 'SECURITY'
    | 'BACKUP'
    | 'LEAD'
    | 'APPLICATION'
    | 'DOCUMENT'
    | 'INTEGRATION'
    | 'CREDIT'
    | 'DEVIATION'
    | 'LEGAL'
    | 'TECHNICAL'
    | 'SANCTION'
    | 'DISBURSEMENT'
    | 'POLICY'
    | 'USER'
    | 'REPORT';
  entityId: string;
  summary: string;
  before?: string;
  after?: string;
}

export interface OfflineDraftItem {
  localDraftId: string;
  idempotencyKey: string;
  targetApplicationId?: string;
  baseServerVersion?: number;
  product: LoanProduct;
  applicantName: string;
  mobile: string;
  pan: string;
  requestedAmount: number;
  requestedTenureMonths: number;
  propertyCity: string;
  sourcingChannel: SourcingChannel;
  updatedAtLocal: string;
  syncStatus: 'LOCAL_ONLY' | 'QUEUED' | 'SYNCED' | 'CONFLICT';
  conflictServerSnapshot?: {
    version: number;
    requestedAmount: number;
    applicantName: string;
    updatedAt: string;
  };
}
