import React, { useState } from 'react';
import { Check, History, Plus, Save, Send, Trash2 } from 'lucide-react';
import { apiRequest } from '../../api/client';
import type {
  BankAccountRecord,
  ExistingLoanLiability,
  LoanApplication,
  LoanUsage,
  OccupationType,
  PartyRecord,
  ProductPolicyRule,
  TransactionType,
  UserAccount,
} from '../../shared/types';
import { calculateFundingTotals, formatINR } from '../../shared/calculations';

interface ApplicationFormTabProps {
  application: LoanApplication;
  policy?: ProductPolicyRule;
  completeness: {
    scorePct: number;
    missingFields: string[];
    missingMandatoryDocs: string[];
  };
  currentUser: UserAccount;
  onUpdated: () => Promise<void>;
}

type FormPageSection = 'PARTIES' | 'FINANCES' | 'LOAN_PROPERTY' | 'DECLARATIONS';

export const ApplicationFormTab: React.FC<ApplicationFormTabProps> = ({
  application,
  completeness,
  currentUser,
  onUpdated,
}) => {
  const [draft, setDraft] = useState<LoanApplication>(application);
  const [section, setSection] = useState<FormPageSection>('PARTIES');
  const [selectedPartyIdx, setSelectedPartyIdx] = useState(0);
  const [amendmentReason, setAmendmentReason] = useState('');
  const [showVersions, setShowVersions] = useState(false);
  const [saving, setSaving] = useState(false);
  const [submitting, setSubmitting] = useState(false);
  const [feedback, setFeedback] = useState<{ type: 'ok' | 'err'; text: string } | null>(null);

  // Keep draft synced when a different application is opened
  React.useEffect(() => {
    setDraft(application);
    setSelectedPartyIdx(0);
  }, [application.id, application.version]);

  const isReadOnly = currentUser.role === 'AUDITOR';
  const requiresAmendmentReason = draft.status !== 'DRAFT' && draft.status !== 'REFERRED_REWORK';
  const activeParty = draft.parties[selectedPartyIdx] || draft.parties[0];
  const funding = calculateFundingTotals(draft.fundingRequirement, draft.fundingSources);

  const updateParty = (patch: Partial<PartyRecord>) => {
    setDraft((prev) => ({
      ...prev,
      parties: prev.parties.map((p, idx) => (idx === selectedPartyIdx ? { ...p, ...patch } : p)),
    }));
  };

  const addCoApplicant = () => {
    const newCo: PartyRecord = {
      id: `PTY-${Date.now().toString(36)}`,
      partyType: 'CO_APPLICANT',
      relationshipToApplicant: 'Spouse',
      fullName: '',
      fatherOrSpouseName: '',
      motherName: '',
      dob: '1992-01-01',
      age: 34,
      gender: 'Female',
      maritalStatus: 'Married',
      nationality: 'Indian',
      category: 'General',
      dependants: 0,
      currentAddress: { ...draft.parties[0].currentAddress },
      permanentAddress: { ...draft.parties[0].permanentAddress },
      communicationAddressRef: 'CURRENT',
      phoneStd: '',
      mobile: '',
      email: '',
      contactVerified: false,
      pan: '',
      passportNo: '',
      voterId: '',
      drivingLicence: '',
      aadhaar: '',
      nregaCard: '',
      ckycNumber: '',
      tin: '',
      tan: '',
      cin: '',
      occupation: 'Salaried',
      businessVintageMonths: 0,
      qualification: '',
      designation: '',
      retirementAge: 60,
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
    };
    setDraft((prev) => ({ ...prev, parties: [...prev.parties, newCo] }));
    setSelectedPartyIdx(draft.parties.length);
  };

  const addLiability = () => {
    const item: ExistingLoanLiability = {
      id: `LIAB-${Date.now().toString(36)}`,
      loanType: 'Personal Loan',
      institution: '',
      loanAmount: 0,
      tenureMonths: 36,
      emisPaid: 0,
      declaredEmi: 0,
      assessedEmi: null,
      includeInFoir: true,
    };
    setDraft((prev) => ({ ...prev, existingLoans: [...prev.existingLoans, item] }));
  };

  const addBankAccount = () => {
    const item: BankAccountRecord = {
      id: `BNK-${Date.now().toString(36)}`,
      accountType: 'Savings',
      bankName: '',
      accountHolder: draft.parties[0]?.fullName || '',
      accountNumber: '',
      bankingSince: '2020-01',
      statementVerified: false,
    };
    setDraft((prev) => ({ ...prev, bankAccounts: [...prev.bankAccounts, item] }));
  };

  const handleSave = async () => {
    setFeedback(null);
    if (requiresAmendmentReason && !amendmentReason.trim()) {
      setFeedback({
        type: 'err',
        text: 'Controlled amendment after submission requires a documented audit reason.',
      });
      return;
    }
    setSaving(true);
    try {
      await apiRequest(`/api/applications/${draft.id}`, {
        method: 'PUT',
        body: { application: draft, amendmentReason: amendmentReason.trim() },
      });
      setAmendmentReason('');
      setFeedback({ type: 'ok', text: 'Application saved and version history updated.' });
      await onUpdated();
    } catch (err) {
      setFeedback({ type: 'err', text: err instanceof Error ? err.message : 'Save failed.' });
    } finally {
      setSaving(false);
    }
  };

  const handleSubmit = async () => {
    setFeedback(null);
    setSubmitting(true);
    try {
      await apiRequest(`/api/applications/${draft.id}`, {
        method: 'PUT',
        body: { application: draft, amendmentReason: 'Saved prior to formal submission' },
      });
      await apiRequest(`/api/applications/${draft.id}/submit`, { method: 'POST' });
      setFeedback({ type: 'ok', text: 'Application submitted to Operations for KYC & document verification.' });
      await onUpdated();
    } catch (err) {
      setFeedback({ type: 'err', text: err instanceof Error ? err.message : 'Submission blocked.' });
    } finally {
      setSubmitting(false);
    }
  };

  return (
    <div className="space-y-6">
      {/* Completeness & Action Strip */}
      <div className="bg-white border border-slate-200 rounded-lg p-5 flex flex-col lg:flex-row lg:items-center justify-between gap-4">
        <div className="space-y-1">
          <div className="flex items-center gap-3 text-sm">
            <span className="font-semibold text-slate-900">
              Application Completeness: <span className="font-mono tabular-nums">{completeness.scorePct}%</span>
            </span>
            <span className="text-slate-300">·</span>
            <span className="text-xs text-slate-600">
              Version <span className="font-mono">v{draft.version}</span>
            </span>
            <button
              type="button"
              onClick={() => setShowVersions((v) => !v)}
              className="inline-flex items-center gap-1 text-xs font-medium text-blue-700 hover:underline"
            >
              <History className="w-3.5 h-3.5" />
              <span>History ({draft.versionHistory.length})</span>
            </button>
          </div>
          {completeness.missingFields.length > 0 ? (
            <p className="text-xs text-amber-700">
              Outstanding mandatory fields: {completeness.missingFields.join(' · ')}
            </p>
          ) : (
            <p className="text-xs text-emerald-700">
              All mandatory Resident Indian Form fields (Page 1 &amp; Page 2) are populated.
            </p>
          )}
        </div>

        {!isReadOnly && (
          <div className="flex items-center gap-2.5 flex-wrap">
            {requiresAmendmentReason && (
              <input
                value={amendmentReason}
                onChange={(e) => setAmendmentReason(e.target.value)}
                placeholder="Amendment reason (required)"
                className="px-3 py-2 text-xs border border-amber-300 bg-amber-50/40 rounded-md w-56"
              />
            )}
            <button
              type="button"
              disabled={saving}
              onClick={handleSave}
              className="inline-flex items-center gap-1.5 px-3.5 py-2 text-xs font-medium text-slate-700 bg-white border border-slate-300 hover:bg-slate-50 rounded-md whitespace-nowrap"
            >
              <Save className="w-3.5 h-3.5" />
              <span>{saving ? 'Saving...' : requiresAmendmentReason ? 'Save Amendment' : 'Save Draft'}</span>
            </button>
            {(draft.status === 'DRAFT' || draft.status === 'REFERRED_REWORK') && (
              <button
                type="button"
                disabled={submitting}
                onClick={handleSubmit}
                className="inline-flex items-center gap-1.5 px-4 py-2 text-xs font-medium text-white bg-blue-700 hover:bg-blue-800 rounded-md whitespace-nowrap"
              >
                <Send className="w-3.5 h-3.5" />
                <span>{submitting ? 'Submitting...' : 'Submit Application'}</span>
              </button>
            )}
          </div>
        )}
      </div>

      {feedback && (
        <div
          className={`p-3.5 rounded-md text-xs border ${
            feedback.type === 'ok'
              ? 'bg-emerald-50 border-emerald-200 text-emerald-800'
              : 'bg-red-50 border-red-200 text-red-700'
          }`}
        >
          {feedback.text}
        </div>
      )}

      {/* Version History Drawer (FR-APP-009) */}
      {showVersions && (
        <div className="bg-white border border-slate-200 rounded-lg p-5">
          <h3 className="font-display text-sm font-semibold text-slate-900 mb-3">
            Application Amendment &amp; Version History
          </h3>
          <div className="divide-y divide-slate-100 text-xs">
            {draft.versionHistory.map((v) => (
              <div key={v.version} className="py-2 flex flex-wrap items-center justify-between gap-2">
                <div>
                  <span className="font-mono font-semibold text-slate-900">v{v.version}</span>
                  <span className="text-slate-300 mx-2">·</span>
                  <span className="text-slate-700">{v.reason}</span>
                </div>
                <div className="font-mono tabular-nums text-slate-500">
                  {formatINR(v.loanAmount)} / {v.tenureMonths}m · {v.savedBy} · {new Date(v.savedAt).toLocaleString()}
                </div>
              </div>
            ))}
          </div>
        </div>
      )}

      {/* Section Tabs matching Page 1 & Page 2 of Resident Indian Application Form */}
      <div className="flex items-center gap-1 p-1 bg-slate-200/70 rounded-md w-fit flex-wrap">
        {(
          [
            ['PARTIES', '01. Applicant & Co-Applicants (Page 1)'],
            ['FINANCES', '02. Employment, Banking & Liabilities'],
            ['LOAN_PROPERTY', '03. Loan, Funding & Property (Page 2)'],
            ['DECLARATIONS', '04. References, Fees & Consent'],
          ] as [FormPageSection, string][]
        ).map(([key, label]) => (
          <button
            key={key}
            type="button"
            onClick={() => setSection(key)}
            className={`px-3.5 py-1.5 text-xs font-medium rounded transition-colors whitespace-nowrap ${
              section === key
                ? 'bg-white text-slate-900 shadow-xs'
                : 'text-slate-600 hover:text-slate-900'
            }`}
          >
            {label}
          </button>
        ))}
      </div>

      {/* SECTION 1: APPLICANT & CO-APPLICANTS */}
      {section === 'PARTIES' && activeParty && (
        <div className="bg-white border border-slate-200 rounded-lg p-6 space-y-6">
          {/* Party Switcher */}
          <div className="flex items-center justify-between border-b border-slate-200 pb-4 flex-wrap gap-3">
            <div className="flex items-center gap-2">
              {draft.parties.map((p, idx) => (
                <button
                  key={p.id}
                  type="button"
                  onClick={() => setSelectedPartyIdx(idx)}
                  className={`px-3 py-1.5 text-xs font-medium rounded-md border transition-colors ${
                    idx === selectedPartyIdx
                      ? 'bg-[#0B1F3A] text-white border-[#0B1F3A]'
                      : 'bg-white text-slate-700 border-slate-300 hover:bg-slate-50'
                  }`}
                >
                  {p.partyType === 'APPLICANT' ? 'Primary Applicant' : `Co-Applicant ${idx}`}
                  {p.fullName ? `: ${p.fullName.split(' ')[0]}` : ''}
                </button>
              ))}
            </div>
            {!isReadOnly && (
              <button
                type="button"
                onClick={addCoApplicant}
                className="inline-flex items-center gap-1.5 text-xs font-medium text-blue-700 hover:text-blue-900"
              >
                <Plus className="w-3.5 h-3.5" />
                <span>Add Co-Applicant</span>
              </button>
            )}
          </div>

          {/* Identity Fields */}
          <div>
            <h3 className="font-display text-sm font-semibold text-slate-900 mb-3">
              Identity &amp; Demographic Profile
            </h3>
            <div className="grid grid-cols-1 md:grid-cols-4 gap-4">
              <FormField label="Full Name *">
                <input
                  disabled={isReadOnly}
                  value={activeParty.fullName}
                  onChange={(e) => updateParty({ fullName: e.target.value })}
                  className="w-full px-3 py-2 text-sm border border-slate-300 rounded-md disabled:bg-slate-50"
                />
              </FormField>
              <FormField label="S/o, W/o, D/o">
                <input
                  disabled={isReadOnly}
                  value={activeParty.fatherOrSpouseName}
                  onChange={(e) => updateParty({ fatherOrSpouseName: e.target.value })}
                  className="w-full px-3 py-2 text-sm border border-slate-300 rounded-md disabled:bg-slate-50"
                />
              </FormField>
              <FormField label="Mother's Name">
                <input
                  disabled={isReadOnly}
                  value={activeParty.motherName}
                  onChange={(e) => updateParty({ motherName: e.target.value })}
                  className="w-full px-3 py-2 text-sm border border-slate-300 rounded-md disabled:bg-slate-50"
                />
              </FormField>
              <FormField label="Date of Birth *">
                <input
                  type="date"
                  disabled={isReadOnly}
                  value={activeParty.dob}
                  onChange={(e) => {
                    const dob = e.target.value;
                    const age = dob ? Math.max(18, new Date().getFullYear() - new Date(dob).getFullYear()) : activeParty.age;
                    updateParty({ dob, age });
                  }}
                  className="w-full px-3 py-2 text-sm font-mono border border-slate-300 rounded-md disabled:bg-slate-50"
                />
              </FormField>
              <FormField label="Gender">
                <select
                  disabled={isReadOnly}
                  value={activeParty.gender}
                  onChange={(e) => updateParty({ gender: e.target.value as PartyRecord['gender'] })}
                  className="w-full px-3 py-2 text-sm bg-white border border-slate-300 rounded-md"
                >
                  <option>Male</option>
                  <option>Female</option>
                  <option>Other</option>
                </select>
              </FormField>
              <FormField label="Marital Status">
                <select
                  disabled={isReadOnly}
                  value={activeParty.maritalStatus}
                  onChange={(e) => updateParty({ maritalStatus: e.target.value as PartyRecord['maritalStatus'] })}
                  className="w-full px-3 py-2 text-sm bg-white border border-slate-300 rounded-md"
                >
                  <option>Single</option>
                  <option>Married</option>
                  <option>Widowed</option>
                  <option>Divorced</option>
                </select>
              </FormField>
              <FormField label="Category & Dependants">
                <div className="grid grid-cols-2 gap-2">
                  <select
                    disabled={isReadOnly}
                    value={activeParty.category}
                    onChange={(e) => updateParty({ category: e.target.value as PartyRecord['category'] })}
                    className="w-full px-2 py-2 text-sm bg-white border border-slate-300 rounded-md"
                  >
                    <option>General</option>
                    <option>OBC</option>
                    <option>SC</option>
                    <option>ST</option>
                    <option>Other</option>
                  </select>
                  <input
                    type="number"
                    min={0}
                    disabled={isReadOnly}
                    value={activeParty.dependants}
                    onChange={(e) => updateParty({ dependants: Number(e.target.value) })}
                    className="w-full px-2 py-2 text-sm font-mono border border-slate-300 rounded-md"
                  />
                </div>
              </FormField>
              <FormField label="Nationality">
                <input
                  disabled={isReadOnly}
                  value={activeParty.nationality}
                  onChange={(e) => updateParty({ nationality: e.target.value })}
                  className="w-full px-3 py-2 text-sm border border-slate-300 rounded-md"
                />
              </FormField>
            </div>
          </div>

          {/* Contact & KYC / Tax Identifiers */}
          <div className="pt-5 border-t border-slate-200">
            <h3 className="font-display text-sm font-semibold text-slate-900 mb-3">
              Contact, KYC &amp; Tax Identifiers (Role-Masked per Section 14)
            </h3>
            <div className="grid grid-cols-1 md:grid-cols-4 gap-4">
              <FormField label="Mobile *">
                <input
                  disabled={isReadOnly}
                  value={activeParty.mobile}
                  onChange={(e) => updateParty({ mobile: e.target.value })}
                  className="w-full px-3 py-2 text-sm font-mono border border-slate-300 rounded-md"
                />
              </FormField>
              <FormField label="Phone with STD">
                <input
                  disabled={isReadOnly}
                  value={activeParty.phoneStd}
                  onChange={(e) => updateParty({ phoneStd: e.target.value })}
                  className="w-full px-3 py-2 text-sm font-mono border border-slate-300 rounded-md"
                />
              </FormField>
              <FormField label="Email Address">
                <input
                  disabled={isReadOnly}
                  value={activeParty.email}
                  onChange={(e) => updateParty({ email: e.target.value })}
                  className="w-full px-3 py-2 text-sm border border-slate-300 rounded-md"
                />
              </FormField>
              <FormField label="PAN Number *">
                <input
                  disabled={isReadOnly}
                  value={activeParty.pan}
                  onChange={(e) => updateParty({ pan: e.target.value.toUpperCase() })}
                  className="w-full px-3 py-2 text-sm font-mono uppercase border border-slate-300 rounded-md"
                />
              </FormField>
              <FormField label="Aadhaar (Always Masked)">
                <input
                  disabled={isReadOnly}
                  value={activeParty.aadhaar}
                  onChange={(e) => updateParty({ aadhaar: e.target.value })}
                  className="w-full px-3 py-2 text-sm font-mono border border-slate-300 rounded-md"
                />
              </FormField>
              <FormField label="CKYC Number">
                <input
                  disabled={isReadOnly}
                  value={activeParty.ckycNumber}
                  onChange={(e) => updateParty({ ckycNumber: e.target.value })}
                  className="w-full px-3 py-2 text-sm font-mono border border-slate-300 rounded-md"
                />
              </FormField>
              <FormField label="Passport / Voter ID">
                <input
                  disabled={isReadOnly}
                  value={activeParty.passportNo || activeParty.voterId}
                  onChange={(e) => updateParty({ passportNo: e.target.value })}
                  className="w-full px-3 py-2 text-sm font-mono border border-slate-300 rounded-md"
                />
              </FormField>
              <FormField label="Driving Licence / NREGA">
                <input
                  disabled={isReadOnly}
                  value={activeParty.drivingLicence || activeParty.nregaCard}
                  onChange={(e) => updateParty({ drivingLicence: e.target.value })}
                  className="w-full px-3 py-2 text-sm font-mono border border-slate-300 rounded-md"
                />
              </FormField>
              <FormField label="TIN / GSTIN">
                <input
                  disabled={isReadOnly}
                  value={activeParty.tin}
                  onChange={(e) => updateParty({ tin: e.target.value.toUpperCase() })}
                  className="w-full px-3 py-2 text-sm font-mono border border-slate-300 rounded-md"
                />
              </FormField>
              <FormField label="TAN">
                <input
                  disabled={isReadOnly}
                  value={activeParty.tan}
                  onChange={(e) => updateParty({ tan: e.target.value.toUpperCase() })}
                  className="w-full px-3 py-2 text-sm font-mono border border-slate-300 rounded-md"
                />
              </FormField>
              <FormField label="CIN (Corporate)">
                <input
                  disabled={isReadOnly}
                  value={activeParty.cin}
                  onChange={(e) => updateParty({ cin: e.target.value.toUpperCase() })}
                  className="w-full px-3 py-2 text-sm font-mono border border-slate-300 rounded-md"
                />
              </FormField>
              <FormField label="Communication Address">
                <select
                  disabled={isReadOnly}
                  value={activeParty.communicationAddressRef}
                  onChange={(e) =>
                    updateParty({
                      communicationAddressRef: e.target.value as PartyRecord['communicationAddressRef'],
                    })
                  }
                  className="w-full px-3 py-2 text-sm bg-white border border-slate-300 rounded-md"
                >
                  <option value="CURRENT">Current Residential Address</option>
                  <option value="PERMANENT">Permanent Address</option>
                  <option value="EMPLOYER">Employer / Business Address</option>
                </select>
              </FormField>
            </div>
          </div>

          {/* Current & Permanent Addresses (FR-APP-005) */}
          <div className="pt-5 border-t border-slate-200 grid grid-cols-1 lg:grid-cols-2 gap-8">
            <div className="space-y-3">
              <h3 className="font-display text-sm font-semibold text-slate-900">
                Current Residential / Registered Office Address
              </h3>
              <FormField label="Address Line *">
                <input
                  disabled={isReadOnly}
                  value={activeParty.currentAddress.line1}
                  onChange={(e) =>
                    updateParty({
                      currentAddress: { ...activeParty.currentAddress, line1: e.target.value },
                    })
                  }
                  className="w-full px-3 py-2 text-sm border border-slate-300 rounded-md"
                />
              </FormField>
              <div className="grid grid-cols-3 gap-3">
                <FormField label="Landmark">
                  <input
                    disabled={isReadOnly}
                    value={activeParty.currentAddress.landmark}
                    onChange={(e) =>
                      updateParty({
                        currentAddress: { ...activeParty.currentAddress, landmark: e.target.value },
                      })
                    }
                    className="w-full px-3 py-2 text-sm border border-slate-300 rounded-md"
                  />
                </FormField>
                <FormField label="State">
                  <input
                    disabled={isReadOnly}
                    value={activeParty.currentAddress.state}
                    onChange={(e) =>
                      updateParty({
                        currentAddress: { ...activeParty.currentAddress, state: e.target.value },
                      })
                    }
                    className="w-full px-3 py-2 text-sm border border-slate-300 rounded-md"
                  />
                </FormField>
                <FormField label="PIN *">
                  <input
                    disabled={isReadOnly}
                    value={activeParty.currentAddress.pin}
                    onChange={(e) =>
                      updateParty({
                        currentAddress: { ...activeParty.currentAddress, pin: e.target.value.replace(/\D/g, '').slice(0, 6) },
                      })
                    }
                    className="w-full px-3 py-2 text-sm font-mono border border-slate-300 rounded-md"
                  />
                </FormField>
              </div>
              <div className="grid grid-cols-2 gap-3">
                <FormField label="Occupancy Type">
                  <select
                    disabled={isReadOnly}
                    value={activeParty.currentAddress.occupancyType || 'Owned'}
                    onChange={(e) =>
                      updateParty({
                        currentAddress: {
                          ...activeParty.currentAddress,
                          occupancyType: e.target.value as PartyRecord['currentAddress']['occupancyType'],
                        },
                      })
                    }
                    className="w-full px-3 py-2 text-sm bg-white border border-slate-300 rounded-md"
                  >
                    <option>Owned</option>
                    <option>Rented</option>
                    <option>Parental</option>
                    <option>Company Provided</option>
                  </select>
                </FormField>
                <FormField label="Residence Duration (Years)">
                  <input
                    type="number"
                    min={0}
                    disabled={isReadOnly}
                    value={activeParty.currentAddress.residenceDurationYears ?? 1}
                    onChange={(e) =>
                      updateParty({
                        currentAddress: {
                          ...activeParty.currentAddress,
                          residenceDurationYears: Number(e.target.value),
                        },
                      })
                    }
                    className="w-full px-3 py-2 text-sm font-mono border border-slate-300 rounded-md"
                  />
                </FormField>
              </div>
            </div>

            <div className="space-y-3">
              <h3 className="font-display text-sm font-semibold text-slate-900">
                Permanent Address (Separate Record)
              </h3>
              <FormField label="Permanent Address Line">
                <input
                  disabled={isReadOnly}
                  value={activeParty.permanentAddress.line1}
                  onChange={(e) =>
                    updateParty({
                      permanentAddress: { ...activeParty.permanentAddress, line1: e.target.value },
                    })
                  }
                  className="w-full px-3 py-2 text-sm border border-slate-300 rounded-md"
                />
              </FormField>
              <div className="grid grid-cols-3 gap-3">
                <FormField label="Landmark">
                  <input
                    disabled={isReadOnly}
                    value={activeParty.permanentAddress.landmark}
                    onChange={(e) =>
                      updateParty({
                        permanentAddress: { ...activeParty.permanentAddress, landmark: e.target.value },
                      })
                    }
                    className="w-full px-3 py-2 text-sm border border-slate-300 rounded-md"
                  />
                </FormField>
                <FormField label="State">
                  <input
                    disabled={isReadOnly}
                    value={activeParty.permanentAddress.state}
                    onChange={(e) =>
                      updateParty({
                        permanentAddress: { ...activeParty.permanentAddress, state: e.target.value },
                      })
                    }
                    className="w-full px-3 py-2 text-sm border border-slate-300 rounded-md"
                  />
                </FormField>
                <FormField label="PIN">
                  <input
                    disabled={isReadOnly}
                    value={activeParty.permanentAddress.pin}
                    onChange={(e) =>
                      updateParty({
                        permanentAddress: { ...activeParty.permanentAddress, pin: e.target.value.replace(/\D/g, '').slice(0, 6) },
                      })
                    }
                    className="w-full px-3 py-2 text-sm font-mono border border-slate-300 rounded-md"
                  />
                </FormField>
              </div>
            </div>
          </div>
        </div>
      )}

      {/* SECTION 2: EMPLOYMENT, INCOME, BANKING & LIABILITIES */}
      {section === 'FINANCES' && activeParty && (
        <div className="bg-white border border-slate-200 rounded-lg p-6 space-y-8">
          <div>
            <h3 className="font-display text-sm font-semibold text-slate-900 mb-3">
              Employment / Business &amp; Declared Income ({activeParty.fullName || 'Primary Applicant'})
            </h3>
            <div className="grid grid-cols-1 md:grid-cols-4 gap-4">
              <FormField label="Occupation *">
                <select
                  disabled={isReadOnly}
                  value={activeParty.occupation}
                  onChange={(e) => updateParty({ occupation: e.target.value as OccupationType })}
                  className="w-full px-3 py-2 text-sm bg-white border border-slate-300 rounded-md"
                >
                  <option value="Salaried">Salaried</option>
                  <option value="Self-Employed Professional">Self-Employed Professional</option>
                  <option value="Self-Employed Business">Self-Employed Business</option>
                </select>
              </FormField>
              <FormField label="Employer / Business Name *">
                <input
                  disabled={isReadOnly}
                  value={activeParty.employerName}
                  onChange={(e) => updateParty({ employerName: e.target.value })}
                  className="w-full px-3 py-2 text-sm border border-slate-300 rounded-md"
                />
              </FormField>
              <FormField label="Designation / Qualification">
                <input
                  disabled={isReadOnly}
                  value={activeParty.designation}
                  onChange={(e) => updateParty({ designation: e.target.value })}
                  className="w-full px-3 py-2 text-sm border border-slate-300 rounded-md"
                />
              </FormField>
              <FormField label="Organisation Type & Industry">
                <input
                  disabled={isReadOnly}
                  value={`${activeParty.organisationType}${activeParty.industry ? ' · ' + activeParty.industry : ''}`}
                  onChange={(e) => updateParty({ industry: e.target.value })}
                  className="w-full px-3 py-2 text-sm border border-slate-300 rounded-md"
                />
              </FormField>
              <FormField label="Declared Monthly Income (INR) *">
                <input
                  type="number"
                  disabled={isReadOnly}
                  value={activeParty.declaredMonthlyIncome}
                  onChange={(e) => updateParty({ declaredMonthlyIncome: Number(e.target.value) })}
                  className="w-full px-3 py-2 text-sm font-mono tabular-nums border border-slate-300 rounded-md"
                />
              </FormField>
              <FormField label="Declared Other Income (INR)">
                <input
                  type="number"
                  disabled={isReadOnly}
                  value={activeParty.declaredOtherIncome}
                  onChange={(e) => updateParty({ declaredOtherIncome: Number(e.target.value) })}
                  className="w-full px-3 py-2 text-sm font-mono tabular-nums border border-slate-300 rounded-md"
                />
              </FormField>
              <FormField label="Other Income Source">
                <input
                  disabled={isReadOnly}
                  value={activeParty.otherIncomeSource}
                  onChange={(e) => updateParty({ otherIncomeSource: e.target.value })}
                  className="w-full px-3 py-2 text-sm border border-slate-300 rounded-md"
                />
              </FormField>
              <FormField label="Retirement Age">
                <input
                  type="number"
                  disabled={isReadOnly}
                  value={activeParty.retirementAge}
                  onChange={(e) => updateParty({ retirementAge: Number(e.target.value) })}
                  className="w-full px-3 py-2 text-sm font-mono border border-slate-300 rounded-md"
                />
              </FormField>
              <FormField label="Business / Employment Vintage (Months)">
                <input
                  type="number"
                  min={0}
                  disabled={isReadOnly}
                  value={activeParty.businessVintageMonths ?? 0}
                  onChange={(e) => updateParty({ businessVintageMonths: Number(e.target.value) })}
                  className="w-full px-3 py-2 text-sm font-mono border border-slate-300 rounded-md"
                />
              </FormField>
            </div>
          </div>

          {/* Existing Loans Liability Schedule (FR-FIN-003) */}
          <div className="pt-6 border-t border-slate-200">
            <div className="flex items-center justify-between mb-3">
              <div>
                <h3 className="font-display text-sm font-semibold text-slate-900">
                  Existing Loan Liabilities Schedule
                </h3>
                <p className="text-xs text-slate-500">All active EMIs feed into the FOIR calculation engine.</p>
              </div>
              {!isReadOnly && (
                <button
                  type="button"
                  onClick={addLiability}
                  className="inline-flex items-center gap-1 text-xs font-medium text-blue-700 hover:text-blue-900"
                >
                  <Plus className="w-3.5 h-3.5" />
                  <span>Add Liability</span>
                </button>
              )}
            </div>
            <div className="overflow-x-auto">
              <table className="w-full text-xs">
                <thead>
                  <tr className="border-b border-slate-200 text-slate-500">
                    <th className="text-left pb-2 font-medium">Loan Type</th>
                    <th className="text-left pb-2 font-medium">Bank / FI</th>
                    <th className="text-right pb-2 font-medium">Loan Amount</th>
                    <th className="text-right pb-2 font-medium">Tenure / EMIs Paid</th>
                    <th className="text-right pb-2 font-medium">Declared EMI</th>
                    <th className="text-right pb-2 font-medium">Action</th>
                  </tr>
                </thead>
                <tbody className="divide-y divide-slate-100">
                  {draft.existingLoans.map((l, idx) => (
                    <tr key={l.id}>
                      <td className="py-2 pr-2">
                        <input
                          disabled={isReadOnly}
                          value={l.loanType}
                          onChange={(e) =>
                            setDraft((prev) => ({
                              ...prev,
                              existingLoans: prev.existingLoans.map((x, i) =>
                                i === idx ? { ...x, loanType: e.target.value } : x
                              ),
                            }))
                          }
                          className="w-full px-2 py-1.5 border border-slate-300 rounded"
                        />
                      </td>
                      <td className="py-2 pr-2">
                        <input
                          disabled={isReadOnly}
                          value={l.institution}
                          onChange={(e) =>
                            setDraft((prev) => ({
                              ...prev,
                              existingLoans: prev.existingLoans.map((x, i) =>
                                i === idx ? { ...x, institution: e.target.value } : x
                              ),
                            }))
                          }
                          className="w-full px-2 py-1.5 border border-slate-300 rounded"
                        />
                      </td>
                      <td className="py-2 pr-2">
                        <input
                          type="number"
                          disabled={isReadOnly}
                          value={l.loanAmount}
                          onChange={(e) =>
                            setDraft((prev) => ({
                              ...prev,
                              existingLoans: prev.existingLoans.map((x, i) =>
                                i === idx ? { ...x, loanAmount: Number(e.target.value) } : x
                              ),
                            }))
                          }
                          className="w-full px-2 py-1.5 text-right font-mono border border-slate-300 rounded"
                        />
                      </td>
                      <td className="py-2 pr-2">
                        <div className="flex items-center justify-end gap-1">
                          <input
                            type="number"
                            disabled={isReadOnly}
                            value={l.tenureMonths}
                            onChange={(e) =>
                              setDraft((prev) => ({
                                ...prev,
                                existingLoans: prev.existingLoans.map((x, i) =>
                                  i === idx ? { ...x, tenureMonths: Number(e.target.value) } : x
                                ),
                              }))
                            }
                            className="w-16 px-1.5 py-1.5 text-right font-mono border border-slate-300 rounded"
                          />
                          <span>/</span>
                          <input
                            type="number"
                            disabled={isReadOnly}
                            value={l.emisPaid}
                            onChange={(e) =>
                              setDraft((prev) => ({
                                ...prev,
                                existingLoans: prev.existingLoans.map((x, i) =>
                                  i === idx ? { ...x, emisPaid: Number(e.target.value) } : x
                                ),
                              }))
                            }
                            className="w-16 px-1.5 py-1.5 text-right font-mono border border-slate-300 rounded"
                          />
                        </div>
                      </td>
                      <td className="py-2 pr-2">
                        <input
                          type="number"
                          disabled={isReadOnly}
                          value={l.declaredEmi}
                          onChange={(e) =>
                            setDraft((prev) => ({
                              ...prev,
                              existingLoans: prev.existingLoans.map((x, i) =>
                                i === idx ? { ...x, declaredEmi: Number(e.target.value) } : x
                              ),
                            }))
                          }
                          className="w-full px-2 py-1.5 text-right font-mono border border-slate-300 rounded"
                        />
                      </td>
                      <td className="py-2 text-right">
                        {!isReadOnly && (
                          <button
                            type="button"
                            onClick={() =>
                              setDraft((prev) => ({
                                ...prev,
                                existingLoans: prev.existingLoans.filter((_, i) => i !== idx),
                              }))
                            }
                            className="text-slate-400 hover:text-red-600"
                          >
                            <Trash2 className="w-4 h-4" />
                          </button>
                        )}
                      </td>
                    </tr>
                  ))}
                  {draft.existingLoans.length === 0 && (
                    <tr>
                      <td colSpan={6} className="py-4 text-center text-slate-500">
                        No existing loan liabilities recorded.
                      </td>
                    </tr>
                  )}
                </tbody>
              </table>
            </div>
          </div>

          {/* Bank Accounts (FR-FIN-004) */}
          <div className="pt-6 border-t border-slate-200">
            <div className="flex items-center justify-between mb-3">
              <div>
                <h3 className="font-display text-sm font-semibold text-slate-900">
                  Bank Accounts (Account Numbers Masked by Role)
                </h3>
              </div>
              {!isReadOnly && (
                <button
                  type="button"
                  onClick={addBankAccount}
                  className="inline-flex items-center gap-1 text-xs font-medium text-blue-700 hover:text-blue-900"
                >
                  <Plus className="w-3.5 h-3.5" />
                  <span>Add Bank Account</span>
                </button>
              )}
            </div>
            <div className="overflow-x-auto">
              <table className="w-full text-xs">
                <thead>
                  <tr className="border-b border-slate-200 text-slate-500">
                    <th className="text-left pb-2 font-medium">Type</th>
                    <th className="text-left pb-2 font-medium">Bank Name</th>
                    <th className="text-left pb-2 font-medium">Account Holder</th>
                    <th className="text-left pb-2 font-medium">Account Number</th>
                    <th className="text-left pb-2 font-medium">Banking Since</th>
                    <th className="text-right pb-2 font-medium">Action</th>
                  </tr>
                </thead>
                <tbody className="divide-y divide-slate-100">
                  {draft.bankAccounts.map((b, idx) => (
                    <tr key={b.id}>
                      <td className="py-2 pr-2">
                        <select
                          disabled={isReadOnly}
                          value={b.accountType}
                          onChange={(e) =>
                            setDraft((prev) => ({
                              ...prev,
                              bankAccounts: prev.bankAccounts.map((x, i) =>
                                i === idx ? { ...x, accountType: e.target.value as BankAccountRecord['accountType'] } : x
                              ),
                            }))
                          }
                          className="w-full px-2 py-1.5 bg-white border border-slate-300 rounded"
                        >
                          <option>Savings</option>
                          <option>Current</option>
                          <option>Overdraft</option>
                          <option>Cash Credit</option>
                        </select>
                      </td>
                      <td className="py-2 pr-2">
                        <input
                          disabled={isReadOnly}
                          value={b.bankName}
                          onChange={(e) =>
                            setDraft((prev) => ({
                              ...prev,
                              bankAccounts: prev.bankAccounts.map((x, i) =>
                                i === idx ? { ...x, bankName: e.target.value } : x
                              ),
                            }))
                          }
                          className="w-full px-2 py-1.5 border border-slate-300 rounded"
                        />
                      </td>
                      <td className="py-2 pr-2">
                        <input
                          disabled={isReadOnly}
                          value={b.accountHolder}
                          onChange={(e) =>
                            setDraft((prev) => ({
                              ...prev,
                              bankAccounts: prev.bankAccounts.map((x, i) =>
                                i === idx ? { ...x, accountHolder: e.target.value } : x
                              ),
                            }))
                          }
                          className="w-full px-2 py-1.5 border border-slate-300 rounded"
                        />
                      </td>
                      <td className="py-2 pr-2">
                        <input
                          disabled={isReadOnly}
                          value={b.accountNumber}
                          onChange={(e) =>
                            setDraft((prev) => ({
                              ...prev,
                              bankAccounts: prev.bankAccounts.map((x, i) =>
                                i === idx ? { ...x, accountNumber: e.target.value } : x
                              ),
                            }))
                          }
                          className="w-full px-2 py-1.5 font-mono border border-slate-300 rounded"
                        />
                      </td>
                      <td className="py-2 pr-2">
                        <input
                          disabled={isReadOnly}
                          value={b.bankingSince}
                          onChange={(e) =>
                            setDraft((prev) => ({
                              ...prev,
                              bankAccounts: prev.bankAccounts.map((x, i) =>
                                i === idx ? { ...x, bankingSince: e.target.value } : x
                              ),
                            }))
                          }
                          placeholder="YYYY-MM"
                          className="w-full px-2 py-1.5 font-mono border border-slate-300 rounded"
                        />
                      </td>
                      <td className="py-2 text-right">
                        {!isReadOnly && (
                          <button
                            type="button"
                            onClick={() =>
                              setDraft((prev) => ({
                                ...prev,
                                bankAccounts: prev.bankAccounts.filter((_, i) => i !== idx),
                              }))
                            }
                            className="text-slate-400 hover:text-red-600"
                          >
                            <Trash2 className="w-4 h-4" />
                          </button>
                        )}
                      </td>
                    </tr>
                  ))}
                  {draft.bankAccounts.length === 0 && (
                    <tr>
                      <td colSpan={6} className="py-4 text-center text-slate-500">
                        No bank accounts captured yet.
                      </td>
                    </tr>
                  )}
                </tbody>
              </table>
            </div>
          </div>
        </div>
      )}

      {/* SECTION 3: LOAN DETAILS, FUNDING RECONCILIATION & PROPERTY (Page 2) */}
      {section === 'LOAN_PROPERTY' && (
        <div className="bg-white border border-slate-200 rounded-lg p-6 space-y-8">
          <div>
            <h3 className="font-display text-sm font-semibold text-slate-900 mb-3">
              Loan Request, Usage &amp; Transaction Classification
            </h3>
            <div className="grid grid-cols-1 md:grid-cols-3 gap-4">
              <FormField label="Requested Loan Amount (INR) *">
                <input
                  type="number"
                  disabled={isReadOnly}
                  value={draft.requestedAmount}
                  onChange={(e) => {
                    const amt = Number(e.target.value);
                    setDraft((prev) => ({
                      ...prev,
                      requestedAmount: amt,
                      fundingSources: { ...prev.fundingSources, loanRequested: amt },
                    }));
                  }}
                  className="w-full px-3 py-2 text-sm font-mono tabular-nums border border-slate-300 rounded-md"
                />
              </FormField>
              <FormField label="Proposed Term (Months) *">
                <input
                  type="number"
                  disabled={isReadOnly}
                  value={draft.requestedTenureMonths}
                  onChange={(e) => setDraft((prev) => ({ ...prev, requestedTenureMonths: Number(e.target.value) }))}
                  className="w-full px-3 py-2 text-sm font-mono tabular-nums border border-slate-300 rounded-md"
                />
              </FormField>
              <FormField label="Monthly Household Expenditure / Instalment Capacity">
                <div className="grid grid-cols-2 gap-2">
                  <input
                    type="number"
                    disabled={isReadOnly}
                    value={draft.monthlyHouseholdExpenditure}
                    onChange={(e) => setDraft((prev) => ({ ...prev, monthlyHouseholdExpenditure: Number(e.target.value) }))}
                    className="w-full px-2.5 py-2 text-sm font-mono border border-slate-300 rounded-md"
                  />
                  <input
                    type="number"
                    disabled={isReadOnly}
                    value={draft.instalmentCapacity}
                    onChange={(e) => setDraft((prev) => ({ ...prev, instalmentCapacity: Number(e.target.value) }))}
                    className="w-full px-2.5 py-2 text-sm font-mono border border-slate-300 rounded-md"
                  />
                </div>
              </FormField>
              <FormField label="Loan Usage">
                <select
                  disabled={isReadOnly}
                  value={draft.loanUsage}
                  onChange={(e) => setDraft((prev) => ({ ...prev, loanUsage: e.target.value as LoanUsage }))}
                  className="w-full px-3 py-2 text-sm bg-white border border-slate-300 rounded-md"
                >
                  <option>Purchase</option>
                  <option>Construction</option>
                  <option>Improvement</option>
                  <option>Business Expansion</option>
                  <option>Working Capital</option>
                  <option>Others</option>
                </select>
              </FormField>
              <FormField label="Transaction Type">
                <select
                  disabled={isReadOnly}
                  value={draft.transactionType}
                  onChange={(e) => setDraft((prev) => ({ ...prev, transactionType: e.target.value as TransactionType }))}
                  className="w-full px-3 py-2 text-sm bg-white border border-slate-300 rounded-md"
                >
                  <option>Resale</option>
                  <option>Refinance</option>
                  <option>Direct from Builder / Authority</option>
                  <option>Balance Transfer</option>
                </select>
              </FormField>
            </div>
          </div>

          {/* Requirement vs Sources of Funds Reconciliation (FR-PROP-003, FR-PROP-004) */}
          <div className="pt-6 border-t border-slate-200 grid grid-cols-1 lg:grid-cols-2 gap-8">
            <div className="space-y-3">
              <div className="flex items-center justify-between">
                <h3 className="font-display text-sm font-semibold text-slate-900">
                  Requirement of Funds
                </h3>
                <span className="font-mono tabular-nums text-sm font-semibold text-slate-900">
                  Total: {formatINR(funding.totalRequirement)}
                </span>
              </div>
              <div className="grid grid-cols-2 gap-3">
                <FormField label="Land Cost">
                  <input
                    type="number"
                    disabled={isReadOnly}
                    value={draft.fundingRequirement.landCost}
                    onChange={(e) =>
                      setDraft((p) => ({
                        ...p,
                        fundingRequirement: { ...p.fundingRequirement, landCost: Number(e.target.value) },
                      }))
                    }
                    className="w-full px-3 py-2 text-sm font-mono border border-slate-300 rounded-md"
                  />
                </FormField>
                <FormField label="Purchase / Construction Cost">
                  <input
                    type="number"
                    disabled={isReadOnly}
                    value={draft.fundingRequirement.purchaseOrConstructionCost}
                    onChange={(e) =>
                      setDraft((p) => ({
                        ...p,
                        fundingRequirement: { ...p.fundingRequirement, purchaseOrConstructionCost: Number(e.target.value) },
                      }))
                    }
                    className="w-full px-3 py-2 text-sm font-mono border border-slate-300 rounded-md"
                  />
                </FormField>
                <FormField label="Amenities Cost">
                  <input
                    type="number"
                    disabled={isReadOnly}
                    value={draft.fundingRequirement.amenitiesCost}
                    onChange={(e) =>
                      setDraft((p) => ({
                        ...p,
                        fundingRequirement: { ...p.fundingRequirement, amenitiesCost: Number(e.target.value) },
                      }))
                    }
                    className="w-full px-3 py-2 text-sm font-mono border border-slate-300 rounded-md"
                  />
                </FormField>
                <FormField label="Other Cost (Stamp Duty / Reg)">
                  <input
                    type="number"
                    disabled={isReadOnly}
                    value={draft.fundingRequirement.otherCost}
                    onChange={(e) =>
                      setDraft((p) => ({
                        ...p,
                        fundingRequirement: { ...p.fundingRequirement, otherCost: Number(e.target.value) },
                      }))
                    }
                    className="w-full px-3 py-2 text-sm font-mono border border-slate-300 rounded-md"
                  />
                </FormField>
              </div>
            </div>

            <div className="space-y-3">
              <div className="flex items-center justify-between">
                <h3 className="font-display text-sm font-semibold text-slate-900">
                  Sources of Funds
                </h3>
                <span className="font-mono tabular-nums text-sm font-semibold text-slate-900">
                  Total: {formatINR(funding.totalSources)}
                </span>
              </div>
              <div className="grid grid-cols-2 gap-3">
                <FormField label="Loan Requested">
                  <input
                    type="number"
                    disabled={isReadOnly}
                    value={draft.fundingSources.loanRequested}
                    onChange={(e) =>
                      setDraft((p) => ({
                        ...p,
                        fundingSources: { ...p.fundingSources, loanRequested: Number(e.target.value) },
                      }))
                    }
                    className="w-full px-3 py-2 text-sm font-mono border border-slate-300 rounded-md"
                  />
                </FormField>
                <FormField label="Own Contribution">
                  <input
                    type="number"
                    disabled={isReadOnly}
                    value={draft.fundingSources.ownContribution}
                    onChange={(e) =>
                      setDraft((p) => ({
                        ...p,
                        fundingSources: { ...p.fundingSources, ownContribution: Number(e.target.value) },
                      }))
                    }
                    className="w-full px-3 py-2 text-sm font-mono border border-slate-300 rounded-md"
                  />
                </FormField>
                <FormField label="Amount Already Paid">
                  <input
                    type="number"
                    disabled={isReadOnly}
                    value={draft.fundingSources.amountAlreadyPaid}
                    onChange={(e) =>
                      setDraft((p) => ({
                        ...p,
                        fundingSources: { ...p.fundingSources, amountAlreadyPaid: Number(e.target.value) },
                      }))
                    }
                    className="w-full px-3 py-2 text-sm font-mono border border-slate-300 rounded-md"
                  />
                </FormField>
                <FormField label="Personal Loan / Other">
                  <input
                    type="number"
                    disabled={isReadOnly}
                    value={draft.fundingSources.personalLoanOrOther}
                    onChange={(e) =>
                      setDraft((p) => ({
                        ...p,
                        fundingSources: { ...p.fundingSources, personalLoanOrOther: Number(e.target.value) },
                      }))
                    }
                    className="w-full px-3 py-2 text-sm font-mono border border-slate-300 rounded-md"
                  />
                </FormField>
              </div>
              <div className="text-xs pt-1">
                Funding Reconciliation Variance:{' '}
                <span
                  className={`font-mono font-semibold ${
                    funding.variance === 0 ? 'text-emerald-700' : 'text-amber-700'
                  }`}
                >
                  {formatINR(funding.variance)} {funding.variance === 0 ? '(Reconciled)' : '(Variance flagged)'}
                </span>
              </div>
            </div>
          </div>

          {/* Property Details (FR-PROP-001) */}
          {draft.properties[0] && (
            <div className="pt-6 border-t border-slate-200">
              <h3 className="font-display text-sm font-semibold text-slate-900 mb-3">
                Collateral Property Record
              </h3>
              <div className="grid grid-cols-1 md:grid-cols-4 gap-4">
                <div className="md:col-span-2">
                  <FormField label="Property Address *">
                    <input
                      disabled={isReadOnly}
                      value={draft.properties[0].address}
                      onChange={(e) =>
                        setDraft((p) => ({
                          ...p,
                          properties: p.properties.map((pr, idx) =>
                            idx === 0 ? { ...pr, address: e.target.value } : pr
                          ),
                        }))
                      }
                      className="w-full px-3 py-2 text-sm border border-slate-300 rounded-md"
                    />
                  </FormField>
                </div>
                <FormField label="Dwelling Unit / Suite">
                  <input
                    disabled={isReadOnly}
                    value={draft.properties[0].dwellingUnit}
                    onChange={(e) =>
                      setDraft((p) => ({
                        ...p,
                        properties: p.properties.map((pr, idx) =>
                          idx === 0 ? { ...pr, dwellingUnit: e.target.value } : pr
                        ),
                      }))
                    }
                    className="w-full px-3 py-2 text-sm border border-slate-300 rounded-md"
                  />
                </FormField>
                <FormField label="PIN Code">
                  <input
                    disabled={isReadOnly}
                    value={draft.properties[0].pin}
                    onChange={(e) =>
                      setDraft((p) => ({
                        ...p,
                        properties: p.properties.map((pr, idx) =>
                          idx === 0 ? { ...pr, pin: e.target.value.replace(/\D/g, '').slice(0, 6) } : pr
                        ),
                      }))
                    }
                    className="w-full px-3 py-2 text-sm font-mono border border-slate-300 rounded-md"
                  />
                </FormField>
                <FormField label="Property Type">
                  <input
                    disabled={isReadOnly}
                    value={draft.properties[0].propertyType}
                    onChange={(e) =>
                      setDraft((p) => ({
                        ...p,
                        properties: p.properties.map((pr, idx) =>
                          idx === 0 ? { ...pr, propertyType: e.target.value as LoanApplication['properties'][0]['propertyType'] } : pr
                        ),
                      }))
                    }
                    className="w-full px-3 py-2 text-sm border border-slate-300 rounded-md"
                  />
                </FormField>
                <FormField label="Title / Ownership">
                  <input
                    disabled={isReadOnly}
                    value={draft.properties[0].titleOwnership}
                    onChange={(e) =>
                      setDraft((p) => ({
                        ...p,
                        properties: p.properties.map((pr, idx) =>
                          idx === 0 ? { ...pr, titleOwnership: e.target.value as LoanApplication['properties'][0]['titleOwnership'] } : pr
                        ),
                      }))
                    }
                    className="w-full px-3 py-2 text-sm border border-slate-300 rounded-md"
                  />
                </FormField>
                <FormField label="Built-up Area (Sq.Ft) / Age (Yrs)">
                  <div className="grid grid-cols-2 gap-2">
                    <input
                      type="number"
                      disabled={isReadOnly}
                      value={draft.properties[0].builtUpAreaSqFt}
                      onChange={(e) =>
                        setDraft((p) => ({
                          ...p,
                          properties: p.properties.map((pr, idx) =>
                            idx === 0 ? { ...pr, builtUpAreaSqFt: Number(e.target.value) } : pr
                          ),
                        }))
                      }
                      className="w-full px-2 py-2 text-sm font-mono border border-slate-300 rounded-md"
                    />
                    <input
                      type="number"
                      disabled={isReadOnly}
                      value={draft.properties[0].propertyAgeYears}
                      onChange={(e) =>
                        setDraft((p) => ({
                          ...p,
                          properties: p.properties.map((pr, idx) =>
                            idx === 0 ? { ...pr, propertyAgeYears: Number(e.target.value) } : pr
                          ),
                        }))
                      }
                      className="w-full px-2 py-2 text-sm font-mono border border-slate-300 rounded-md"
                    />
                  </div>
                </FormField>
                <FormField label="Declared Market Value (INR)">
                  <input
                    type="number"
                    disabled={isReadOnly}
                    value={draft.properties[0].declaredMarketValue}
                    onChange={(e) =>
                      setDraft((p) => ({
                        ...p,
                        properties: p.properties.map((pr, idx) =>
                          idx === 0 ? { ...pr, declaredMarketValue: Number(e.target.value) } : pr
                        ),
                      }))
                    }
                    className="w-full px-3 py-2 text-sm font-mono tabular-nums border border-slate-300 rounded-md"
                  />
                </FormField>
              </div>
            </div>
          )}
        </div>
      )}

      {/* SECTION 4: REFERENCES, PRIOR APPLICATION, FEES & VERSIONED CONSENT */}
      {section === 'DECLARATIONS' && (
        <div className="bg-white border border-slate-200 rounded-lg p-6 space-y-8">
          {/* Two Unrelated References */}
          <div>
            <h3 className="font-display text-sm font-semibold text-slate-900 mb-3">
              Two Unrelated References (Page 2 Requirement)
            </h3>
            <div className="grid grid-cols-1 lg:grid-cols-2 gap-6">
              {draft.references.map((ref, idx) => (
                <div key={idx} className="space-y-3 pb-4 lg:pb-0 border-b lg:border-b-0 border-slate-100">
                  <div className="text-xs font-semibold text-slate-700">Reference {idx + 1}</div>
                  <div className="grid grid-cols-2 gap-3">
                    <FormField label="Full Name *">
                      <input
                        disabled={isReadOnly}
                        value={ref.name}
                        onChange={(e) =>
                          setDraft((p) => ({
                            ...p,
                            references: p.references.map((r, i) => (i === idx ? { ...r, name: e.target.value } : r)),
                          }))
                        }
                        className="w-full px-3 py-2 text-sm border border-slate-300 rounded-md"
                      />
                    </FormField>
                    <FormField label="Mobile *">
                      <input
                        disabled={isReadOnly}
                        value={ref.mobile}
                        onChange={(e) =>
                          setDraft((p) => ({
                            ...p,
                            references: p.references.map((r, i) => (i === idx ? { ...r, mobile: e.target.value } : r)),
                          }))
                        }
                        className="w-full px-3 py-2 text-sm font-mono border border-slate-300 rounded-md"
                      />
                    </FormField>
                    <FormField label="State">
                      <input
                        disabled={isReadOnly}
                        value={ref.state}
                        onChange={(e) =>
                          setDraft((p) => ({
                            ...p,
                            references: p.references.map((r, i) => (i === idx ? { ...r, state: e.target.value } : r)),
                          }))
                        }
                        className="w-full px-3 py-2 text-sm border border-slate-300 rounded-md"
                      />
                    </FormField>
                    <FormField label="PIN Code">
                      <input
                        disabled={isReadOnly}
                        value={ref.pin}
                        onChange={(e) =>
                          setDraft((p) => ({
                            ...p,
                            references: p.references.map((r, i) => (i === idx ? { ...r, pin: e.target.value } : r)),
                          }))
                        }
                        className="w-full px-3 py-2 text-sm font-mono border border-slate-300 rounded-md"
                      />
                    </FormField>
                  </div>
                </div>
              ))}
            </div>
          </div>

          {/* Prior Application & Processing Fee Acknowledgement */}
          <div className="pt-6 border-t border-slate-200 grid grid-cols-1 lg:grid-cols-2 gap-8">
            <div className="space-y-3">
              <h3 className="font-display text-sm font-semibold text-slate-900">
                Prior Application Declaration
              </h3>
              <label className="flex items-center gap-2 text-sm text-slate-700">
                <input
                  type="checkbox"
                  disabled={isReadOnly}
                  checked={draft.priorLoanFacApplication}
                  onChange={(e) => setDraft((p) => ({ ...p, priorLoanFacApplication: e.target.checked }))}
                  className="rounded border-slate-300"
                />
                <span>Applicant or spouse has applied previously to LoanFAC Limited</span>
              </label>
              {draft.priorLoanFacApplication && (
                <input
                  disabled={isReadOnly}
                  value={draft.priorApplicationDetails}
                  onChange={(e) => setDraft((p) => ({ ...p, priorApplicationDetails: e.target.value }))}
                  placeholder="Enter prior application number and outcome"
                  className="w-full px-3 py-2 text-sm border border-slate-300 rounded-md"
                />
              )}
            </div>

            <div className="space-y-3">
              <h3 className="font-display text-sm font-semibold text-slate-900">
                Acknowledgement &amp; Processing Fee Record
              </h3>
              <div className="grid grid-cols-3 gap-3">
                <FormField label="Fee Amount (INR)">
                  <input
                    type="number"
                    disabled={isReadOnly}
                    value={draft.acknowledgement.processingFeeAmount}
                    onChange={(e) =>
                      setDraft((p) => ({
                        ...p,
                        acknowledgement: { ...p.acknowledgement, processingFeeAmount: Number(e.target.value) },
                      }))
                    }
                    className="w-full px-2.5 py-2 text-sm font-mono border border-slate-300 rounded-md"
                  />
                </FormField>
                <FormField label="Cheque / UTR Ref">
                  <input
                    disabled={isReadOnly}
                    value={draft.acknowledgement.chequeOrRefNumber}
                    onChange={(e) =>
                      setDraft((p) => ({
                        ...p,
                        acknowledgement: { ...p.acknowledgement, chequeOrRefNumber: e.target.value },
                      }))
                    }
                    className="w-full px-2.5 py-2 text-sm font-mono border border-slate-300 rounded-md"
                  />
                </FormField>
                <FormField label="Bank Name">
                  <input
                    disabled={isReadOnly}
                    value={draft.acknowledgement.feeBank}
                    onChange={(e) =>
                      setDraft((p) => ({
                        ...p,
                        acknowledgement: { ...p.acknowledgement, feeBank: e.target.value },
                      }))
                    }
                    className="w-full px-2.5 py-2 text-sm border border-slate-300 rounded-md"
                  />
                </FormField>
              </div>
            </div>
          </div>

          {/* Versioned Consent & Declarations (Section 14 & FR-INT-003) */}
          <div className="pt-6 border-t border-slate-200 space-y-3">
            <div className="flex items-center justify-between">
              <h3 className="font-display text-sm font-semibold text-slate-900">
                Versioned Customer Declarations &amp; Regulated Consents
              </h3>
              <span className="font-mono text-xs text-slate-500">
                Notice Version: {draft.consent.version} · Channel: {draft.consent.channel}
              </span>
            </div>

            <div className="space-y-2.5 text-sm text-slate-700">
              <label className="flex items-start gap-2.5">
                <input
                  type="checkbox"
                  disabled={isReadOnly}
                  checked={draft.consent.informationDeclarationAccepted}
                  onChange={(e) =>
                    setDraft((p) => ({
                      ...p,
                      consent: { ...p.consent, informationDeclarationAccepted: e.target.checked },
                    }))
                  }
                  className="mt-1 rounded border-slate-300"
                />
                <span>
                  I/We declare that all particulars provided in the LoanFAC Resident Indian Loan Application Form are true, complete, and accurate.
                </span>
              </label>

              <label className="flex items-start gap-2.5">
                <input
                  type="checkbox"
                  disabled={isReadOnly}
                  checked={draft.consent.bureauConsentAccepted}
                  onChange={(e) =>
                    setDraft((p) => ({
                      ...p,
                      consent: { ...p.consent, bureauConsentAccepted: e.target.checked },
                    }))
                  }
                  className="mt-1 rounded border-slate-300"
                />
                <span>
                  I/We authorise LoanFAC Limited to retrieve my/our credit history and credit score from approved Credit Information Companies (CICs) for underwriting.
                </span>
              </label>

              <label className="flex items-start gap-2.5">
                <input
                  type="checkbox"
                  disabled={isReadOnly}
                  checked={draft.consent.kycConsentAccepted}
                  onChange={(e) =>
                    setDraft((p) => ({
                      ...p,
                      consent: { ...p.consent, kycConsentAccepted: e.target.checked },
                    }))
                  }
                  className="mt-1 rounded border-slate-300"
                />
                <span>
                  I/We consent to PAN verification, CKYC registry retrieval, and permitted identity verification in compliance with RBI KYC/AML and DPDP controls.
                </span>
              </label>
            </div>

            {draft.consent.acceptedAt && (
              <div className="flex items-center gap-1.5 text-xs text-emerald-700 pt-1">
                <Check className="w-3.5 h-3.5" />
                <span>
                  Recorded by {draft.consent.acceptedBy} on {new Date(draft.consent.acceptedAt).toLocaleString()}
                </span>
              </div>
            )}
          </div>
        </div>
      )}
    </div>
  );
};

const FormField: React.FC<{ label: string; children: React.ReactNode }> = ({ label, children }) => (
  <div>
    <label className="block text-xs font-medium text-slate-600 mb-1">{label}</label>
    {children}
  </div>
);
