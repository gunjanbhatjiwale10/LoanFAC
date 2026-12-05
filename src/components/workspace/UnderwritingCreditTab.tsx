import React, { useState } from 'react';
import { AlertTriangle, Calculator, Play, RefreshCw, ShieldAlert } from 'lucide-react';
import { apiRequest } from '../../api/client';
import {
  USER_ROLE_LABELS,
  type ExternalCheckRecord,
  type LoanApplication,
  type ProductPolicyRule,
  type UserAccount,
} from '../../shared/types';
import {
  formatINR,
  generateAmortizationPreview,
  type EligibilityEvaluation,
} from '../../shared/calculations';

interface UnderwritingCreditTabProps {
  application: LoanApplication;
  policy: ProductPolicyRule;
  eligibility: EligibilityEvaluation;
  currentUser: UserAccount;
  onUpdated: () => Promise<void>;
}

const PROVIDERS: { key: ExternalCheckRecord['providerCategory']; label: string }[] = [
  { key: 'PAN_VERIFICATION', label: 'PAN Verification' },
  { key: 'CKYC', label: 'CKYC Registry' },
  { key: 'CREDIT_BUREAU', label: 'Credit Bureau Pull' },
  { key: 'BANK_ANALYSIS', label: 'Bank Statement Analysis' },
  { key: 'GST_MCA', label: 'GST / MCA Verification' },
];

export const UnderwritingCreditTab: React.FC<UnderwritingCreditTabProps> = ({
  application,
  policy,
  eligibility,
  currentUser,
  onUpdated,
}) => {
  const [partyIncomes, setPartyIncomes] = useState(
    application.parties.map((p) => ({
      id: p.id,
      fullName: p.fullName,
      declaredMonthlyIncome: p.declaredMonthlyIncome,
      declaredOtherIncome: p.declaredOtherIncome,
      assessedMonthlyIncome: p.assessedMonthlyIncome ?? p.declaredMonthlyIncome,
      assessedOtherIncome: p.assessedOtherIncome ?? p.declaredOtherIncome,
      assessmentRemarks: p.assessmentRemarks || '',
    }))
  );
  const [liabilities, setLiabilities] = useState(
    application.existingLoans.map((l) => ({
      id: l.id,
      loanType: l.loanType,
      institution: l.institution,
      declaredEmi: l.declaredEmi,
      assessedEmi: l.assessedEmi ?? l.declaredEmi,
      includeInFoir: l.includeInFoir,
    }))
  );
  const [recommendedAmount, setRecommendedAmount] = useState(
    application.creditAssessment.recommendedLoanAmount || application.requestedAmount
  );
  const [proposedRate, setProposedRate] = useState(
    application.creditAssessment.proposedInterestRatePct || policy.baseInterestRatePct
  );
  const [proposedTenure, setProposedTenure] = useState(
    application.creditAssessment.proposedTenureMonths || application.requestedTenureMonths
  );
  const [recommendation, setRecommendation] = useState(
    application.creditAssessment.recommendation || 'RECOMMEND_APPROVE'
  );
  const [recommendationNotes, setRecommendationNotes] = useState(
    application.creditAssessment.recommendationNotes || ''
  );

  const [decision, setDecision] = useState<'APPROVED' | 'CONDITIONAL_APPROVAL' | 'REFERRED' | 'REJECTED'>(
    'APPROVED'
  );
  const [decisionReason, setDecisionReason] = useState('');
  const [simulateTimeout, setSimulateTimeout] = useState(false);
  const [showAmortization, setShowAmortization] = useState(false);
  const [busy, setBusy] = useState<string | null>(null);
  const [feedback, setFeedback] = useState<{ type: 'ok' | 'err'; text: string } | null>(null);

  React.useEffect(() => {
    setPartyIncomes(
      application.parties.map((p) => ({
        id: p.id,
        fullName: p.fullName,
        declaredMonthlyIncome: p.declaredMonthlyIncome,
        declaredOtherIncome: p.declaredOtherIncome,
        assessedMonthlyIncome: p.assessedMonthlyIncome ?? p.declaredMonthlyIncome,
        assessedOtherIncome: p.assessedOtherIncome ?? p.declaredOtherIncome,
        assessmentRemarks: p.assessmentRemarks || '',
      }))
    );
    setLiabilities(
      application.existingLoans.map((l) => ({
        id: l.id,
        loanType: l.loanType,
        institution: l.institution,
        declaredEmi: l.declaredEmi,
        assessedEmi: l.assessedEmi ?? l.declaredEmi,
        includeInFoir: l.includeInFoir,
      }))
    );
    setRecommendedAmount(application.creditAssessment.recommendedLoanAmount || application.requestedAmount);
    setProposedRate(application.creditAssessment.proposedInterestRatePct || policy.baseInterestRatePct);
    setProposedTenure(application.creditAssessment.proposedTenureMonths || application.requestedTenureMonths);
  }, [application.id, application.updatedAt]);

  const isReadOnly = currentUser.role === 'AUDITOR';
  const amortizationRows = generateAmortizationPreview(recommendedAmount, proposedRate, proposedTenure, 12);

  const triggerIntegration = async (
    providerCategory: ExternalCheckRecord['providerCategory'],
    existingIdemKey?: string
  ) => {
    setFeedback(null);
    setBusy(providerCategory);
    try {
      const res = await apiRequest<{ check: ExternalCheckRecord; deduplicated?: boolean }>(
        `/api/applications/${application.id}/integrations`,
        {
          method: 'POST',
          body: {
            providerCategory,
            simulateFailure: existingIdemKey ? false : simulateTimeout,
            idempotencyKey: existingIdemKey,
          },
        }
      );
      setFeedback({
        type: res.check.status === 'SUCCESS' ? 'ok' : 'err',
        text: `${res.check.providerLabel}: ${res.check.summary}`,
      });
      await onUpdated();
    } catch (err) {
      setFeedback({ type: 'err', text: err instanceof Error ? err.message : 'Integration failed.' });
    } finally {
      setBusy(null);
    }
  };

  const saveAssessment = async () => {
    setFeedback(null);
    setBusy('SAVE_ASSESSMENT');
    try {
      await apiRequest(`/api/applications/${application.id}/assessment`, {
        method: 'PATCH',
        body: {
          partyAssessments: partyIncomes.map((p) => ({
            id: p.id,
            assessedMonthlyIncome: Number(p.assessedMonthlyIncome),
            assessedOtherIncome: Number(p.assessedOtherIncome),
            assessmentRemarks: p.assessmentRemarks,
          })),
          liabilityAssessments: liabilities.map((l) => ({
            id: l.id,
            assessedEmi: Number(l.assessedEmi),
            includeInFoir: l.includeInFoir,
          })),
          creditAssessment: {
            recommendedLoanAmount: Number(recommendedAmount),
            proposedInterestRatePct: Number(proposedRate),
            proposedTenureMonths: Number(proposedTenure),
            recommendation,
            recommendationNotes,
          },
        },
      });
      setFeedback({ type: 'ok', text: 'Assessed financials and credit recommendation saved.' });
      await onUpdated();
    } catch (err) {
      setFeedback({ type: 'err', text: err instanceof Error ? err.message : 'Failed to save assessment.' });
    } finally {
      setBusy(null);
    }
  };

  const recordCreditDecision = async (e: React.FormEvent) => {
    e.preventDefault();
    setFeedback(null);
    setBusy('DECISION');
    try {
      await apiRequest(`/api/applications/${application.id}/credit-decision`, {
        method: 'POST',
        body: { decision, reason: decisionReason },
      });
      setDecisionReason('');
      setFeedback({ type: 'ok', text: `Credit decision (${decision}) recorded and audited.` });
      await onUpdated();
    } catch (err) {
      setFeedback({ type: 'err', text: err instanceof Error ? err.message : 'Decision blocked.' });
    } finally {
      setBusy(null);
    }
  };

  return (
    <div className="space-y-6">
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

      {/* Eligibility & Policy Evaluation Strip (Section 8) */}
      <section className="bg-white border border-slate-200 rounded-lg">
        <div className="px-6 py-4 border-b border-slate-200 flex flex-wrap items-center justify-between gap-3">
          <div>
            <h2 className="font-display text-base font-semibold text-slate-900">
              Configurable Eligibility &amp; Underwriting Engine
            </h2>
            <p className="text-xs text-slate-500 mt-0.5">
              Policy Version: <span className="font-mono">{policy.version}</span> · Status:{' '}
              <span className={policy.status === 'APPROVED' ? 'text-emerald-700 font-medium' : 'text-amber-700 font-medium'}>
                {policy.status === 'APPROVED' ? 'Approved Policy' : 'Placeholder (Pending OD-002 Sign-off)'}
              </span>
              {' · '}Automated Final Approval: <span className="font-medium text-slate-800">Blocked (Human Oversight Mandatory)</span>
            </p>
          </div>
          <button
            type="button"
            onClick={() => setShowAmortization((v) => !v)}
            className="inline-flex items-center gap-1.5 px-3 py-1.5 text-xs font-medium text-slate-700 bg-white border border-slate-300 hover:bg-slate-50 rounded-md"
          >
            <Calculator className="w-3.5 h-3.5" />
            <span>{showAmortization ? 'Hide EMI Schedule' : 'View Reducing-Balance EMI Schedule'}</span>
          </button>
        </div>

        <div className="grid grid-cols-2 lg:grid-cols-5 divide-y lg:divide-y-0 lg:divide-x divide-slate-200">
          <MetricCell
            label="Calculated FOIR"
            value={`${eligibility.foirPct.toFixed(1)}%`}
            sub={`Policy Max: ${policy.maxFoirPct}%`}
            warn={eligibility.foirPct > policy.maxFoirPct}
          />
          <MetricCell
            label="Calculated LTV"
            value={`${eligibility.ltvPct.toFixed(1)}%`}
            sub={`Policy Max: ${policy.maxLtvPct}%`}
            warn={eligibility.ltvPct > policy.maxLtvPct}
          />
          <MetricCell
            label="Proposed Monthly EMI"
            value={formatINR(eligibility.proposedEmi)}
            sub={`${proposedRate}% p.a. · ${proposedTenure}m`}
          />
          <MetricCell
            label="Credit Bureau Score"
            value={application.creditAssessment.bureauScore ? String(application.creditAssessment.bureauScore) : 'Pending'}
            sub={`Policy Min: ${policy.minBureauScore}`}
            warn={
              application.creditAssessment.bureauScore !== null &&
              application.creditAssessment.bureauScore < policy.minBureauScore
            }
          />
          <MetricCell
            label="Age at Maturity"
            value={`${eligibility.applicantAgeAtMaturity} yrs`}
            sub={`Max ${eligibility.maxAllowedAgeAtMaturity} yrs · Auth: ${USER_ROLE_LABELS[eligibility.requiredApprovalRole]}`}
            warn={eligibility.applicantAgeAtMaturity > eligibility.maxAllowedAgeAtMaturity}
          />
        </div>

        {/* Deviations Alert List (FR-CRED-006) */}
        {eligibility.deviations.length > 0 && (
          <div className="px-6 py-4 border-t border-slate-200 bg-amber-50/40 space-y-2">
            <div className="flex items-center gap-2 text-xs font-semibold text-amber-900">
              <AlertTriangle className="w-4 h-4" />
              <span>
                {eligibility.deviations.length} Policy Deviation(s) Flagged — Routed to{' '}
                {USER_ROLE_LABELS[eligibility.requiredApprovalRole]}
              </span>
            </div>
            <div className="grid grid-cols-1 md:grid-cols-2 gap-2 text-xs">
              {eligibility.deviations.map((d) => (
                <div key={d.code} className="text-slate-700">
                  <span className="font-mono font-semibold text-amber-900">{d.code}</span> · {d.metric}:{' '}
                  <strong className="font-mono">{d.actual}</strong> vs {d.threshold} ({d.severity} · {d.requiredAuthority})
                </div>
              ))}
            </div>
          </div>
        )}

        {/* 12-Month Reducing-Balance Amortization Schedule (FR-CRED-003) */}
        {showAmortization && (
          <div className="px-6 py-4 border-t border-slate-200">
            <h3 className="text-xs font-semibold text-slate-700 mb-3">
              First 12 Months Reducing-Balance Amortization Preview ({formatINR(recommendedAmount)} @ {proposedRate}% for {proposedTenure} months)
            </h3>
            <div className="overflow-x-auto">
              <table className="w-full text-xs font-mono tabular-nums">
                <thead>
                  <tr className="border-b border-slate-200 text-slate-500">
                    <th className="text-left pb-2 font-medium">Month</th>
                    <th className="text-right pb-2 font-medium">Opening Principal</th>
                    <th className="text-right pb-2 font-medium">EMI</th>
                    <th className="text-right pb-2 font-medium">Principal</th>
                    <th className="text-right pb-2 font-medium">Interest</th>
                    <th className="text-right pb-2 font-medium">Closing Balance</th>
                  </tr>
                </thead>
                <tbody className="divide-y divide-slate-100">
                  {amortizationRows.map((row) => (
                    <tr key={row.month} className="h-8">
                      <td className="text-slate-600">{row.month}</td>
                      <td className="text-right">{formatINR(row.openingBalance)}</td>
                      <td className="text-right font-semibold">{formatINR(row.emi)}</td>
                      <td className="text-right text-emerald-700">{formatINR(row.principalComponent)}</td>
                      <td className="text-right text-slate-600">{formatINR(row.interestComponent)}</td>
                      <td className="text-right">{formatINR(row.closingBalance)}</td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          </div>
        )}
      </section>

      {/* External KYC, Bureau & Bank Analysis Integrations (FR-INT-001..006) */}
      <section className="bg-white border border-slate-200 rounded-lg p-6 space-y-4">
        <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-3">
          <div>
            <h3 className="font-display text-sm font-semibold text-slate-900">
              Regulated External Checks &amp; Sandbox Integration Adapters
            </h3>
            <p className="text-xs text-slate-500 mt-0.5">
              Requires recorded customer consent ({application.consent.version}). Supports idempotent retry on provider timeout.
            </p>
          </div>
          {!isReadOnly && (
            <label className="inline-flex items-center gap-2 text-xs text-slate-600">
              <input
                type="checkbox"
                checked={simulateTimeout}
                onChange={(e) => setSimulateTimeout(e.target.checked)}
                className="rounded border-slate-300"
              />
              <span>Simulate Provider Timeout (FR-INT-004)</span>
            </label>
          )}
        </div>

        {!isReadOnly && (
          <div className="flex flex-wrap gap-2">
            {PROVIDERS.map((p) => (
              <button
                key={p.key}
                type="button"
                disabled={busy === p.key}
                onClick={() => triggerIntegration(p.key)}
                className="inline-flex items-center gap-1.5 px-3 py-1.5 text-xs font-medium text-slate-700 bg-white border border-slate-300 hover:bg-slate-50 rounded-md"
              >
                <Play className="w-3 h-3 text-blue-700" />
                <span>{busy === p.key ? 'Running...' : p.label}</span>
              </button>
            ))}
          </div>
        )}

        <div className="overflow-x-auto">
          <table className="w-full text-xs">
            <thead>
              <tr className="border-b border-slate-200 text-slate-500">
                <th className="text-left pb-2 font-medium">Integration</th>
                <th className="text-left pb-2 font-medium">Request Ref &amp; Consent</th>
                <th className="text-left pb-2 font-medium">Outcome</th>
                <th className="text-left pb-2 font-medium">Summary</th>
                <th className="text-right pb-2 font-medium">Action</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-slate-100">
              {application.externalChecks.map((chk) => (
                <tr key={chk.id} className="h-10">
                  <td className="font-medium text-slate-900 pr-3">{chk.providerLabel}</td>
                  <td className="font-mono text-slate-600 pr-3">
                    {chk.requestRef} · {chk.consentVersion}
                  </td>
                  <td className="pr-3">
                    <span
                      className={`font-semibold ${
                        chk.status === 'SUCCESS' ? 'text-emerald-700' : 'text-red-700'
                      }`}
                    >
                      {chk.status} {chk.scoreOrOutcome ? `(${chk.scoreOrOutcome})` : ''}
                    </span>
                  </td>
                  <td className="text-slate-600 pr-3">{chk.summary}</td>
                  <td className="text-right whitespace-nowrap">
                    {!isReadOnly && chk.status !== 'SUCCESS' && (
                      <button
                        type="button"
                        onClick={() => triggerIntegration(chk.providerCategory, chk.idempotencyKey)}
                        className="inline-flex items-center gap-1 text-blue-700 hover:underline font-medium"
                      >
                        <RefreshCw className="w-3 h-3" />
                        <span>Safe Retry</span>
                      </button>
                    )}
                  </td>
                </tr>
              ))}
              {application.externalChecks.length === 0 && (
                <tr>
                  <td colSpan={5} className="py-4 text-center text-slate-500">
                    No external KYC or bureau checks triggered yet.
                  </td>
                </tr>
              )}
            </tbody>
          </table>
        </div>
      </section>

      {/* Declared vs Assessed Income & Credit Recommendation (FR-FIN-005) */}
      <section className="bg-white border border-slate-200 rounded-lg p-6 space-y-6">
        <div>
          <h3 className="font-display text-sm font-semibold text-slate-900">
            Declared vs. Assessed Income &amp; Liabilities (FR-FIN-005)
          </h3>
          <p className="text-xs text-slate-500 mt-0.5">
            Assessed underwriting values remain clearly distinguished from customer-declared form values.
          </p>
        </div>

        <div className="overflow-x-auto">
          <table className="w-full text-xs">
            <thead>
              <tr className="border-b border-slate-200 text-slate-500">
                <th className="text-left pb-2 font-medium">Party</th>
                <th className="text-right pb-2 font-medium">Declared Monthly</th>
                <th className="text-right pb-2 font-medium">Assessed Monthly</th>
                <th className="text-right pb-2 font-medium">Declared Other</th>
                <th className="text-right pb-2 font-medium">Assessed Other</th>
                <th className="text-left pb-2 pl-3 font-medium">Underwriter Remarks</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-slate-100">
              {partyIncomes.map((p, idx) => (
                <tr key={p.id}>
                  <td className="py-2 font-medium text-slate-900">{p.fullName}</td>
                  <td className="py-2 text-right font-mono tabular-nums text-slate-500">
                    {formatINR(p.declaredMonthlyIncome)}
                  </td>
                  <td className="py-2 text-right">
                    <input
                      type="number"
                      disabled={isReadOnly}
                      value={p.assessedMonthlyIncome}
                      onChange={(e) =>
                        setPartyIncomes((prev) =>
                          prev.map((x, i) =>
                            i === idx ? { ...x, assessedMonthlyIncome: Number(e.target.value) } : x
                          )
                        )
                      }
                      className="w-28 px-2 py-1 text-right font-mono border border-slate-300 rounded"
                    />
                  </td>
                  <td className="py-2 text-right font-mono tabular-nums text-slate-500">
                    {formatINR(p.declaredOtherIncome)}
                  </td>
                  <td className="py-2 text-right">
                    <input
                      type="number"
                      disabled={isReadOnly}
                      value={p.assessedOtherIncome}
                      onChange={(e) =>
                        setPartyIncomes((prev) =>
                          prev.map((x, i) =>
                            i === idx ? { ...x, assessedOtherIncome: Number(e.target.value) } : x
                          )
                        )
                      }
                      className="w-24 px-2 py-1 text-right font-mono border border-slate-300 rounded"
                    />
                  </td>
                  <td className="py-2 pl-3">
                    <input
                      disabled={isReadOnly}
                      value={p.assessmentRemarks}
                      onChange={(e) =>
                        setPartyIncomes((prev) =>
                          prev.map((x, i) =>
                            i === idx ? { ...x, assessmentRemarks: e.target.value } : x
                          )
                        )
                      }
                      placeholder="Income verification basis..."
                      className="w-full px-2 py-1 border border-slate-300 rounded"
                    />
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>

        {/* Proposed Terms & Credit Recommendation */}
        <div className="pt-5 border-t border-slate-200 grid grid-cols-1 md:grid-cols-4 gap-4">
          <div>
            <label className="block text-xs font-medium text-slate-600 mb-1">
              Recommended Loan Amount (INR)
            </label>
            <input
              type="number"
              disabled={isReadOnly}
              value={recommendedAmount}
              onChange={(e) => setRecommendedAmount(Number(e.target.value))}
              className="w-full px-3 py-2 text-sm font-mono border border-slate-300 rounded-md"
            />
          </div>
          <div>
            <label className="block text-xs font-medium text-slate-600 mb-1">
              Interest Rate (% p.a.)
            </label>
            <input
              type="number"
              step="0.05"
              disabled={isReadOnly}
              value={proposedRate}
              onChange={(e) => setProposedRate(Number(e.target.value))}
              className="w-full px-3 py-2 text-sm font-mono border border-slate-300 rounded-md"
            />
          </div>
          <div>
            <label className="block text-xs font-medium text-slate-600 mb-1">
              Proposed Tenure (Months)
            </label>
            <input
              type="number"
              disabled={isReadOnly}
              value={proposedTenure}
              onChange={(e) => setProposedTenure(Number(e.target.value))}
              className="w-full px-3 py-2 text-sm font-mono border border-slate-300 rounded-md"
            />
          </div>
          <div>
            <label className="block text-xs font-medium text-slate-600 mb-1">
              Credit Recommendation
            </label>
            <select
              disabled={isReadOnly}
              value={recommendation}
              onChange={(e) =>
                setRecommendation(e.target.value as NonNullable<LoanApplication['creditAssessment']['recommendation']>)
              }
              className="w-full px-3 py-2 text-sm bg-white border border-slate-300 rounded-md"
            >
              <option value="RECOMMEND_APPROVE">Recommend Approval</option>
              <option value="RECOMMEND_CONDITIONAL">Recommend Conditional Approval</option>
              <option value="REFER_DEVIATION">Refer for Deviation Approval</option>
              <option value="RECOMMEND_REJECT">Recommend Rejection</option>
            </select>
          </div>
        </div>

        <div className="flex flex-col sm:flex-row sm:items-center gap-3">
          <input
            disabled={isReadOnly}
            value={recommendationNotes}
            onChange={(e) => setRecommendationNotes(e.target.value)}
            placeholder="Credit Manager appraisal summary & rationale..."
            className="flex-1 px-3 py-2 text-sm border border-slate-300 rounded-md"
          />
          {!isReadOnly && (
            <button
              type="button"
              disabled={busy === 'SAVE_ASSESSMENT'}
              onClick={saveAssessment}
              className="px-4 py-2 text-xs font-medium text-white bg-[#0B1F3A] hover:bg-slate-800 rounded-md whitespace-nowrap"
            >
              {busy === 'SAVE_ASSESSMENT' ? 'Recalculating...' : 'Save Assessment & Recalculate'}
            </button>
          )}
        </div>
      </section>

      {/* Credit Decision Box with Maker-Checker & Authority Matrix Enforcement */}
      <section className="bg-white border border-slate-200 rounded-lg p-6 space-y-4">
        <div className="flex items-start justify-between gap-4">
          <div>
            <h3 className="font-display text-sm font-semibold text-slate-900">
              Credit Decision &amp; Authority Enforcement (FR-CRED-007 &amp; FR-WF-004)
            </h3>
            <p className="text-xs text-slate-500 mt-0.5">
              Requires independent Maker-Checker approver within Delegation of Authority (Your limit: ₹{currentUser.approvalLimitLakhs}L).
              Legal ({application.legalAssessment.status}) &amp; Technical ({application.technicalAssessment.status}) clearances must both be CLEARED for full approval.
            </p>
          </div>
          {application.creditAssessment.decision && (
            <div className="text-right text-xs">
              <div className="font-semibold text-emerald-700">
                Recorded: {application.creditAssessment.decision}
              </div>
              <div className="text-slate-500">
                by {application.creditAssessment.decisionByUserName}
              </div>
            </div>
          )}
        </div>

        {currentUser.role === 'SYSTEM_ADMIN' && (
          <div className="flex items-center gap-2 p-3 bg-slate-50 border border-slate-200 rounded-md text-xs text-slate-700">
            <ShieldAlert className="w-4 h-4 text-amber-700 shrink-0" />
            <span>
              Segregation of Duties: System Administrator holds zero automatic credit approval authority. Switch to Regional Manager or Credit Manager to record a decision.
            </span>
          </div>
        )}

        {!isReadOnly && (
          <form onSubmit={recordCreditDecision} className="grid grid-cols-1 md:grid-cols-12 gap-3 items-end">
            <div className="md:col-span-3">
              <label className="block text-xs font-medium text-slate-600 mb-1">Decision Outcome</label>
              <select
                value={decision}
                onChange={(e) => setDecision(e.target.value as typeof decision)}
                className="w-full px-3 py-2 text-sm bg-white border border-slate-300 rounded-md"
              >
                <option value="APPROVED">Approve</option>
                <option value="CONDITIONAL_APPROVAL">Conditional Approval</option>
                <option value="REFERRED">Refer / Rework</option>
                <option value="REJECTED">Reject</option>
              </select>
            </div>
            <div className="md:col-span-6">
              <label className="block text-xs font-medium text-slate-600 mb-1">
                Mandatory Decision Justification *
              </label>
              <input
                required
                value={decisionReason}
                onChange={(e) => setDecisionReason(e.target.value)}
                placeholder="Document credit rationale, deviation justification, or conditions..."
                className="w-full px-3 py-2 text-sm border border-slate-300 rounded-md"
              />
            </div>
            <div className="md:col-span-3">
              <button
                type="submit"
                disabled={busy === 'DECISION'}
                className="w-full px-4 py-2 text-xs font-medium text-white bg-blue-700 hover:bg-blue-800 rounded-md disabled:opacity-50"
              >
                {busy === 'DECISION' ? 'Recording...' : 'Record Credit Decision'}
              </button>
            </div>
          </form>
        )}
      </section>
    </div>
  );
};

const MetricCell: React.FC<{ label: string; value: string; sub: string; warn?: boolean }> = ({
  label,
  value,
  sub,
  warn,
}) => (
  <div className="p-4">
    <div className="text-xs text-slate-500">{label}</div>
    <div
      className={`font-mono tabular-nums text-xl font-bold mt-1 ${
        warn ? 'text-red-700' : 'text-slate-900'
      }`}
    >
      {value}
    </div>
    <div className="text-[11px] text-slate-500 mt-0.5">{sub}</div>
  </div>
);
