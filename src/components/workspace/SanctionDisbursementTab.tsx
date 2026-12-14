import React, { useState } from 'react';
import { CheckCircle2, FileCheck2, IndianRupee, Lock, Printer } from 'lucide-react';
import { apiRequest } from '../../api/client';
import {
  LOAN_PRODUCT_LABELS,
  USER_ROLE_LABELS,
  type LoanApplication,
  type ProductPolicyRule,
  type UserAccount,
} from '../../shared/types';
import { formatINR, type EligibilityEvaluation } from '../../shared/calculations';

interface SanctionDisbursementTabProps {
  application: LoanApplication;
  policy: ProductPolicyRule;
  eligibility: EligibilityEvaluation;
  currentUser: UserAccount;
  onUpdated: () => Promise<void>;
}

export const SanctionDisbursementTab: React.FC<SanctionDisbursementTabProps> = ({
  application,
  policy,
  eligibility,
  currentUser,
  onUpdated,
}) => {
  const [showLetter, setShowLetter] = useState(false);
  const [trancheAmount, setTrancheAmount] = useState('');
  const [beneficiaryName, setBeneficiaryName] = useState(application.parties[0]?.fullName || '');
  const [beneficiaryBank, setBeneficiaryBank] = useState(application.bankAccounts[0]?.bankName || '');
  const [beneficiaryAccountNumber, setBeneficiaryAccountNumber] = useState('');
  const [ifscCode, setIfscCode] = useState('HDFC0000241');
  const [paymentMode, setPaymentMode] = useState<'RTGS' | 'NEFT' | 'DD'>('RTGS');
  const [remarks, setRemarks] = useState('');
  const [busy, setBusy] = useState<string | null>(null);
  const [feedback, setFeedback] = useState<{ type: 'ok' | 'err'; text: string } | null>(null);

  const isReadOnly = currentUser.role === 'AUDITOR';
  const sanction = application.sanction;
  const totalDisbursed = application.disbursements
    .filter((d) => d.status === 'DISBURSED')
    .reduce((s, d) => s + d.amount, 0);
  const remainingBalance = sanction ? Math.max(0, sanction.sanctionedAmount - totalDisbursed) : 0;

  const openPrecedents = sanction
    ? sanction.conditions.filter((c) => c.type === 'PRECEDENT' && c.status === 'OPEN').length
    : 0;

  const handleGenerateSanction = async () => {
    setFeedback(null);
    setBusy('SANCTION');
    try {
      await apiRequest(`/api/applications/${application.id}/sanction`, { method: 'POST', body: {} });
      setFeedback({ type: 'ok', text: 'Sanction record and versioned sanction letter generated.' });
      await onUpdated();
    } catch (err) {
      setFeedback({ type: 'err', text: err instanceof Error ? err.message : 'Sanction generation blocked.' });
    } finally {
      setBusy(null);
    }
  };

  const handleConditionStatus = async (condId: string, status: 'OPEN' | 'COMPLETED' | 'WAIVED') => {
    setFeedback(null);
    setBusy(condId);
    try {
      await apiRequest(`/api/applications/${application.id}/sanction/conditions/${condId}`, {
        method: 'PATCH',
        body: { status },
      });
      await onUpdated();
    } catch (err) {
      setFeedback({ type: 'err', text: err instanceof Error ? err.message : 'Condition update failed.' });
    } finally {
      setBusy(null);
    }
  };

  const handleCreateTranche = async (e: React.FormEvent) => {
    e.preventDefault();
    setFeedback(null);
    setBusy('TRANCHE');
    try {
      await apiRequest(`/api/applications/${application.id}/disbursements`, {
        method: 'POST',
        body: {
          amount: Number(trancheAmount),
          beneficiaryName,
          beneficiaryBank,
          beneficiaryAccountNumber,
          ifscCode,
          paymentMode,
          remarks,
        },
      });
      setTrancheAmount('');
      setRemarks('');
      setFeedback({
        type: 'ok',
        text: 'Disbursement tranche instruction prepared. Pending independent Finance Manager approval.',
      });
      await onUpdated();
    } catch (err) {
      setFeedback({ type: 'err', text: err instanceof Error ? err.message : 'Disbursement blocked.' });
    } finally {
      setBusy(null);
    }
  };

  const handleApproveTranche = async (trancheId: string, action: 'DISBURSED' | 'REJECTED') => {
    setFeedback(null);
    setBusy(trancheId);
    try {
      await apiRequest(`/api/applications/${application.id}/disbursements/${trancheId}/approve`, {
        method: 'PATCH',
        body: { action },
      });
      setFeedback({ type: 'ok', text: `Disbursement tranche marked ${action}.` });
      await onUpdated();
    } catch (err) {
      setFeedback({ type: 'err', text: err instanceof Error ? err.message : 'Approval blocked.' });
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

      {/* Sanction Generation or Summary */}
      {!sanction ? (
        <div className="bg-white border border-slate-200 rounded-lg p-8 text-center space-y-3">
          {eligibility.sanctionLockedByDeviation ? (
            <Lock className="w-8 h-8 text-red-700 mx-auto" />
          ) : (
            <FileCheck2 className="w-8 h-8 text-slate-400 mx-auto" />
          )}
          <h3 className="font-display text-base font-semibold text-slate-900">
            {eligibility.sanctionLockedByDeviation
              ? 'Sanction Locked by Policy Deviation'
              : 'Sanction Not Yet Issued'}
          </h3>
          {eligibility.sanctionLockedByDeviation ? (
            <p className="text-xs text-red-700 max-w-lg mx-auto">
              This application breaches active policy_rules thresholds ({eligibility.deviations.map((d) => d.code).join(', ')}). Sanction issuance is locked until{' '}
              <strong>{USER_ROLE_LABELS[policy.deviationApprovalRole]}</strong> logs a mitigant and approves the policy deviation in the Financials &amp; Credit tab.
            </p>
          ) : (
            <p className="text-xs text-slate-600 max-w-md mx-auto">
              A formal Sanction Record can be generated once an Authorised Credit Approver records an Approved or Conditional Approval decision (Current status: {application.status}).
            </p>
          )}
          {!isReadOnly && (
            <button
              type="button"
              disabled={busy === 'SANCTION' || eligibility.sanctionLockedByDeviation}
              onClick={handleGenerateSanction}
              className="mt-2 inline-flex items-center gap-2 px-4 py-2 text-xs font-medium text-white bg-blue-700 hover:bg-blue-800 rounded-md disabled:opacity-40 disabled:cursor-not-allowed"
            >
              <span>{busy === 'SANCTION' ? 'Generating...' : 'Generate Sanction Record & Letter'}</span>
            </button>
          )}
        </div>
      ) : (
        <>
          {/* Sanction Terms Header */}
          <section className="bg-white border border-slate-200 rounded-lg">
            <div className="px-6 py-4 border-b border-slate-200 flex flex-wrap items-center justify-between gap-4">
              <div>
                <h2 className="font-display text-base font-semibold text-slate-900">
                  Sanction {sanction.sanctionNumber}
                </h2>
                <p className="text-xs text-slate-500 mt-0.5">
                  Template: <span className="font-mono">{sanction.templateVersion}</span> · Issued by {sanction.issuedBy} · Validity: {sanction.validityDays} days
                </p>
              </div>
              <button
                type="button"
                onClick={() => setShowLetter((v) => !v)}
                className="inline-flex items-center gap-1.5 px-3.5 py-1.5 text-xs font-medium text-slate-700 bg-white border border-slate-300 hover:bg-slate-50 rounded-md"
              >
                <Printer className="w-3.5 h-3.5" />
                <span>{showLetter ? 'Hide Sanction Letter' : 'Preview Sanction Letter'}</span>
              </button>
            </div>

            <div className="grid grid-cols-2 lg:grid-cols-4 divide-y lg:divide-y-0 lg:divide-x divide-slate-200">
              <div className="p-4">
                <div className="text-xs text-slate-500">Sanctioned Amount</div>
                <div className="font-mono tabular-nums text-xl font-bold text-slate-900 mt-1">
                  {formatINR(sanction.sanctionedAmount)}
                </div>
              </div>
              <div className="p-4">
                <div className="text-xs text-slate-500">ROI &amp; Tenure</div>
                <div className="font-mono tabular-nums text-xl font-bold text-slate-900 mt-1">
                  {sanction.interestRatePct}% · {sanction.tenureMonths}m
                </div>
                <div className="text-xs font-mono text-slate-500 mt-0.5">
                  EMI: {formatINR(sanction.emiAmount)}/mo
                </div>
              </div>
              <div className="p-4">
                <div className="text-xs text-slate-500">Cumulative Disbursed</div>
                <div className="font-mono tabular-nums text-xl font-bold text-emerald-700 mt-1">
                  {formatINR(totalDisbursed)}
                </div>
              </div>
              <div className="p-4">
                <div className="text-xs text-slate-500">Undisbursed Balance</div>
                <div className="font-mono tabular-nums text-xl font-bold text-slate-900 mt-1">
                  {formatINR(remainingBalance)}
                </div>
              </div>
            </div>

            {/* Formal Sanction Letter Preview (FR-DIS-002) */}
            {showLetter && (
              <div className="p-8 border-t border-slate-200 bg-slate-50/70">
                <div className="max-w-3xl mx-auto bg-white border border-slate-300 p-8 space-y-5 text-sm text-slate-800">
                  <div className="flex items-start justify-between border-b border-slate-200 pb-4">
                    <div>
                      <div className="font-display text-lg font-bold text-[#0B1F3A]">LOANFAC LIMITED</div>
                      <div className="text-xs text-slate-500">Loan Origination &amp; Credit Operations</div>
                    </div>
                    <div className="text-right text-xs font-mono text-slate-600">
                      <div>Ref: {sanction.sanctionNumber}</div>
                      <div>Date: {new Date(sanction.issuedAt).toLocaleDateString('en-IN')}</div>
                      <div>Template: {sanction.templateVersion}</div>
                    </div>
                  </div>
                  <p>
                    Dear <strong>{application.parties[0]?.fullName}</strong>,
                  </p>
                  <p className="leading-relaxed">
                    With reference to your Loan Application <strong>{application.id}</strong> for{' '}
                    <strong>{LOAN_PRODUCT_LABELS[application.product]}</strong>, we are pleased to inform you that LoanFAC Limited has sanctioned a credit facility of{' '}
                    <strong className="font-mono">{formatINR(sanction.sanctionedAmount)}</strong> at an interest rate of{' '}
                    <strong className="font-mono">{sanction.interestRatePct}% p.a.</strong> (reducing balance) repayable over{' '}
                    <strong className="font-mono">{sanction.tenureMonths} monthly instalments</strong> of{' '}
                    <strong className="font-mono">{formatINR(sanction.emiAmount)}</strong>, subject to completion of the conditions precedent and subsequent listed below.
                  </p>
                  <div className="text-xs text-slate-600 pt-2 border-t border-slate-200">
                    Authorised Signatory: {sanction.issuedBy} · Valid for {sanction.validityDays} calendar days from date of issue.
                  </div>
                </div>
              </div>
            )}
          </section>

          {/* Conditions Precedent & Subsequent (FR-DIS-003) */}
          <section className="bg-white border border-slate-200 rounded-lg p-6 space-y-4">
            <div className="flex items-center justify-between">
              <div>
                <h3 className="font-display text-sm font-semibold text-slate-900">
                  Sanction Conditions Precedent &amp; Subsequent
                </h3>
                <p className="text-xs text-slate-500 mt-0.5">
                  All Conditions Precedent must be Completed or Waived before disbursement can proceed (FR-DIS-006).
                </p>
              </div>
              <span
                className={`text-xs font-semibold ${
                  openPrecedents === 0 ? 'text-emerald-700' : 'text-amber-700'
                }`}
              >
                {openPrecedents === 0
                  ? 'Pre-Disbursement Gate: Cleared'
                  : `${openPrecedents} Mandatory Precedent Open`}
              </span>
            </div>

            <div className="divide-y divide-slate-100">
              {sanction.conditions.map((c) => (
                <div key={c.id} className="py-3 flex flex-col sm:flex-row sm:items-center justify-between gap-3 text-xs">
                  <div>
                    <span className="font-semibold text-slate-900">{c.type}</span>
                    <span className="text-slate-300 mx-1.5">·</span>
                    <span className="text-slate-800">{c.description}</span>
                    <div className="text-slate-500 mt-0.5">
                      Owner: {USER_ROLE_LABELS[c.ownerRole]}
                      {c.completedBy ? ` · ${c.status} by ${c.completedBy}` : ''}
                    </div>
                  </div>
                  <div className="flex items-center gap-2 shrink-0">
                    <span
                      className={`font-semibold ${
                        c.status === 'COMPLETED'
                          ? 'text-emerald-700'
                          : c.status === 'WAIVED'
                          ? 'text-slate-500'
                          : 'text-amber-700'
                      }`}
                    >
                      {c.status}
                    </span>
                    {!isReadOnly && c.status === 'OPEN' && (
                      <button
                        type="button"
                        disabled={busy === c.id}
                        onClick={() => handleConditionStatus(c.id, 'COMPLETED')}
                        className="inline-flex items-center gap-1 px-2.5 py-1 text-xs font-medium text-white bg-emerald-700 hover:bg-emerald-800 rounded"
                      >
                        <CheckCircle2 className="w-3 h-3" />
                        <span>Mark Completed</span>
                      </button>
                    )}
                  </div>
                </div>
              ))}
            </div>
          </section>

          {/* Disbursement Tranches & Finance Manager Maker-Checker (FR-DIS-004..006) */}
          <section className="bg-white border border-slate-200 rounded-lg p-6 space-y-6">
            <div>
              <h3 className="font-display text-sm font-semibold text-slate-900">
                Disbursement Schedule &amp; Payment Controls
              </h3>
              <p className="text-xs text-slate-500 mt-0.5">
                Supports single or partial tranches up to the sanctioned limit. Disbursement Executive prepares; Finance Manager authorises release (Maker-Checker).
              </p>
            </div>

            {/* Existing Tranches */}
            <div className="overflow-x-auto">
              <table className="w-full text-xs">
                <thead>
                  <tr className="border-b border-slate-200 text-slate-500">
                    <th className="text-left pb-2 font-medium">Tranche</th>
                    <th className="text-left pb-2 font-medium">Beneficiary &amp; Bank</th>
                    <th className="text-left pb-2 font-medium">Payment Ref</th>
                    <th className="text-right pb-2 font-medium">Amount</th>
                    <th className="text-left pb-2 pl-4 font-medium">Maker / Checker Status</th>
                    <th className="text-right pb-2 font-medium">Authorise</th>
                  </tr>
                </thead>
                <tbody className="divide-y divide-slate-100">
                  {application.disbursements.map((d) => (
                    <tr key={d.id} className="h-12">
                      <td className="font-mono font-semibold text-slate-900">#{d.trancheNumber}</td>
                      <td>
                        <div className="font-medium text-slate-900">{d.beneficiaryName}</div>
                        <div className="text-slate-500 font-mono">
                          {d.beneficiaryBank} · A/c {d.beneficiaryAccountNumber} · {d.ifscCode}
                        </div>
                      </td>
                      <td className="font-mono text-slate-700">
                        {d.paymentMode} · {d.paymentReference}
                      </td>
                      <td className="text-right font-mono tabular-nums font-semibold text-slate-900">
                        {formatINR(d.amount)}
                      </td>
                      <td className="pl-4">
                        <div
                          className={`font-semibold ${
                            d.status === 'DISBURSED'
                              ? 'text-emerald-700'
                              : d.status === 'REJECTED'
                              ? 'text-red-700'
                              : 'text-amber-700'
                          }`}
                        >
                          {d.status}
                        </div>
                        <div className="text-[11px] text-slate-500">
                          Prepared: {d.createdByName}
                          {d.approvedByName ? ` · Approved: ${d.approvedByName}` : ''}
                        </div>
                      </td>
                      <td className="text-right whitespace-nowrap">
                        {!isReadOnly && d.status === 'PENDING_FINANCE_APPROVAL' && (
                          <div className="inline-flex items-center gap-2">
                            <button
                              type="button"
                              disabled={busy === d.id}
                              onClick={() => handleApproveTranche(d.id, 'DISBURSED')}
                              className="px-2.5 py-1 text-xs font-medium text-white bg-emerald-700 hover:bg-emerald-800 rounded"
                            >
                              Approve Release
                            </button>
                            <button
                              type="button"
                              disabled={busy === d.id}
                              onClick={() => handleApproveTranche(d.id, 'REJECTED')}
                              className="px-2.5 py-1 text-xs font-medium text-red-700 bg-red-50 border border-red-200 rounded"
                            >
                              Reject
                            </button>
                          </div>
                        )}
                      </td>
                    </tr>
                  ))}
                  {application.disbursements.length === 0 && (
                    <tr>
                      <td colSpan={6} className="py-4 text-center text-slate-500">
                        No disbursement tranches recorded yet.
                      </td>
                    </tr>
                  )}
                </tbody>
              </table>
            </div>

            {/* New Disbursement Instruction Form */}
            {!isReadOnly && remainingBalance > 0 && (
              <form onSubmit={handleCreateTranche} className="pt-5 border-t border-slate-200 space-y-4">
                <div className="flex items-center gap-2 text-xs font-semibold text-slate-900">
                  <IndianRupee className="w-4 h-4 text-blue-700" />
                  <span>Prepare New Disbursement Tranche (Max Available: {formatINR(remainingBalance)})</span>
                </div>
                <div className="grid grid-cols-1 md:grid-cols-3 gap-3">
                  <input
                    type="number"
                    required
                    min={10000}
                    max={remainingBalance}
                    value={trancheAmount}
                    onChange={(e) => setTrancheAmount(e.target.value)}
                    placeholder={`Amount (up to ${remainingBalance})`}
                    className="px-3 py-2 text-sm font-mono border border-slate-300 rounded-md"
                  />
                  <input
                    required
                    value={beneficiaryName}
                    onChange={(e) => setBeneficiaryName(e.target.value)}
                    placeholder="Beneficiary Name"
                    className="px-3 py-2 text-sm border border-slate-300 rounded-md"
                  />
                  <input
                    required
                    value={beneficiaryBank}
                    onChange={(e) => setBeneficiaryBank(e.target.value)}
                    placeholder="Beneficiary Bank Name"
                    className="px-3 py-2 text-sm border border-slate-300 rounded-md"
                  />
                  <input
                    required
                    value={beneficiaryAccountNumber}
                    onChange={(e) => setBeneficiaryAccountNumber(e.target.value)}
                    placeholder="Beneficiary Account Number"
                    className="px-3 py-2 text-sm font-mono border border-slate-300 rounded-md"
                  />
                  <div className="grid grid-cols-2 gap-2">
                    <input
                      required
                      value={ifscCode}
                      onChange={(e) => setIfscCode(e.target.value.toUpperCase())}
                      placeholder="IFSC Code"
                      className="px-2.5 py-2 text-sm font-mono uppercase border border-slate-300 rounded-md"
                    />
                    <select
                      value={paymentMode}
                      onChange={(e) => setPaymentMode(e.target.value as 'RTGS' | 'NEFT' | 'DD')}
                      className="px-2.5 py-2 text-sm bg-white border border-slate-300 rounded-md"
                    >
                      <option value="RTGS">RTGS</option>
                      <option value="NEFT">NEFT</option>
                      <option value="DD">DD</option>
                    </select>
                  </div>
                  <button
                    type="submit"
                    disabled={busy === 'TRANCHE'}
                    className="px-4 py-2 text-xs font-medium text-white bg-blue-700 hover:bg-blue-800 rounded-md disabled:opacity-50"
                  >
                    {busy === 'TRANCHE' ? 'Preparing...' : 'Prepare Tranche for Finance Approval'}
                  </button>
                </div>
              </form>
            )}
          </section>
        </>
      )}
    </div>
  );
};
