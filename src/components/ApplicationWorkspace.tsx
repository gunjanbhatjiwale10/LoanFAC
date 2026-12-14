import React, { useEffect, useState } from 'react';
import { ArrowLeft, GitBranch } from 'lucide-react';
import { apiRequest } from '../api/client';
import {
  APPLICATION_STATUS_LABELS,
  LOAN_PRODUCT_LABELS,
  USER_ROLE_LABELS,
  WORKFLOW_STAGES,
  type ApplicationStatus,
  type LoanApplication,
  type ProductPolicyRule,
  type UserAccount,
  type WorkflowStageId,
} from '../shared/types';
import { formatLakhsOrCrores, getSlaStatus, type EligibilityEvaluation } from '../shared/calculations';
import { ApplicationFormTab } from './workspace/ApplicationFormTab';
import { DocumentsOcrTab } from './workspace/DocumentsOcrTab';
import { UnderwritingCreditTab } from './workspace/UnderwritingCreditTab';
import { LegalTechnicalTab } from './workspace/LegalTechnicalTab';
import { SanctionDisbursementTab } from './workspace/SanctionDisbursementTab';

interface ApplicationWorkspaceProps {
  applicationId: string;
  currentUser: UserAccount;
  onBack: () => void;
  onPortfolioChanged: () => Promise<void>;
}

type WorkspaceTab = 'FORM' | 'DOCUMENTS' | 'CREDIT' | 'LEGAL_TECH' | 'SANCTION' | 'WORKFLOW';

interface CasePayload {
  application: LoanApplication;
  policy: ProductPolicyRule;
  eligibility: EligibilityEvaluation;
  completeness: {
    scorePct: number;
    missingFields: string[];
    missingMandatoryDocs: string[];
  };
}

export const ApplicationWorkspace: React.FC<ApplicationWorkspaceProps> = ({
  applicationId,
  currentUser,
  onBack,
  onPortfolioChanged,
}) => {
  const [payload, setPayload] = useState<CasePayload | null>(null);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState<string | null>(null);
  const [activeTab, setActiveTab] = useState<WorkspaceTab>('CREDIT');

  // Workflow manual transition form (FR-WF-005)
  const [targetStatus, setTargetStatus] = useState<ApplicationStatus>('REFERRED_REWORK');
  const [targetStage, setTargetStage] = useState<WorkflowStageId>(4);
  const [wfReason, setWfReason] = useState('');
  const [wfBusy, setWfBusy] = useState(false);

  const fetchCase = async () => {
    try {
      const res = await apiRequest<CasePayload>(`/api/applications/${applicationId}`);
      setPayload(res);
      setError(null);
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Unable to load application.');
    } finally {
      setLoading(false);
    }
  };

  useEffect(() => {
    setLoading(true);
    fetchCase();
  }, [applicationId, currentUser.id]);

  // If the product policy disables Legal & Technical dynamically, leave LEGAL_TECH tab automatically
  useEffect(() => {
    if (payload && !payload.policy.requireLegalTechnical && activeTab === 'LEGAL_TECH') {
      setActiveTab('CREDIT');
    }
  }, [payload, activeTab]);

  const handleUpdated = async () => {
    await fetchCase();
    await onPortfolioChanged();
  };

  const handleWorkflowTransition = async (e: React.FormEvent) => {
    e.preventDefault();
    setWfBusy(true);
    try {
      await apiRequest(`/api/applications/${applicationId}/workflow`, {
        method: 'POST',
        body: { toStatus: targetStatus, stageId: targetStage, reason: wfReason },
      });
      setWfReason('');
      await handleUpdated();
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Transition failed.');
    } finally {
      setWfBusy(false);
    }
  };

  if (loading) {
    return <div className="h-64 bg-white border border-slate-200 rounded-lg animate-pulse" />;
  }

  if (error || !payload) {
    return (
      <div className="bg-white border border-slate-200 rounded-lg p-8 space-y-4">
        <p className="text-sm text-red-700">{error || 'Application unavailable.'}</p>
        <button
          type="button"
          onClick={onBack}
          className="inline-flex items-center gap-1.5 text-xs font-medium text-blue-700 hover:underline"
        >
          <ArrowLeft className="w-3.5 h-3.5" />
          <span>Return to Applications Queue</span>
        </button>
      </div>
    );
  }

  const { application, policy, eligibility, completeness } = payload;
  const sla = getSlaStatus(application.slaDueAt);
  const openOcrCount = application.documents.reduce(
    (s, d) => s + d.ocrExtractions.filter((e) => e.mismatch && !e.resolved).length,
    0
  );

  // Dynamically filter Legal & Technical stages when policy.requireLegalTechnical = false
  const activeStages = WORKFLOW_STAGES.filter(
    (st) => policy.requireLegalTechnical || !st.isLegalTechnical
  );

  const tabs: [WorkspaceTab, string][] = [
    ['FORM', `Application Form (${completeness.scorePct}%)`],
    ['DOCUMENTS', `Documents & OCR${openOcrCount > 0 ? ` (${openOcrCount} mismatch)` : ''}`],
    [
      'CREDIT',
      `Financials & Credit${eligibility.hasPolicyDeviation ? ` (${eligibility.deviations.length} dev)` : ''}`,
    ],
    ...(policy.requireLegalTechnical
      ? ([
          [
            'LEGAL_TECH',
            `Legal (${application.legalAssessment.status}) & Technical (${application.technicalAssessment.status})`,
          ],
        ] as [WorkspaceTab, string][])
      : []),
    [
      'SANCTION',
      eligibility.sanctionLockedByDeviation ? 'Sanction (Locked)' : 'Sanction & Disbursement',
    ],
    ['WORKFLOW', `Workflow History (${application.workflowHistory.length})`],
  ];

  return (
    <div className="space-y-6">
      {/* Top Case Summary Strip */}
      <div className="bg-white border border-slate-200 rounded-lg p-6 space-y-5">
        <div className="flex flex-col lg:flex-row lg:items-start justify-between gap-4">
          <div className="space-y-1">
            <button
              type="button"
              onClick={onBack}
              className="inline-flex items-center gap-1 text-xs font-medium text-slate-500 hover:text-slate-900 mb-1"
            >
              <ArrowLeft className="w-3.5 h-3.5" />
              <span>Back to Applications</span>
            </button>
            <div className="flex flex-wrap items-baseline gap-3">
              <h1 className="font-display text-2xl font-bold text-slate-900">
                {application.parties[0]?.fullName || 'Unnamed Applicant'}
              </h1>
              <span className="font-mono text-sm font-semibold text-blue-700">{application.id}</span>
            </div>
            <div className="text-xs text-slate-500 flex flex-wrap items-center gap-2">
              <span>{LOAN_PRODUCT_LABELS[application.product]}</span>
              <span aria-hidden="true">·</span>
              <span className="font-mono tabular-nums font-medium text-slate-800">
                {formatLakhsOrCrores(application.requestedAmount)} / {application.requestedTenureMonths}m
              </span>
              <span aria-hidden="true">·</span>
              <span>
                {application.sourcingChannel} ({application.sourcingPartnerCode})
              </span>
              <span aria-hidden="true">·</span>
              <span>Branch: {application.branch}</span>
            </div>
          </div>

          <div className="flex flex-wrap items-center gap-6 text-xs">
            <div>
              <div className="text-slate-500">Status</div>
              <div
                className={`font-semibold mt-0.5 ${
                  application.status === 'REJECTED'
                    ? 'text-red-700'
                    : application.status === 'SANCTIONED' || application.status === 'DISBURSED'
                    ? 'text-emerald-700'
                    : 'text-slate-900'
                }`}
              >
                {APPLICATION_STATUS_LABELS[application.status]}
              </div>
            </div>
            <div>
              <div className="text-slate-500">FOIR / LTV</div>
              <div className="font-mono tabular-nums font-semibold text-slate-900 mt-0.5">
                {eligibility.foirPct.toFixed(1)}% /{' '}
                {eligibility.ltvPct !== null ? `${eligibility.ltvPct.toFixed(1)}%` : 'N/A'}
              </div>
            </div>
            <div>
              <div className="text-slate-500">Collateral Track</div>
              <div
                className={`font-semibold mt-0.5 ${
                  policy.requireLegalTechnical ? 'text-slate-900' : 'text-slate-500'
                }`}
              >
                {policy.requireLegalTechnical
                  ? `L: ${application.legalAssessment.status} · T: ${application.technicalAssessment.status}`
                  : 'Legal & Tech Bypassed'}
              </div>
            </div>
            {eligibility.hasPolicyDeviation && (
              <div>
                <div className="text-slate-500">Sanction Gate</div>
                <div
                  className={`font-semibold mt-0.5 ${
                    eligibility.sanctionLockedByDeviation ? 'text-red-700' : 'text-emerald-700'
                  }`}
                >
                  {eligibility.sanctionLockedByDeviation
                    ? `Locked (${USER_ROLE_LABELS[policy.deviationApprovalRole]})`
                    : 'Deviation Approved'}
                </div>
              </div>
            )}
            <div>
              <div className="text-slate-500">Stage SLA</div>
              <div
                className={`font-semibold mt-0.5 ${
                  sla.state === 'BREACHED'
                    ? 'text-red-700'
                    : sla.state === 'APPROACHING'
                    ? 'text-amber-700'
                    : 'text-emerald-700'
                }`}
              >
                {sla.label}
              </div>
            </div>
          </div>
        </div>

        {/* Dynamic Policy-Driven Stage Progress Bar */}
        <div className="pt-4 border-t border-slate-200 overflow-x-auto">
          <div className="flex items-center justify-between text-[11px] text-slate-500 mb-2">
            <span>
              Active Workflow Route ({activeStages.length} stages · Policy{' '}
              <span className="font-mono">{policy.version}</span>)
            </span>
            {!policy.requireLegalTechnical && (
              <span className="text-slate-600 font-medium">
                Stages 7 (Legal) &amp; 8 (Technical) automatically bypassed for {LOAN_PRODUCT_LABELS[application.product]}
              </span>
            )}
          </div>
          <div
            className={`grid gap-1.5 min-w-[760px] ${
              activeStages.length === 12 ? 'grid-cols-6 lg:grid-cols-12' : 'grid-cols-5 lg:grid-cols-10'
            }`}
          >
            {activeStages.map((st, idx) => {
              const done = application.currentStage > st.id;
              const current = application.currentStage === st.id;
              return (
                <div key={st.id} className="space-y-1">
                  <div
                    className={`h-1.5 rounded-full ${
                      done ? 'bg-emerald-600' : current ? 'bg-blue-700' : 'bg-slate-200'
                    }`}
                  />
                  <div
                    className={`text-[10px] leading-tight truncate ${
                      current ? 'font-semibold text-blue-800' : done ? 'text-slate-700' : 'text-slate-400'
                    }`}
                    title={`Step ${idx + 1}: ${st.name} (${st.owner})`}
                  >
                    {idx + 1}. {st.name}
                  </div>
                </div>
              );
            })}
          </div>
        </div>
      </div>

      {/* Workbench Navigation Tabs */}
      <div className="border-b border-slate-200 flex items-center gap-6 overflow-x-auto">
        {tabs.map(([key, label]) => (
          <button
            key={key}
            type="button"
            onClick={() => setActiveTab(key)}
            className={`pb-3 text-xs font-medium border-b-2 transition-colors whitespace-nowrap shrink-0 ${
              activeTab === key
                ? 'border-blue-700 text-blue-700'
                : 'border-transparent text-slate-600 hover:text-slate-900'
            }`}
          >
            {label}
          </button>
        ))}
      </div>

      {/* Active Tab Body */}
      {activeTab === 'FORM' && (
        <ApplicationFormTab
          application={application}
          policy={policy}
          completeness={completeness}
          currentUser={currentUser}
          onUpdated={handleUpdated}
        />
      )}

      {activeTab === 'DOCUMENTS' && (
        <DocumentsOcrTab
          application={application}
          currentUser={currentUser}
          onUpdated={handleUpdated}
        />
      )}

      {activeTab === 'CREDIT' && (
        <UnderwritingCreditTab
          application={application}
          policy={policy}
          eligibility={eligibility}
          currentUser={currentUser}
          onUpdated={handleUpdated}
        />
      )}

      {activeTab === 'LEGAL_TECH' && policy.requireLegalTechnical && (
        <LegalTechnicalTab
          application={application}
          currentUser={currentUser}
          onUpdated={handleUpdated}
        />
      )}

      {activeTab === 'SANCTION' && (
        <SanctionDisbursementTab
          application={application}
          policy={policy}
          eligibility={eligibility}
          currentUser={currentUser}
          onUpdated={handleUpdated}
        />
      )}

      {activeTab === 'WORKFLOW' && (
        <div className="space-y-6">
          {currentUser.role !== 'AUDITOR' && (
            <form
              onSubmit={handleWorkflowTransition}
              className="bg-white border border-slate-200 rounded-lg p-6 space-y-4"
            >
              <div className="flex items-center gap-2 text-sm font-semibold text-slate-900">
                <GitBranch className="w-4 h-4 text-blue-700" />
                <span>Controlled Stage Transition / Rework / Return / Cancel (FR-WF-005)</span>
              </div>
              <div className="grid grid-cols-1 md:grid-cols-12 gap-3 items-end">
                <div className="md:col-span-3">
                  <label className="block text-xs font-medium text-slate-600 mb-1">Target Status</label>
                  <select
                    value={targetStatus}
                    onChange={(e) => setTargetStatus(e.target.value as ApplicationStatus)}
                    className="w-full px-3 py-2 text-sm bg-white border border-slate-300 rounded-md"
                  >
                    {Object.entries(APPLICATION_STATUS_LABELS).map(([k, lbl]) => (
                      <option key={k} value={k}>
                        {lbl}
                      </option>
                    ))}
                  </select>
                </div>
                <div className="md:col-span-2">
                  <label className="block text-xs font-medium text-slate-600 mb-1">Target Stage</label>
                  <select
                    value={targetStage}
                    onChange={(e) => setTargetStage(Number(e.target.value) as WorkflowStageId)}
                    className="w-full px-3 py-2 text-sm bg-white border border-slate-300 rounded-md"
                  >
                    {activeStages.map((st) => (
                      <option key={st.id} value={st.id}>
                        {st.id}. {st.name}
                      </option>
                    ))}
                  </select>
                </div>
                <div className="md:col-span-5">
                  <label className="block text-xs font-medium text-slate-600 mb-1">Mandatory Reason *</label>
                  <input
                    required
                    value={wfReason}
                    onChange={(e) => setWfReason(e.target.value)}
                    placeholder="Reason for routing, rework, hold, or withdrawal..."
                    className="w-full px-3 py-2 text-sm border border-slate-300 rounded-md"
                  />
                </div>
                <div className="md:col-span-2">
                  <button
                    type="submit"
                    disabled={wfBusy}
                    className="w-full px-3 py-2 text-xs font-medium text-white bg-[#0B1F3A] hover:bg-slate-800 rounded-md"
                  >
                    Apply Transition
                  </button>
                </div>
              </div>
            </form>
          )}

          <section className="bg-white border border-slate-200 rounded-lg p-6">
            <h3 className="font-display text-sm font-semibold text-slate-900 mb-4">
              Complete Task &amp; Transition History (FR-WF-007)
            </h3>
            <div className="divide-y divide-slate-100 text-xs">
              {application.workflowHistory.map((h) => (
                <div key={h.id} className="py-3 flex flex-col sm:flex-row sm:items-center justify-between gap-2">
                  <div>
                    <span className="font-semibold text-slate-900">{h.action}</span>
                    <span className="text-slate-300 mx-2">·</span>
                    <span className="font-mono text-slate-600">
                      {h.fromStatus} → {h.toStatus} (Stage {h.stageId})
                    </span>
                    <p className="text-slate-600 mt-0.5">{h.reason}</p>
                  </div>
                  <div className="text-right text-slate-500 whitespace-nowrap font-mono">
                    <div>
                      {h.actorName} ({USER_ROLE_LABELS[h.actorRole]})
                    </div>
                    <div>{new Date(h.timestamp).toLocaleString()}</div>
                  </div>
                </div>
              ))}
              {application.workflowHistory.length === 0 && (
                <p className="py-4 text-slate-500">No workflow transitions recorded yet.</p>
              )}
            </div>
          </section>
        </div>
      )}
    </div>
  );
};
