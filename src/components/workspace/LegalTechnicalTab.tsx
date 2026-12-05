import React, { useState } from 'react';
import { Building2, Scale } from 'lucide-react';
import { apiRequest } from '../../api/client';
import type { LegalAssessment, LoanApplication, TechnicalAssessment, UserAccount } from '../../shared/types';
import { formatINR } from '../../shared/calculations';

interface LegalTechnicalTabProps {
  application: LoanApplication;
  currentUser: UserAccount;
  onUpdated: () => Promise<void>;
}

export const LegalTechnicalTab: React.FC<LegalTechnicalTabProps> = ({
  application,
  currentUser,
  onUpdated,
}) => {
  const [legal, setLegal] = useState<LegalAssessment>(application.legalAssessment);
  const [tech, setTech] = useState<TechnicalAssessment>(application.technicalAssessment);
  const [busy, setBusy] = useState<'LEGAL' | 'TECH' | null>(null);
  const [feedback, setFeedback] = useState<{ type: 'ok' | 'err'; text: string } | null>(null);

  React.useEffect(() => {
    setLegal(application.legalAssessment);
    setTech(application.technicalAssessment);
  }, [application.id, application.updatedAt]);

  const canEditLegal = ['LEGAL_EXECUTIVE', 'OPERATIONS_MANAGER'].includes(currentUser.role);
  const canEditTech = ['TECHNICAL_EXECUTIVE', 'OPERATIONS_MANAGER'].includes(currentUser.role);

  const saveLegal = async (e: React.FormEvent) => {
    e.preventDefault();
    setFeedback(null);
    setBusy('LEGAL');
    try {
      await apiRequest(`/api/applications/${application.id}/legal`, {
        method: 'PATCH',
        body: legal,
      });
      setFeedback({ type: 'ok', text: `Independent Legal Assessment updated (${legal.status}).` });
      await onUpdated();
    } catch (err) {
      setFeedback({ type: 'err', text: err instanceof Error ? err.message : 'Failed to update legal assessment.' });
    } finally {
      setBusy(null);
    }
  };

  const saveTech = async (e: React.FormEvent) => {
    e.preventDefault();
    setFeedback(null);
    setBusy('TECH');
    try {
      await apiRequest(`/api/applications/${application.id}/technical`, {
        method: 'PATCH',
        body: tech,
      });
      setFeedback({ type: 'ok', text: `Independent Technical Valuation updated (${tech.status}).` });
      await onUpdated();
    } catch (err) {
      setFeedback({ type: 'err', text: err instanceof Error ? err.message : 'Failed to update technical valuation.' });
    } finally {
      setBusy(null);
    }
  };

  return (
    <div className="space-y-6">
      <div className="bg-white border border-slate-200 rounded-lg px-5 py-3.5 text-xs text-slate-600">
        <strong className="text-slate-900">Parallel Track Control (FR-LT-005):</strong> Legal and Technical assessments execute independently in parallel. One clearance can never silently substitute for the other.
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

      <div className="grid grid-cols-1 lg:grid-cols-2 gap-6 items-stretch">
        {/* Independent Legal Assessment Panel */}
        <form
          onSubmit={saveLegal}
          className="bg-white border border-slate-200 rounded-lg p-6 flex flex-col justify-between space-y-5"
        >
          <div className="space-y-4">
            <div className="flex items-start justify-between border-b border-slate-200 pb-3">
              <div className="flex items-center gap-2">
                <Scale className="w-4 h-4 text-[#0B1F3A]" />
                <div>
                  <h3 className="font-display text-sm font-semibold text-slate-900">
                    Stage 7: Legal Assessment &amp; Title Opinion
                  </h3>
                  <p className="text-xs text-slate-500">
                    Assigned: {legal.assignedUserName} · SLA: {new Date(legal.slaDueAt).toLocaleDateString()}
                  </p>
                </div>
              </div>
              <span
                className={`text-xs font-semibold ${
                  legal.status === 'CLEARED'
                    ? 'text-emerald-700'
                    : legal.status === 'DEFICIENT' || legal.status === 'REJECTED'
                    ? 'text-red-700'
                    : 'text-amber-700'
                }`}
              >
                {legal.status}
              </span>
            </div>

            <div className="grid grid-cols-2 gap-3">
              <div>
                <label className="block text-xs font-medium text-slate-600 mb-1">Legal Clearance Status</label>
                <select
                  disabled={!canEditLegal}
                  value={legal.status}
                  onChange={(e) => setLegal((p) => ({ ...p, status: e.target.value as LegalAssessment['status'] }))}
                  className="w-full px-3 py-2 text-sm bg-white border border-slate-300 rounded-md disabled:bg-slate-50"
                >
                  <option value="PENDING">Pending</option>
                  <option value="IN_PROGRESS">In Progress</option>
                  <option value="CLEARED">Cleared</option>
                  <option value="DEFICIENT">Deficient</option>
                  <option value="REJECTED">Rejected</option>
                </select>
              </div>
              <div>
                <label className="block text-xs font-medium text-slate-600 mb-1">Chain of Title (Years)</label>
                <input
                  type="number"
                  disabled={!canEditLegal}
                  value={legal.chainOfTitleYears}
                  onChange={(e) => setLegal((p) => ({ ...p, chainOfTitleYears: Number(e.target.value) }))}
                  className="w-full px-3 py-2 text-sm font-mono border border-slate-300 rounded-md disabled:bg-slate-50"
                />
              </div>
            </div>

            <div className="flex items-center gap-6 text-xs text-slate-700">
              <label className="flex items-center gap-2">
                <input
                  type="checkbox"
                  disabled={!canEditLegal}
                  checked={legal.titleSearchClear}
                  onChange={(e) => setLegal((p) => ({ ...p, titleSearchClear: e.target.checked }))}
                  className="rounded border-slate-300"
                />
                <span>Title Search Clear</span>
              </label>
              <label className="flex items-center gap-2">
                <input
                  type="checkbox"
                  disabled={!canEditLegal}
                  checked={legal.encumbranceChecked}
                  onChange={(e) => setLegal((p) => ({ ...p, encumbranceChecked: e.target.checked }))}
                  className="rounded border-slate-300"
                />
                <span>Encumbrance Certificate Verified</span>
              </label>
            </div>

            <div>
              <label className="block text-xs font-medium text-slate-600 mb-1">Legal Opinion &amp; Findings</label>
              <textarea
                rows={3}
                disabled={!canEditLegal}
                value={legal.opinionSummary}
                onChange={(e) => setLegal((p) => ({ ...p, opinionSummary: e.target.value }))}
                placeholder="Record marketable title verification, RERA check, and legal remarks..."
                className="w-full px-3 py-2 text-sm border border-slate-300 rounded-md disabled:bg-slate-50"
              />
            </div>

            <div>
              <label className="block text-xs font-medium text-slate-600 mb-1">Legal Deficiencies (if any)</label>
              <input
                disabled={!canEditLegal}
                value={legal.deficiencies}
                onChange={(e) => setLegal((p) => ({ ...p, deficiencies: e.target.value }))}
                placeholder="Missing builder NOC, chain deed copy, etc."
                className="w-full px-3 py-2 text-sm border border-slate-300 rounded-md disabled:bg-slate-50"
              />
            </div>
          </div>

          <div className="pt-4 border-t border-slate-200 flex items-center justify-between">
            <span className="text-xs text-slate-500">
              {legal.clearedBy ? `Cleared by ${legal.clearedBy}` : canEditLegal ? 'Role authorised' : 'Switch to Legal Executive to edit'}
            </span>
            {canEditLegal && (
              <button
                type="submit"
                disabled={busy === 'LEGAL'}
                className="px-4 py-2 text-xs font-medium text-white bg-blue-700 hover:bg-blue-800 rounded-md"
              >
                {busy === 'LEGAL' ? 'Saving...' : 'Save Legal Assessment'}
              </button>
            )}
          </div>
        </form>

        {/* Independent Technical Assessment Panel */}
        <form
          onSubmit={saveTech}
          className="bg-white border border-slate-200 rounded-lg p-6 flex flex-col justify-between space-y-5"
        >
          <div className="space-y-4">
            <div className="flex items-start justify-between border-b border-slate-200 pb-3">
              <div className="flex items-center gap-2">
                <Building2 className="w-4 h-4 text-[#0B1F3A]" />
                <div>
                  <h3 className="font-display text-sm font-semibold text-slate-900">
                    Stage 8: Technical Inspection &amp; Valuation
                  </h3>
                  <p className="text-xs text-slate-500">
                    Assigned: {tech.assignedUserName} · SLA: {new Date(tech.slaDueAt).toLocaleDateString()}
                  </p>
                </div>
              </div>
              <span
                className={`text-xs font-semibold ${
                  tech.status === 'CLEARED'
                    ? 'text-emerald-700'
                    : tech.status === 'DEFICIENT' || tech.status === 'REJECTED'
                    ? 'text-red-700'
                    : 'text-amber-700'
                }`}
              >
                {tech.status}
              </span>
            </div>

            <div className="grid grid-cols-2 gap-3">
              <div>
                <label className="block text-xs font-medium text-slate-600 mb-1">Technical Clearance Status</label>
                <select
                  disabled={!canEditTech}
                  value={tech.status}
                  onChange={(e) => setTech((p) => ({ ...p, status: e.target.value as TechnicalAssessment['status'] }))}
                  className="w-full px-3 py-2 text-sm bg-white border border-slate-300 rounded-md disabled:bg-slate-50"
                >
                  <option value="PENDING">Pending</option>
                  <option value="IN_PROGRESS">In Progress</option>
                  <option value="CLEARED">Cleared</option>
                  <option value="DEFICIENT">Deficient</option>
                  <option value="REJECTED">Rejected</option>
                </select>
              </div>
              <div>
                <label className="block text-xs font-medium text-slate-600 mb-1">Site Inspection Date</label>
                <input
                  type="date"
                  disabled={!canEditTech}
                  value={tech.inspectionDate}
                  onChange={(e) => setTech((p) => ({ ...p, inspectionDate: e.target.value }))}
                  className="w-full px-3 py-2 text-sm font-mono border border-slate-300 rounded-md disabled:bg-slate-50"
                />
              </div>
              <div>
                <label className="block text-xs font-medium text-slate-600 mb-1">
                  Assessed Fair Market Value (INR)
                </label>
                <input
                  type="number"
                  disabled={!canEditTech}
                  value={tech.assessedFairMarketValue}
                  onChange={(e) => setTech((p) => ({ ...p, assessedFairMarketValue: Number(e.target.value) }))}
                  className="w-full px-3 py-2 text-sm font-mono tabular-nums border border-slate-300 rounded-md disabled:bg-slate-50"
                />
                <span className="text-[11px] text-slate-400">
                  Feeds directly into LTV calculation ({formatINR(tech.assessedFairMarketValue)})
                </span>
              </div>
              <div>
                <label className="block text-xs font-medium text-slate-600 mb-1">
                  Distress Value (INR) / Stage (%)
                </label>
                <div className="grid grid-cols-2 gap-2">
                  <input
                    type="number"
                    disabled={!canEditTech}
                    value={tech.distressSaleValue}
                    onChange={(e) => setTech((p) => ({ ...p, distressSaleValue: Number(e.target.value) }))}
                    className="w-full px-2 py-2 text-sm font-mono border border-slate-300 rounded-md disabled:bg-slate-50"
                  />
                  <input
                    type="number"
                    min={0}
                    max={100}
                    disabled={!canEditTech}
                    value={tech.constructionProgressPct}
                    onChange={(e) => setTech((p) => ({ ...p, constructionProgressPct: Number(e.target.value) }))}
                    className="w-full px-2 py-2 text-sm font-mono border border-slate-300 rounded-md disabled:bg-slate-50"
                  />
                </div>
              </div>
            </div>

            <div>
              <label className="block text-xs font-medium text-slate-600 mb-1">
                Inspection Evidence &amp; Valuation Remarks ({tech.sitePhotographsCount} site photos retained)
              </label>
              <textarea
                rows={3}
                disabled={!canEditTech}
                value={tech.valuationRemarks}
                onChange={(e) => setTech((p) => ({ ...p, valuationRemarks: e.target.value }))}
                placeholder="Structural integrity, carpet/built-up measurements, comparable circle rate..."
                className="w-full px-3 py-2 text-sm border border-slate-300 rounded-md disabled:bg-slate-50"
              />
            </div>
          </div>

          <div className="pt-4 border-t border-slate-200 flex items-center justify-between">
            <span className="text-xs text-slate-500">
              {tech.clearedBy ? `Cleared by ${tech.clearedBy}` : canEditTech ? 'Role authorised' : 'Switch to Technical Executive to edit'}
            </span>
            {canEditTech && (
              <button
                type="submit"
                disabled={busy === 'TECH'}
                className="px-4 py-2 text-xs font-medium text-white bg-blue-700 hover:bg-blue-800 rounded-md"
              >
                {busy === 'TECH' ? 'Saving...' : 'Save Technical Valuation'}
              </button>
            )}
          </div>
        </form>
      </div>
    </div>
  );
};
