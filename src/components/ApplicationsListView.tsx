import React, { useState } from 'react';
import { ArrowUpRight, Search } from 'lucide-react';
import {
  ALL_LOAN_PRODUCTS,
  APPLICATION_STATUS_LABELS,
  LOAN_PRODUCT_LABELS,
  type LoanApplication,
  type LoanProduct,
} from '../shared/types';
import {
  calculateCompleteness,
  formatLakhsOrCrores,
  getSlaStatus,
} from '../shared/calculations';

interface ApplicationsListViewProps {
  applications: LoanApplication[];
  onOpenApplication: (id: string) => void;
}

export const ApplicationsListView: React.FC<ApplicationsListViewProps> = ({
  applications,
  onOpenApplication,
}) => {
  const [search, setSearch] = useState('');
  const [productFilter, setProductFilter] = useState<'ALL' | LoanProduct>('ALL');
  const [stageBucket, setStageBucket] = useState<'ALL' | 'DRAFT_OPS' | 'CREDIT_LT' | 'SANCTION_DISB'>('ALL');

  const filtered = applications.filter((a) => {
    if (productFilter !== 'ALL' && a.product !== productFilter) return false;
    if (stageBucket === 'DRAFT_OPS' && a.currentStage > 4) return false;
    if (stageBucket === 'CREDIT_LT' && (a.currentStage < 5 || a.currentStage > 9)) return false;
    if (stageBucket === 'SANCTION_DISB' && a.currentStage < 10) return false;
    const q = search.trim().toLowerCase();
    if (!q) return true;
    return (
      a.id.toLowerCase().includes(q) ||
      (a.parties[0]?.fullName || '').toLowerCase().includes(q) ||
      a.branch.toLowerCase().includes(q) ||
      a.sourcingPartnerName.toLowerCase().includes(q)
    );
  });

  return (
    <div className="space-y-6">
      <div>
        <h1 className="font-display text-2xl font-bold text-slate-900">
          Loan Applications Queue
        </h1>
        <p className="text-sm text-slate-600 mt-1">
          End-to-end origination pipeline across Loan Against Property (LAP), Business Loan, and Personal Loan · Pre-loaded cases are Synthetic Test Data (Local Zero-Cost Baseline — not for live customer records).
        </p>
      </div>

      {/* Filter Bar */}
      <div className="flex flex-col lg:flex-row lg:items-center justify-between gap-4">
        <div className="flex items-center gap-1 p-1 bg-slate-200/70 rounded-md w-fit">
          {(
            [
              ['ALL', 'All Stages'],
              ['DRAFT_OPS', 'Draft & Ops'],
              ['CREDIT_LT', 'Credit / Legal / Tech'],
              ['SANCTION_DISB', 'Sanction & Disbursal'],
            ] as const
          ).map(([key, label]) => (
            <button
              key={key}
              type="button"
              onClick={() => setStageBucket(key)}
              className={`px-3 py-1.5 text-xs font-medium rounded transition-colors whitespace-nowrap shrink-0 ${
                stageBucket === key
                  ? 'bg-white text-slate-900 shadow-xs'
                  : 'text-slate-600 hover:text-slate-900'
              }`}
            >
              {label}
            </button>
          ))}
        </div>

        <div className="flex items-center gap-3 flex-wrap">
          <select
            value={productFilter}
            onChange={(e) => setProductFilter(e.target.value as 'ALL' | LoanProduct)}
            className="px-3 py-2 text-xs font-medium bg-white border border-slate-300 rounded-md"
          >
            <option value="ALL">All Loan Products</option>
            {ALL_LOAN_PRODUCTS.map((p) => (
              <option key={p} value={p}>
                {LOAN_PRODUCT_LABELS[p]}
              </option>
            ))}
          </select>

          <div className="relative">
            <Search className="w-4 h-4 text-slate-400 absolute left-3 top-1/2 -translate-y-1/2" />
            <input
              value={search}
              onChange={(e) => setSearch(e.target.value)}
              placeholder="Filter ID, applicant, partner..."
              className="pl-9 pr-3 py-2 text-xs bg-white border border-slate-300 rounded-md w-60"
            />
          </div>
        </div>
      </div>

      {/* Applications Data Grid */}
      <div className="bg-white border border-slate-200 rounded-lg overflow-hidden">
        <div className="overflow-x-auto">
          <table className="w-full text-sm">
            <thead>
              <tr className="border-b border-slate-200 bg-slate-50/70 text-xs text-slate-500">
                <th className="text-left font-medium px-6 py-3">Application ID</th>
                <th className="text-left font-medium px-4 py-3">Applicant &amp; PAN</th>
                <th className="text-left font-medium px-4 py-3">Product &amp; Channel</th>
                <th className="text-right font-medium px-4 py-3">Requested / Tenure</th>
                <th className="text-right font-medium px-4 py-3">Completeness</th>
                <th className="text-left font-medium px-4 py-3">Status &amp; Stage</th>
                <th className="text-left font-medium px-4 py-3">SLA Status</th>
                <th className="text-right font-medium px-6 py-3">Open</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-slate-200">
              {filtered.map((app) => {
                const comp = calculateCompleteness(app);
                const sla = getSlaStatus(app.slaDueAt);
                const primary = app.parties[0];
                return (
                  <tr
                    key={app.id}
                    onClick={() => onOpenApplication(app.id)}
                    className="hover:bg-slate-50/80 transition-colors cursor-pointer"
                  >
                    <td className="px-6 py-3.5 whitespace-nowrap">
                      <div className="font-mono text-xs font-semibold text-blue-700">{app.id}</div>
                      <div className="text-[11px] text-slate-400 font-mono">v{app.version}</div>
                    </td>
                    <td className="px-4 py-3.5">
                      <div className="font-medium text-slate-900">
                        {primary?.fullName || 'Unnamed'}
                        {app.parties.length > 1 && (
                          <span className="text-xs text-slate-500 font-normal">
                            {' '}
                            +{app.parties.length - 1} co-applicant
                          </span>
                        )}
                      </div>
                      <div className="text-xs text-slate-500 font-mono">
                        PAN: {primary?.pan || '—'} · {app.branch}
                      </div>
                    </td>
                    <td className="px-4 py-3.5 text-xs">
                      <div className="font-medium text-slate-800">{LOAN_PRODUCT_LABELS[app.product]}</div>
                      <div className="text-slate-500">
                        {app.sourcingChannel} · {app.sourcingPartnerCode}
                      </div>
                    </td>
                    <td className="px-4 py-3.5 text-right whitespace-nowrap">
                      <div className="font-mono tabular-nums font-medium text-slate-900">
                        {formatLakhsOrCrores(app.requestedAmount)}
                      </div>
                      <div className="text-xs font-mono tabular-nums text-slate-500">
                        {app.requestedTenureMonths} mos
                      </div>
                    </td>
                    <td className="px-4 py-3.5 text-right whitespace-nowrap">
                      <div className="font-mono tabular-nums text-xs font-semibold text-slate-900">
                        {comp.scorePct}%
                      </div>
                      <div className="text-[11px] text-slate-500">
                        {comp.missingFields.length + comp.missingMandatoryDocs.length === 0
                          ? 'Complete'
                          : `${comp.missingFields.length}F / ${comp.missingMandatoryDocs.length}D due`}
                      </div>
                    </td>
                    <td className="px-4 py-3.5 text-xs whitespace-nowrap">
                      <div className="font-medium text-slate-900">
                        {APPLICATION_STATUS_LABELS[app.status]}
                      </div>
                      <div className="text-slate-500">Stage {app.currentStage} of 12</div>
                    </td>
                    <td className="px-4 py-3.5 text-xs whitespace-nowrap">
                      <span
                        className={
                          sla.state === 'BREACHED'
                            ? 'text-red-700 font-semibold'
                            : sla.state === 'APPROACHING'
                            ? 'text-amber-700 font-medium'
                            : 'text-slate-600'
                        }
                      >
                        {sla.label}
                      </span>
                    </td>
                    <td className="px-6 py-3.5 text-right whitespace-nowrap">
                      <button
                        type="button"
                        onClick={(e) => {
                          e.stopPropagation();
                          onOpenApplication(app.id);
                        }}
                        className="inline-flex items-center gap-1 text-xs font-medium text-blue-700 hover:text-blue-900"
                      >
                        <span>Workbench</span>
                        <ArrowUpRight className="w-3.5 h-3.5" />
                      </button>
                    </td>
                  </tr>
                );
              })}
              {filtered.length === 0 && (
                <tr>
                  <td colSpan={8} className="px-6 py-10 text-center text-sm text-slate-500">
                    No applications match the selected filters.
                  </td>
                </tr>
              )}
            </tbody>
          </table>
        </div>
      </div>
    </div>
  );
};
