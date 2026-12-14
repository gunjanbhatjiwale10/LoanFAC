import React, { useState } from 'react';
import { ArrowUpRight, Download } from 'lucide-react';
import {
  APPLICATION_STATUS_LABELS,
  LOAN_PRODUCT_LABELS,
  USER_ROLE_LABELS,
  type LoanApplication,
  type LoanProduct,
  type UserAccount,
} from '../shared/types';
import { formatLakhsOrCrores, getSlaStatus } from '../shared/calculations';
import { downloadCsvReport } from '../api/client';

export interface DashboardData {
  kpis: {
    totalLeads: number;
    convertedLeads: number;
    totalApplications: number;
    totalRequestedVolume: number;
    totalSanctionedAmount: number;
    totalDisbursedAmount: number;
    slaBreaches: number;
    pendingDocsCount: number;
    ocrMismatchesOpen: number;
    pendingLegal: number;
    pendingTechnical: number;
    pendingDisbursementApproval: number;
    openDeviationsCount?: number;
    openDecisionsPending: number;
  };
  byProduct: {
    product: LoanProduct;
    count: number;
    requestedVolume: number;
    sanctionedVolume: number;
  }[];
  byChannel: {
    channel: string;
    leads: number;
    applications: number;
    volume: number;
  }[];
  funnel: { stage: string; count: number }[];
  recentApplications: LoanApplication[];
}

interface DashboardViewProps {
  data: DashboardData | null;
  loading: boolean;
  currentUser: UserAccount;
  onOpenApplication: (id: string) => void;
  onNavigateGovernance: () => void;
}

type MisPerspective = 'MANAGEMENT' | 'SALES' | 'OPERATIONS' | 'CREDIT' | 'LEGAL_TECHNICAL' | 'DISBURSEMENT';

export const DashboardView: React.FC<DashboardViewProps> = ({
  data,
  loading,
  currentUser,
  onOpenApplication,
  onNavigateGovernance,
}) => {
  const [perspective, setPerspective] = useState<MisPerspective>('MANAGEMENT');
  const [exporting, setExporting] = useState(false);

  const handleExport = async () => {
    setExporting(true);
    try {
      await downloadCsvReport();
    } finally {
      setExporting(false);
    }
  };

  if (loading || !data) {
    return (
      <div className="space-y-6">
        <div className="h-24 bg-white border border-slate-200 rounded-lg animate-pulse" />
        <div className="grid grid-cols-1 lg:grid-cols-2 gap-6">
          <div className="h-72 bg-white border border-slate-200 rounded-lg animate-pulse" />
          <div className="h-72 bg-white border border-slate-200 rounded-lg animate-pulse" />
        </div>
      </div>
    );
  }

  const { kpis, byProduct, byChannel, funnel, recentApplications } = data;
  const maxFunnel = Math.max(1, ...funnel.map((f) => f.count));
  const conversionPct = kpis.totalLeads > 0 ? Math.round((kpis.convertedLeads / kpis.totalLeads) * 100) : 0;

  return (
    <div className="space-y-8">
      {/* Header Row & MIS Perspective Switcher (Section 15) */}
      <div className="flex flex-col lg:flex-row lg:items-end justify-between gap-4">
        <div>
          <h1 className="font-display text-2xl font-bold text-slate-900">
            Origination Portfolio &amp; MIS
          </h1>
          <p className="text-sm text-slate-600 mt-1">
            Scoped to {USER_ROLE_LABELS[currentUser.role]} · {currentUser.branch} ({currentUser.region})
            {currentUser.role === 'DSA_CONNECTOR' && currentUser.dsaCode
              ? ` · Partner Isolation (${currentUser.dsaCode})`
              : ''}
            {' · '}Synthetic Test Data (Local Zero-Cost Baseline — not for live customer records)
          </p>
        </div>

        <div className="flex items-center gap-3 flex-wrap">
          <div className="flex items-center gap-1 p-1 bg-slate-200/70 rounded-md">
            {(
              [
                ['MANAGEMENT', 'Management'],
                ['SALES', 'Sales'],
                ['OPERATIONS', 'Operations'],
                ['CREDIT', 'Credit'],
                ['LEGAL_TECHNICAL', 'Legal & Tech'],
                ['DISBURSEMENT', 'Disbursement'],
              ] as [MisPerspective, string][]
            ).map(([key, label]) => (
              <button
                key={key}
                type="button"
                onClick={() => setPerspective(key)}
                className={`px-3 py-1.5 text-xs font-medium rounded transition-colors whitespace-nowrap shrink-0 ${
                  perspective === key
                    ? 'bg-white text-slate-900 shadow-xs'
                    : 'text-slate-600 hover:text-slate-900'
                }`}
              >
                {label}
              </button>
            ))}
          </div>

          <button
            type="button"
            onClick={handleExport}
            disabled={exporting}
            className="inline-flex items-center gap-2 px-3.5 py-2 text-xs font-medium text-slate-700 bg-white border border-slate-300 hover:bg-slate-50 rounded-md transition-colors whitespace-nowrap shrink-0"
          >
            <Download className="w-3.5 h-3.5" />
            <span>{exporting ? 'Exporting...' : 'Export Masked CSV'}</span>
          </button>
        </div>
      </div>

      {/* Policy Governance Notice (Section 18 Open Decisions) */}
      {kpis.openDecisionsPending > 0 && (
        <div className="flex items-center justify-between gap-4 px-5 py-3.5 bg-amber-50/70 border border-amber-200 rounded-lg text-sm">
          <div className="text-slate-800">
            <span className="font-semibold text-amber-900">Baseline Governance Control:</span>{' '}
            {kpis.openDecisionsPending} of 14 Open Business Decisions (OD-001 to OD-014) remain pending sign-off. Automated final credit approval is disabled by default.
          </div>
          <button
            type="button"
            onClick={onNavigateGovernance}
            className="text-xs font-semibold text-amber-900 hover:text-amber-700 underline underline-offset-2 whitespace-nowrap shrink-0"
          >
            Review Open Decisions
          </button>
        </div>
      )}

      {/* KPI Strip — Tailored to Selected MIS Perspective */}
      <div className="grid grid-cols-2 lg:grid-cols-4 bg-white border border-slate-200 rounded-lg divide-y lg:divide-y-0 lg:divide-x divide-slate-200">
        {perspective === 'MANAGEMENT' && (
          <>
            <KpiCell label="Active Pipeline Value" value={formatLakhsOrCrores(kpis.totalRequestedVolume)} sub={`${kpis.totalApplications} applications in scope`} />
            <KpiCell label="Sanctioned Volume" value={formatLakhsOrCrores(kpis.totalSanctionedAmount)} sub="Approved terms issued" />
            <KpiCell label="Disbursed to Date" value={formatLakhsOrCrores(kpis.totalDisbursedAmount)} sub={`${kpis.pendingDisbursementApproval} tranche(s) awaiting finance`} />
            <KpiCell label="Active SLA Breaches" value={String(kpis.slaBreaches)} sub={`${kpis.ocrMismatchesOpen} open OCR mismatch(es)`} alert={kpis.slaBreaches > 0} />
          </>
        )}
        {perspective === 'SALES' && (
          <>
            <KpiCell label="Total Leads" value={String(kpis.totalLeads)} sub="Across DSA, DST, Direct & Connector" />
            <KpiCell label="Lead Conversion" value={`${conversionPct}%`} sub={`${kpis.convertedLeads} converted to applications`} />
            <KpiCell label="Applications Initiated" value={String(kpis.totalApplications)} sub={formatLakhsOrCrores(kpis.totalRequestedVolume)} />
            <KpiCell label="Draft / Rework Cases" value={String(recentApplications.filter((a) => a.status === 'DRAFT' || a.status === 'REFERRED_REWORK').length)} sub="Require sales completion" />
          </>
        )}
        {perspective === 'OPERATIONS' && (
          <>
            <KpiCell label="Pending / Deficient Docs" value={String(kpis.pendingDocsCount)} sub="Checklist items needing scrutiny" alert={kpis.pendingDocsCount > 0} />
            <KpiCell label="Open OCR Mismatches" value={String(kpis.ocrMismatchesOpen)} sub="Human review queue active" alert={kpis.ocrMismatchesOpen > 0} />
            <KpiCell label="SLA Breaches" value={String(kpis.slaBreaches)} sub="Overdue stage tasks" alert={kpis.slaBreaches > 0} />
            <KpiCell label="In Ops Review" value={String(recentApplications.filter((a) => a.status === 'OPERATIONS_REVIEW').length)} sub="Active verification queue" />
          </>
        )}
        {perspective === 'CREDIT' && (
          <>
            <KpiCell label="In Credit Assessment" value={String(recentApplications.filter((a) => a.status === 'CREDIT_ASSESSMENT' || a.status === 'PENDING_CREDIT').length)} sub="Awaiting credit decision" />
            <KpiCell label="Open Policy Deviations" value={String(kpis.openDeviationsCount ?? 0)} sub="Sanction locked awaiting mitigant" alert={(kpis.openDeviationsCount ?? 0) > 0} />
            <KpiCell label="Sanctioned Value" value={formatLakhsOrCrores(kpis.totalSanctionedAmount)} sub="Within approved authority" />
            <KpiCell label="Total Pipeline" value={formatLakhsOrCrores(kpis.totalRequestedVolume)} sub="Across 3 loan products" />
          </>
        )}
        {perspective === 'LEGAL_TECHNICAL' && (
          <>
            <KpiCell label="Pending Legal Opinion" value={String(kpis.pendingLegal)} sub="Independent legal track" />
            <KpiCell label="Pending Technical Valuation" value={String(kpis.pendingTechnical)} sub="Independent inspection track" />
            <KpiCell label="Cleared Properties" value={String(recentApplications.filter((a) => a.legalAssessment.status === 'CLEARED' && a.technicalAssessment.status === 'CLEARED').length)} sub="Both clearances complete" />
            <KpiCell label="SLA Breaches" value={String(kpis.slaBreaches)} sub="Monitor clearance TAT" alert={kpis.slaBreaches > 0} />
          </>
        )}
        {perspective === 'DISBURSEMENT' && (
          <>
            <KpiCell label="Sanctioned Pool" value={formatLakhsOrCrores(kpis.totalSanctionedAmount)} sub="Authorised disbursement cap" />
            <KpiCell label="Cumulative Disbursed" value={formatLakhsOrCrores(kpis.totalDisbursedAmount)} sub="Released via NEFT / RTGS" />
            <KpiCell label="Undisbursed Balance" value={formatLakhsOrCrores(Math.max(0, kpis.totalSanctionedAmount - kpis.totalDisbursedAmount))} sub="Available for partial tranches" />
            <KpiCell label="Pending Finance Approval" value={String(kpis.pendingDisbursementApproval)} sub="Maker-checker queue" alert={kpis.pendingDisbursementApproval > 0} />
          </>
        )}
      </div>

      {/* Funnel + Product & Sourcing Breakdown */}
      <div className="grid grid-cols-1 lg:grid-cols-12 gap-6">
        {/* Origination Funnel */}
        <section className="lg:col-span-5 bg-white border border-slate-200 rounded-lg p-6">
          <h2 className="font-display text-base font-semibold text-slate-900">
            Origination Funnel
          </h2>
          <p className="text-xs text-slate-500 mt-0.5 mb-5">
            Live volume reconciled directly from server lead and application records
          </p>

          <div className="space-y-3.5">
            {funnel.map((row) => {
              const widthPct = Math.max(8, Math.round((row.count / maxFunnel) * 100));
              return (
                <div key={row.stage}>
                  <div className="flex items-center justify-between text-xs mb-1">
                    <span className="text-slate-700 font-medium">{row.stage}</span>
                    <span className="font-mono tabular-nums font-semibold text-slate-900">
                      {row.count}
                    </span>
                  </div>
                  <div className="h-2 bg-slate-100 rounded-sm overflow-hidden">
                    <div
                      className="h-full bg-[#0B1F3A] rounded-sm transition-all duration-200"
                      style={{ width: `${widthPct}%` }}
                    />
                  </div>
                </div>
              );
            })}
          </div>
        </section>

        {/* Product Mix & Sourcing Attribution */}
        <section className="lg:col-span-7 bg-white border border-slate-200 rounded-lg p-6 flex flex-col justify-between">
          <div>
            <h2 className="font-display text-base font-semibold text-slate-900">
              Product-Wise Portfolio
            </h2>
            <p className="text-xs text-slate-500 mt-0.5 mb-4">
              Loan Against Property (LAP), Business Loan, and Personal Loan
            </p>

            <div className="overflow-x-auto">
              <table className="w-full text-sm">
                <thead>
                  <tr className="border-b border-slate-200 text-xs text-slate-500">
                    <th className="text-left font-medium pb-2.5">Loan Product</th>
                    <th className="text-right font-medium pb-2.5">Cases</th>
                    <th className="text-right font-medium pb-2.5">Requested</th>
                    <th className="text-right font-medium pb-2.5">Sanctioned</th>
                  </tr>
                </thead>
                <tbody className="divide-y divide-slate-100">
                  {byProduct.map((p) => (
                    <tr key={p.product} className="h-10">
                      <td className="font-medium text-slate-900">{LOAN_PRODUCT_LABELS[p.product]}</td>
                      <td className="text-right font-mono tabular-nums text-slate-700">{p.count}</td>
                      <td className="text-right font-mono tabular-nums text-slate-900">
                        {formatLakhsOrCrores(p.requestedVolume)}
                      </td>
                      <td className="text-right font-mono tabular-nums text-emerald-700 font-medium">
                        {formatLakhsOrCrores(p.sanctionedVolume)}
                      </td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          </div>

          <div className="mt-6 pt-5 border-t border-slate-200">
            <h3 className="text-xs font-semibold text-slate-700 mb-3">
              Sourcing Channel Attribution
            </h3>
            <div className="grid grid-cols-5 gap-3">
              {byChannel.map((ch) => (
                <div key={ch.channel} className="text-left">
                  <div className="text-xs text-slate-500">{ch.channel}</div>
                  <div className="font-mono tabular-nums text-sm font-semibold text-slate-900 mt-0.5">
                    {ch.applications} apps
                  </div>
                  <div className="font-mono tabular-nums text-[11px] text-slate-500">
                    {ch.leads} leads
                  </div>
                </div>
              ))}
            </div>
          </div>
        </section>
      </div>

      {/* Priority Queue Table */}
      <section className="bg-white border border-slate-200 rounded-lg">
        <div className="px-6 py-4 border-b border-slate-200 flex items-center justify-between">
          <div>
            <h2 className="font-display text-base font-semibold text-slate-900">
              Active Applications &amp; SLA Ageing
            </h2>
            <p className="text-xs text-slate-500 mt-0.5">
              Select any file to open the digitised application, underwriting engine, or sanction workbench
            </p>
          </div>
        </div>

        <div className="overflow-x-auto">
          <table className="w-full text-sm">
            <thead>
              <tr className="border-b border-slate-200 bg-slate-50/60 text-xs text-slate-500">
                <th className="text-left font-medium px-6 py-3">Application ID</th>
                <th className="text-left font-medium px-4 py-3">Applicant &amp; Product</th>
                <th className="text-right font-medium px-4 py-3">Requested</th>
                <th className="text-left font-medium px-4 py-3">Workflow Status</th>
                <th className="text-left font-medium px-4 py-3">Legal / Technical</th>
                <th className="text-left font-medium px-4 py-3">Stage SLA</th>
                <th className="text-right font-medium px-6 py-3">Action</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-slate-200">
              {recentApplications.map((app) => {
                const sla = getSlaStatus(app.slaDueAt);
                return (
                  <tr
                    key={app.id}
                    className="hover:bg-slate-50/80 transition-colors cursor-pointer"
                    onClick={() => onOpenApplication(app.id)}
                  >
                    <td className="px-6 py-3.5 font-mono text-xs font-semibold text-blue-700 whitespace-nowrap">
                      {app.id}
                    </td>
                    <td className="px-4 py-3.5">
                      <div className="font-medium text-slate-900">
                        {app.parties[0]?.fullName || 'Unnamed Applicant'}
                      </div>
                      <div className="text-xs text-slate-500">
                        {LOAN_PRODUCT_LABELS[app.product]} · {app.sourcingChannel}
                      </div>
                    </td>
                    <td className="px-4 py-3.5 text-right font-mono tabular-nums font-medium text-slate-900 whitespace-nowrap">
                      {formatLakhsOrCrores(app.requestedAmount)}
                    </td>
                    <td className="px-4 py-3.5 text-xs font-medium text-slate-800 whitespace-nowrap">
                      {APPLICATION_STATUS_LABELS[app.status]}
                    </td>
                    <td className="px-4 py-3.5 text-xs whitespace-nowrap">
                      {app.legalAssessment.status === 'BYPASSED' &&
                      app.technicalAssessment.status === 'BYPASSED' ? (
                        <span className="text-slate-400">Bypassed (Unsecured)</span>
                      ) : (
                        <>
                          <span
                            className={
                              app.legalAssessment.status === 'CLEARED'
                                ? 'text-emerald-700 font-medium'
                                : 'text-slate-600'
                            }
                          >
                            L: {app.legalAssessment.status}
                          </span>
                          <span className="text-slate-300 mx-1.5">/</span>
                          <span
                            className={
                              app.technicalAssessment.status === 'CLEARED'
                                ? 'text-emerald-700 font-medium'
                                : 'text-slate-600'
                            }
                          >
                            T: {app.technicalAssessment.status}
                          </span>
                        </>
                      )}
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
                        <span>Open Case</span>
                        <ArrowUpRight className="w-3.5 h-3.5" />
                      </button>
                    </td>
                  </tr>
                );
              })}
              {recentApplications.length === 0 && (
                <tr>
                  <td colSpan={7} className="px-6 py-10 text-center text-sm text-slate-500">
                    No applications visible within your role and branch scope.
                  </td>
                </tr>
              )}
            </tbody>
          </table>
        </div>
      </section>
    </div>
  );
};

const KpiCell: React.FC<{ label: string; value: string; sub: string; alert?: boolean }> = ({
  label,
  value,
  sub,
  alert,
}) => (
  <div className="p-5">
    <div className="text-xs font-medium text-slate-500">{label}</div>
    <div
      className={`font-display text-2xl font-bold tabular-nums mt-1.5 ${
        alert ? 'text-red-700' : 'text-slate-900'
      }`}
    >
      {value}
    </div>
    <div className="text-xs text-slate-500 mt-1">{sub}</div>
  </div>
);
