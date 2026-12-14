import React, { useEffect, useState } from 'react';
import { CheckCircle2, Lock, Save, Search, ShieldCheck } from 'lucide-react';
import { apiRequest } from '../api/client';
import {
  DEVIATION_APPROVER_ROLES,
  LOAN_PRODUCT_LABELS,
  USER_ROLE_LABELS,
  type AuditEvent,
  type OpenDecisionItem,
  type ProductPolicyRule,
  type UserAccount,
  type UserRole,
} from '../shared/types';

interface GovernanceViewProps {
  currentUser: UserAccount;
  onGovernanceChanged: () => Promise<void>;
}

interface GovernanceData {
  policies: ProductPolicyRule[];
  openDecisions: OpenDecisionItem[];
  users: UserAccount[];
  auditEvents: AuditEvent[];
  passcodeEnforced: boolean;
}

type GovTab = 'POLICIES' | 'OPEN_DECISIONS' | 'USERS_RBAC' | 'AUDIT_TRAIL';

export const GovernanceView: React.FC<GovernanceViewProps> = ({
  currentUser,
  onGovernanceChanged,
}) => {
  const [data, setData] = useState<GovernanceData | null>(null);
  const [tab, setTab] = useState<GovTab>('POLICIES');
  const [policyDrafts, setPolicyDrafts] = useState<Record<string, ProductPolicyRule>>({});
  const [auditSearch, setAuditSearch] = useState('');
  const [newPasscode, setNewPasscode] = useState('');
  const [busy, setBusy] = useState<string | null>(null);
  const [feedback, setFeedback] = useState<{ type: 'ok' | 'err'; text: string } | null>(null);

  const canEditPolicies = ['SYSTEM_ADMIN', 'CREDIT_MANAGER', 'REGIONAL_MANAGER'].includes(
    currentUser.role
  );

  const loadGovernance = async () => {
    const res = await apiRequest<GovernanceData>('/api/governance');
    setData(res);
    const nextDrafts: Record<string, ProductPolicyRule> = {};
    for (const pol of res.policies) {
      nextDrafts[pol.product] = { ...pol };
    }
    setPolicyDrafts(nextDrafts);
  };

  useEffect(() => {
    loadGovernance();
  }, [currentUser.id]);

  const updatePolicyDraft = (
    product: ProductPolicyRule['product'],
    patch: Partial<ProductPolicyRule>
  ) => {
    setPolicyDrafts((prev) => ({
      ...prev,
      [product]: {
        ...prev[product],
        ...patch,
      },
    }));
  };

  const savePolicyRow = async (product: ProductPolicyRule['product']) => {
    const draft = policyDrafts[product];
    if (!draft) return;
    setFeedback(null);
    setBusy(product);
    try {
      await apiRequest(`/api/governance/policies/${product}`, {
        method: 'PATCH',
        body: draft,
      });
      await loadGovernance();
      await onGovernanceChanged();
      setFeedback({
        type: 'ok',
        text: `Updated policy_rules for ${LOAN_PRODUCT_LABELS[product]}. Live underwriting thresholds and workflow stage routing updated immediately.`,
      });
    } catch (err) {
      setFeedback({ type: 'err', text: err instanceof Error ? err.message : 'Policy update failed.' });
    } finally {
      setBusy(null);
    }
  };

  const toggleOpenDecision = async (item: OpenDecisionItem) => {
    setFeedback(null);
    setBusy(item.id);
    try {
      const nextStatus = item.status === 'SIGNED_OFF' ? 'PENDING_SIGN_OFF' : 'SIGNED_OFF';
      await apiRequest(`/api/governance/open-decisions/${item.id}`, {
        method: 'PATCH',
        body: { status: nextStatus },
      });
      await loadGovernance();
      await onGovernanceChanged();
      setFeedback({ type: 'ok', text: `${item.id} updated to ${nextStatus}.` });
    } catch (err) {
      setFeedback({ type: 'err', text: err instanceof Error ? err.message : 'Update denied.' });
    } finally {
      setBusy(null);
    }
  };

  const updateUser = async (userId: string, patch: Partial<UserAccount>) => {
    setFeedback(null);
    setBusy(userId);
    try {
      await apiRequest(`/api/governance/users/${userId}`, {
        method: 'PATCH',
        body: patch,
      });
      await loadGovernance();
      await onGovernanceChanged();
      setFeedback({ type: 'ok', text: 'User account permissions updated and audited.' });
    } catch (err) {
      setFeedback({ type: 'err', text: err instanceof Error ? err.message : 'Admin update denied.' });
    } finally {
      setBusy(null);
    }
  };

  const claimAdminPasscode = async (e: React.FormEvent) => {
    e.preventDefault();
    setFeedback(null);
    setBusy('CLAIM_PASS');
    try {
      await apiRequest('/api/auth/claim-admin', {
        method: 'POST',
        body: { passcode: newPasscode },
      });
      setNewPasscode('');
      await loadGovernance();
      await onGovernanceChanged();
      setFeedback({
        type: 'ok',
        text: 'Workspace passcode configured (scrypt hashed). Sign-in enforcement is now active.',
      });
    } catch (err) {
      setFeedback({ type: 'err', text: err instanceof Error ? err.message : 'Failed to set passcode.' });
    } finally {
      setBusy(null);
    }
  };

  if (!data) {
    return <div className="h-64 bg-white border border-slate-200 rounded-lg animate-pulse" />;
  }

  const filteredAudits = data.auditEvents.filter((ev) => {
    const q = auditSearch.trim().toLowerCase();
    if (!q) return true;
    return (
      ev.action.toLowerCase().includes(q) ||
      ev.actorName.toLowerCase().includes(q) ||
      ev.entityId.toLowerCase().includes(q) ||
      ev.summary.toLowerCase().includes(q)
    );
  });

  const signedCount = data.openDecisions.filter((d) => d.status === 'SIGNED_OFF').length;

  return (
    <div className="space-y-6">
      <div>
        <h1 className="font-display text-2xl font-bold text-slate-900">
          Governance, Policy Rule Engine &amp; Audit Trail
        </h1>
        <p className="text-sm text-slate-600 mt-1">
          Configure live multi-product underwriting thresholds, stage routing gates, RBAC authority limits, and append-only audit history.
        </p>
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

      {/* Governance Sub-Navigation */}
      <div className="border-b border-slate-200 flex items-center gap-6 overflow-x-auto">
        {(
          [
            ['POLICIES', 'Policy Rules Configuration'],
            ['OPEN_DECISIONS', `Open Decisions (${signedCount}/14 Signed Off)`],
            ['USERS_RBAC', `Users & RBAC Directory (${data.users.length})`],
            ['AUDIT_TRAIL', `Audit Trail (${data.auditEvents.length})`],
          ] as [GovTab, string][]
        ).map(([key, label]) => (
          <button
            key={key}
            type="button"
            onClick={() => setTab(key)}
            className={`pb-3 text-xs font-medium border-b-2 transition-colors whitespace-nowrap shrink-0 ${
              tab === key
                ? 'border-blue-700 text-blue-700'
                : 'border-transparent text-slate-600 hover:text-slate-900'
            }`}
          >
            {label}
          </button>
        ))}
      </div>

      {/* TAB 1: DYNAMIC POLICY RULE ENGINE (policy_rules TABLE) */}
      {tab === 'POLICIES' && (
        <div className="space-y-6">
          <section className="bg-white border border-slate-200 rounded-lg overflow-hidden">
            <div className="px-6 py-4 border-b border-slate-200 flex flex-col sm:flex-row sm:items-center justify-between gap-3">
              <div>
                <h2 className="font-display text-base font-semibold text-slate-900">
                  Dynamic Policy Rules Engine (<span className="font-mono text-sm">policy_rules</span>)
                </h2>
                <p className="text-xs text-slate-500 mt-0.5">
                  Thresholds govern live FOIR/LTV/CIBIL/Vintage deviation flags, Sanction approval locks, and automatic Legal &amp; Technical stage bypass per product.
                </p>
              </div>
              {!canEditPolicies && (
                <span className="text-xs text-amber-700 font-medium whitespace-nowrap">
                  Switch to Credit Manager, Regional Manager, or System Admin to edit thresholds
                </span>
              )}
            </div>

            <div className="overflow-x-auto">
              <table className="w-full text-xs">
                <thead>
                  <tr className="border-b border-slate-200 bg-slate-50/70 text-slate-500">
                    <th className="text-left font-medium px-6 py-3">Loan Product</th>
                    <th className="text-right font-medium px-3 py-3 font-mono">max_foir_pct</th>
                    <th className="text-right font-medium px-3 py-3 font-mono">max_ltv_pct</th>
                    <th className="text-right font-medium px-3 py-3 font-mono">min_cibil_score</th>
                    <th className="text-right font-medium px-3 py-3 font-mono">min_business_vintage_months</th>
                    <th className="text-left font-medium px-3 py-3 font-mono">require_legal_technical</th>
                    <th className="text-left font-medium px-3 py-3 font-mono">deviation_approval_role</th>
                    <th className="text-right font-medium px-6 py-3">Action</th>
                  </tr>
                </thead>
                <tbody className="divide-y divide-slate-200">
                  {data.policies.map((pol) => {
                    const row = policyDrafts[pol.product] || pol;
                    const isDirty = JSON.stringify(row) !== JSON.stringify(pol);
                    return (
                      <tr key={pol.product} className="hover:bg-slate-50/50 align-middle">
                        <td className="px-6 py-4 whitespace-nowrap">
                          <div className="font-semibold text-slate-900">
                            {LOAN_PRODUCT_LABELS[row.product]}
                          </div>
                          <div className="font-mono text-[11px] text-slate-500 mt-0.5">
                            {row.version} ·{' '}
                            <span
                              className={
                                row.status === 'APPROVED' ? 'text-emerald-700 font-medium' : 'text-amber-700 font-medium'
                              }
                            >
                              {row.status === 'APPROVED' ? 'Approved' : 'Placeholder'}
                            </span>
                          </div>
                        </td>
                        <td className="px-3 py-4 text-right whitespace-nowrap">
                          <div className="inline-flex items-center gap-1">
                            <input
                              type="number"
                              min={10}
                              max={95}
                              disabled={!canEditPolicies || busy === pol.product}
                              value={row.maxFoirPct}
                              onChange={(e) =>
                                updatePolicyDraft(pol.product, { maxFoirPct: Number(e.target.value) })
                              }
                              aria-label={`${LOAN_PRODUCT_LABELS[row.product]} max FOIR percent`}
                              className="w-16 px-2 py-1.5 text-right font-mono tabular-nums border border-slate-300 rounded disabled:bg-slate-50"
                            />
                            <span className="text-slate-400">%</span>
                          </div>
                        </td>
                        <td className="px-3 py-4 text-right whitespace-nowrap">
                          <div className="inline-flex items-center gap-1">
                            <input
                              type="number"
                              min={0}
                              max={100}
                              disabled={!canEditPolicies || busy === pol.product || !row.requireLegalTechnical}
                              value={row.requireLegalTechnical ? row.maxLtvPct : 0}
                              onChange={(e) =>
                                updatePolicyDraft(pol.product, { maxLtvPct: Number(e.target.value) })
                              }
                              aria-label={`${LOAN_PRODUCT_LABELS[row.product]} max LTV percent`}
                              className="w-16 px-2 py-1.5 text-right font-mono tabular-nums border border-slate-300 rounded disabled:bg-slate-100 disabled:text-slate-400"
                            />
                            <span className="text-slate-400">%</span>
                          </div>
                        </td>
                        <td className="px-3 py-4 text-right whitespace-nowrap">
                          <input
                            type="number"
                            min={300}
                            max={900}
                            disabled={!canEditPolicies || busy === pol.product}
                            value={row.minCibilScore}
                            onChange={(e) =>
                              updatePolicyDraft(pol.product, { minCibilScore: Number(e.target.value) })
                            }
                            aria-label={`${LOAN_PRODUCT_LABELS[row.product]} min CIBIL score`}
                            className="w-20 px-2 py-1.5 text-right font-mono tabular-nums border border-slate-300 rounded disabled:bg-slate-50"
                          />
                        </td>
                        <td className="px-3 py-4 text-right whitespace-nowrap">
                          <div className="inline-flex items-center gap-1">
                            <input
                              type="number"
                              min={0}
                              max={240}
                              disabled={!canEditPolicies || busy === pol.product}
                              value={row.minBusinessVintageMonths}
                              onChange={(e) =>
                                updatePolicyDraft(pol.product, {
                                  minBusinessVintageMonths: Number(e.target.value),
                                })
                              }
                              aria-label={`${LOAN_PRODUCT_LABELS[row.product]} min business vintage months`}
                              className="w-16 px-2 py-1.5 text-right font-mono tabular-nums border border-slate-300 rounded disabled:bg-slate-50"
                            />
                            <span className="text-slate-400">mos</span>
                          </div>
                        </td>
                        <td className="px-3 py-4 whitespace-nowrap">
                          <label className="inline-flex items-center gap-2 cursor-pointer">
                            <input
                              type="checkbox"
                              disabled={!canEditPolicies || busy === pol.product}
                              checked={row.requireLegalTechnical}
                              onChange={(e) => {
                                const checked = e.target.checked;
                                updatePolicyDraft(pol.product, {
                                  requireLegalTechnical: checked,
                                  maxLtvPct: checked ? (row.maxLtvPct > 0 ? row.maxLtvPct : 65) : 0,
                                });
                              }}
                              className="rounded border-slate-300 text-blue-700 focus:ring-blue-600"
                            />
                            <span
                              className={`font-medium ${
                                row.requireLegalTechnical ? 'text-slate-900' : 'text-slate-500'
                              }`}
                            >
                              {row.requireLegalTechnical ? 'Required (Stages 7–8)' : 'Bypassed'}
                            </span>
                          </label>
                        </td>
                        <td className="px-3 py-4 whitespace-nowrap">
                          <select
                            disabled={!canEditPolicies || busy === pol.product}
                            value={row.deviationApprovalRole}
                            onChange={(e) =>
                              updatePolicyDraft(pol.product, {
                                deviationApprovalRole: e.target.value as UserRole,
                              })
                            }
                            aria-label={`${LOAN_PRODUCT_LABELS[row.product]} deviation approval role`}
                            className="px-2.5 py-1.5 bg-white border border-slate-300 rounded text-xs disabled:bg-slate-50"
                          >
                            {DEVIATION_APPROVER_ROLES.map((role) => (
                              <option key={role} value={role}>
                                {USER_ROLE_LABELS[role]}
                              </option>
                            ))}
                          </select>
                        </td>
                        <td className="px-6 py-4 text-right whitespace-nowrap">
                          {canEditPolicies ? (
                            <button
                              type="button"
                              disabled={busy === pol.product || !isDirty}
                              onClick={() => savePolicyRow(pol.product)}
                              className="inline-flex items-center gap-1.5 px-3 py-1.5 text-xs font-medium text-white bg-blue-700 hover:bg-blue-800 rounded-md disabled:opacity-40 disabled:cursor-not-allowed"
                            >
                              <Save className="w-3.5 h-3.5" />
                              <span>{busy === pol.product ? 'Saving...' : 'Save Rule'}</span>
                            </button>
                          ) : (
                            <span className="text-slate-400">Read-only</span>
                          )}
                        </td>
                      </tr>
                    );
                  })}
                </tbody>
              </table>
            </div>
          </section>

          {/* Secondary Commercial & Cap Parameters Table */}
          <section className="bg-white border border-slate-200 rounded-lg overflow-hidden">
            <div className="px-6 py-4 border-b border-slate-200">
              <h3 className="font-display text-sm font-semibold text-slate-900">
                Pricing, Tenure Caps &amp; Approval Status
              </h3>
              <p className="text-xs text-slate-500 mt-0.5">
                Adjust base ROI, maximum tenure, loan cap, and policy sign-off state for each loan product.
              </p>
            </div>
            <div className="overflow-x-auto">
              <table className="w-full text-xs">
                <thead>
                  <tr className="border-b border-slate-200 bg-slate-50/70 text-slate-500">
                    <th className="text-left font-medium px-6 py-3">Product</th>
                    <th className="text-right font-medium px-4 py-3">Base ROI (% p.a.)</th>
                    <th className="text-right font-medium px-4 py-3">Max Tenure (Mos)</th>
                    <th className="text-right font-medium px-4 py-3">Max Loan Cap (Lakhs)</th>
                    <th className="text-left font-medium px-4 py-3">Policy Governance Status</th>
                    <th className="text-right font-medium px-6 py-3">Action</th>
                  </tr>
                </thead>
                <tbody className="divide-y divide-slate-200">
                  {data.policies.map((pol) => {
                    const row = policyDrafts[pol.product] || pol;
                    const isDirty = JSON.stringify(row) !== JSON.stringify(pol);
                    return (
                      <tr key={pol.product} className="hover:bg-slate-50/50">
                        <td className="px-6 py-3 font-medium text-slate-900 whitespace-nowrap">
                          {LOAN_PRODUCT_LABELS[row.product]}
                        </td>
                        <td className="px-4 py-3 text-right whitespace-nowrap">
                          <input
                            type="number"
                            step="0.05"
                            disabled={!canEditPolicies || busy === pol.product}
                            value={row.baseInterestRatePct}
                            onChange={(e) =>
                              updatePolicyDraft(pol.product, {
                                baseInterestRatePct: Number(e.target.value),
                              })
                            }
                            className="w-20 px-2 py-1 text-right font-mono border border-slate-300 rounded disabled:bg-slate-50"
                          />
                        </td>
                        <td className="px-4 py-3 text-right whitespace-nowrap">
                          <input
                            type="number"
                            disabled={!canEditPolicies || busy === pol.product}
                            value={row.maxTenureMonths}
                            onChange={(e) =>
                              updatePolicyDraft(pol.product, {
                                maxTenureMonths: Number(e.target.value),
                              })
                            }
                            className="w-20 px-2 py-1 text-right font-mono border border-slate-300 rounded disabled:bg-slate-50"
                          />
                        </td>
                        <td className="px-4 py-3 text-right whitespace-nowrap">
                          <input
                            type="number"
                            disabled={!canEditPolicies || busy === pol.product}
                            value={row.maxLoanAmountLakhs}
                            onChange={(e) =>
                              updatePolicyDraft(pol.product, {
                                maxLoanAmountLakhs: Number(e.target.value),
                              })
                            }
                            className="w-24 px-2 py-1 text-right font-mono border border-slate-300 rounded disabled:bg-slate-50"
                          />
                        </td>
                        <td className="px-4 py-3 whitespace-nowrap">
                          <select
                            disabled={!canEditPolicies || busy === pol.product}
                            value={row.status}
                            onChange={(e) =>
                              updatePolicyDraft(pol.product, {
                                status: e.target.value as ProductPolicyRule['status'],
                              })
                            }
                            className="px-2.5 py-1 bg-white border border-slate-300 rounded text-xs disabled:bg-slate-50"
                          >
                            <option value="APPROVED">Approved (OD-002 Active)</option>
                            <option value="PLACEHOLDER_UNAPPROVED">Placeholder (Unapproved)</option>
                          </select>
                        </td>
                        <td className="px-6 py-3 text-right whitespace-nowrap">
                          {canEditPolicies && (
                            <button
                              type="button"
                              disabled={busy === pol.product || !isDirty}
                              onClick={() => savePolicyRow(pol.product)}
                              className="text-xs font-medium text-blue-700 hover:underline disabled:text-slate-400 disabled:no-underline"
                            >
                              Apply Changes
                            </button>
                          )}
                        </td>
                      </tr>
                    );
                  })}
                </tbody>
              </table>
            </div>
          </section>
        </div>
      )}

      {/* TAB 2: OPEN DECISIONS REGISTER (Section 18 OD-001..OD-014) */}
      {tab === 'OPEN_DECISIONS' && (
        <section className="bg-white border border-slate-200 rounded-lg overflow-hidden">
          <div className="px-6 py-4 border-b border-slate-200">
            <h2 className="font-display text-base font-semibold text-slate-900">
              Section 18 — Open Decisions &amp; Business Sign-Off Register
            </h2>
            <p className="text-xs text-slate-500 mt-0.5">
              Unresolved items use configurable placeholders. Signing off OD-002 unlocks marking product credit policies as Approved.
            </p>
          </div>
          <div className="overflow-x-auto">
            <table className="w-full text-xs">
              <thead>
                <tr className="border-b border-slate-200 bg-slate-50/70 text-slate-500">
                  <th className="text-left font-medium px-6 py-3">ID</th>
                  <th className="text-left font-medium px-4 py-3">Decision / Business Input Required</th>
                  <th className="text-left font-medium px-4 py-3">Owner</th>
                  <th className="text-left font-medium px-4 py-3">Blocking Area</th>
                  <th className="text-left font-medium px-4 py-3">Status</th>
                  <th className="text-right font-medium px-6 py-3">Action</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-slate-200">
                {data.openDecisions.map((item) => (
                  <tr key={item.id} className="hover:bg-slate-50/60">
                    <td className="px-6 py-3 font-mono font-semibold text-slate-900 whitespace-nowrap">
                      {item.id}
                    </td>
                    <td className="px-4 py-3 text-slate-800">{item.decisionRequired}</td>
                    <td className="px-4 py-3 text-slate-600 whitespace-nowrap">{item.ownerToConfirm}</td>
                    <td className="px-4 py-3 text-slate-600 whitespace-nowrap">{item.blockingArea}</td>
                    <td className="px-4 py-3 whitespace-nowrap">
                      <span
                        className={`font-semibold ${
                          item.status === 'SIGNED_OFF' ? 'text-emerald-700' : 'text-amber-700'
                        }`}
                      >
                        {item.status === 'SIGNED_OFF' ? 'Signed Off' : 'Pending Sign-Off'}
                      </span>
                      {item.signedOffBy && (
                        <div className="text-[11px] text-slate-400">{item.signedOffBy}</div>
                      )}
                    </td>
                    <td className="px-6 py-3 text-right whitespace-nowrap">
                      {currentUser.role !== 'AUDITOR' && (
                        <button
                          type="button"
                          disabled={busy === item.id}
                          onClick={() => toggleOpenDecision(item)}
                          className="inline-flex items-center gap-1 text-xs font-medium text-blue-700 hover:underline disabled:opacity-50"
                        >
                          <CheckCircle2 className="w-3.5 h-3.5" />
                          <span>{item.status === 'SIGNED_OFF' ? 'Reopen' : 'Record Sign-Off'}</span>
                        </button>
                      )}
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        </section>
      )}

      {/* TAB 3: USERS, ROLES & RBAC ADMINISTRATION (FR-AUTH-001..005) */}
      {tab === 'USERS_RBAC' && (
        <div className="space-y-6">
          {currentUser.role === 'SYSTEM_ADMIN' && !data.passcodeEnforced && (
            <form
              onSubmit={claimAdminPasscode}
              className="bg-white border border-slate-200 rounded-lg p-5 flex flex-col sm:flex-row sm:items-end justify-between gap-4"
            >
              <div className="space-y-1">
                <div className="flex items-center gap-2 text-sm font-semibold text-slate-900">
                  <Lock className="w-4 h-4 text-blue-700" />
                  <span>Enable Production Workspace Passcode (Optional)</span>
                </div>
                <p className="text-xs text-slate-500">
                  Currently in sandbox evaluation mode. Setting a passcode hashes it on the server with scrypt and enforces password + MFA sign-in.
                </p>
              </div>
              <div className="flex items-center gap-2 shrink-0">
                <input
                  type="password"
                  required
                  minLength={8}
                  value={newPasscode}
                  onChange={(e) => setNewPasscode(e.target.value)}
                  placeholder="Min 8 characters..."
                  className="px-3 py-2 text-xs border border-slate-300 rounded-md w-48"
                />
                <button
                  type="submit"
                  disabled={busy === 'CLAIM_PASS'}
                  className="px-3.5 py-2 text-xs font-medium text-white bg-[#0B1F3A] hover:bg-slate-800 rounded-md whitespace-nowrap"
                >
                  Enable Passcode
                </button>
              </div>
            </form>
          )}

          <section className="bg-white border border-slate-200 rounded-lg overflow-hidden">
            <div className="px-6 py-4 border-b border-slate-200 flex items-center justify-between">
              <div>
                <h2 className="font-display text-base font-semibold text-slate-900">
                  13-Role RBAC User Directory &amp; Authority Limits
                </h2>
                <p className="text-xs text-slate-500 mt-0.5">
                  System Administrator manages activation, lockout, and MFA policies (with zero automatic credit approval authority).
                </p>
              </div>
              {currentUser.role !== 'SYSTEM_ADMIN' && (
                <span className="text-xs text-slate-500">Switch to System Administrator to modify accounts</span>
              )}
            </div>

            <div className="overflow-x-auto">
              <table className="w-full text-xs">
                <thead>
                  <tr className="border-b border-slate-200 bg-slate-50/70 text-slate-500">
                    <th className="text-left font-medium px-6 py-3">User &amp; Email</th>
                    <th className="text-left font-medium px-4 py-3">Assigned Role</th>
                    <th className="text-left font-medium px-4 py-3">Branch / Scope</th>
                    <th className="text-right font-medium px-4 py-3">Approval Authority</th>
                    <th className="text-left font-medium px-4 py-3">MFA Policy</th>
                    <th className="text-left font-medium px-4 py-3">Account Status</th>
                    <th className="text-right font-medium px-6 py-3">Admin Controls</th>
                  </tr>
                </thead>
                <tbody className="divide-y divide-slate-200">
                  {data.users.map((u) => (
                    <tr key={u.id} className="hover:bg-slate-50/60">
                      <td className="px-6 py-3">
                        <div className="font-medium text-slate-900">{u.name}</div>
                        <div className="text-slate-500 font-mono text-[11px]">{u.email}</div>
                      </td>
                      <td className="px-4 py-3 font-medium text-slate-800 whitespace-nowrap">
                        {USER_ROLE_LABELS[u.role]}
                      </td>
                      <td className="px-4 py-3 text-slate-600 whitespace-nowrap">
                        {u.branch} · {u.region}
                        {u.dsaCode ? ` · ${u.dsaCode}` : ''}
                      </td>
                      <td className="px-4 py-3 text-right font-mono tabular-nums text-slate-800 whitespace-nowrap">
                        {u.approvalLimitLakhs > 0 ? `Up to ₹${u.approvalLimitLakhs}L` : 'None'}
                      </td>
                      <td className="px-4 py-3 whitespace-nowrap">
                        <span className={u.mfaEnabled ? 'text-emerald-700 font-medium' : 'text-slate-500'}>
                          {u.mfaEnabled ? 'Enforced' : 'Optional'}
                        </span>
                      </td>
                      <td className="px-4 py-3 whitespace-nowrap">
                        <span
                          className={`font-semibold ${
                            u.status === 'ACTIVE'
                              ? 'text-emerald-700'
                              : u.status === 'LOCKED'
                              ? 'text-red-700'
                              : 'text-slate-500'
                          }`}
                        >
                          {u.status}
                        </span>
                      </td>
                      <td className="px-6 py-3 text-right whitespace-nowrap">
                        {currentUser.role === 'SYSTEM_ADMIN' && (
                          <div className="inline-flex items-center gap-3">
                            <button
                              type="button"
                              disabled={busy === u.id}
                              onClick={() => updateUser(u.id, { mfaEnabled: !u.mfaEnabled })}
                              className="text-blue-700 hover:underline font-medium"
                            >
                              Toggle MFA
                            </button>
                            {u.id !== currentUser.id && (
                              <button
                                type="button"
                                disabled={busy === u.id}
                                onClick={() =>
                                  updateUser(u.id, {
                                    status: u.status === 'ACTIVE' ? 'LOCKED' : 'ACTIVE',
                                  })
                                }
                                className="text-slate-700 hover:text-slate-900 font-medium"
                              >
                                {u.status === 'ACTIVE' ? 'Lock' : 'Activate'}
                              </button>
                            )}
                          </div>
                        )}
                      </td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          </section>
        </div>
      )}

      {/* TAB 4: TAMPER-RESISTANT AUDIT TRAIL (NFR-005 & Section 14) */}
      {tab === 'AUDIT_TRAIL' && (
        <section className="bg-white border border-slate-200 rounded-lg overflow-hidden">
          <div className="px-6 py-4 border-b border-slate-200 flex flex-col sm:flex-row sm:items-center justify-between gap-4">
            <div className="flex items-center gap-2">
              <ShieldCheck className="w-4 h-4 text-[#0B1F3A]" />
              <div>
                <h2 className="font-display text-base font-semibold text-slate-900">
                  Append-Only Security &amp; Origination Audit Trail
                </h2>
                <p className="text-xs text-slate-500">
                  Records material data changes, policy rule edits, deviation mitigants, workflow transitions, and approvals.
                </p>
              </div>
            </div>
            <div className="relative w-64">
              <Search className="w-4 h-4 text-slate-400 absolute left-3 top-1/2 -translate-y-1/2" />
              <input
                value={auditSearch}
                onChange={(e) => setAuditSearch(e.target.value)}
                placeholder="Filter action, actor, or ID..."
                className="w-full pl-9 pr-3 py-1.5 text-xs border border-slate-300 rounded-md"
              />
            </div>
          </div>

          <div className="overflow-x-auto">
            <table className="w-full text-xs">
              <thead>
                <tr className="border-b border-slate-200 bg-slate-50/70 text-slate-500">
                  <th className="text-left font-medium px-6 py-3">Timestamp</th>
                  <th className="text-left font-medium px-4 py-3">Actor &amp; Role</th>
                  <th className="text-left font-medium px-4 py-3">Action &amp; Entity</th>
                  <th className="text-left font-medium px-4 py-3">Details / Before → After</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-slate-200">
                {filteredAudits.map((ev) => (
                  <tr key={ev.id} className="hover:bg-slate-50/60">
                    <td className="px-6 py-3 font-mono text-slate-500 whitespace-nowrap">
                      {new Date(ev.timestamp).toLocaleString()}
                    </td>
                    <td className="px-4 py-3 whitespace-nowrap">
                      <div className="font-medium text-slate-900">{ev.actorName}</div>
                      <div className="text-[11px] text-slate-500">{USER_ROLE_LABELS[ev.actorRole]}</div>
                    </td>
                    <td className="px-4 py-3 whitespace-nowrap">
                      <div className="font-mono font-semibold text-slate-900">{ev.action}</div>
                      <div className="font-mono text-[11px] text-blue-700">
                        {ev.entityType} · {ev.entityId}
                      </div>
                    </td>
                    <td className="px-4 py-3 text-slate-700">
                      <div>{ev.summary}</div>
                      {(ev.before || ev.after) && (
                        <div className="font-mono text-[11px] text-slate-500 mt-0.5">
                          {ev.before || '—'} → {ev.after || '—'}
                        </div>
                      )}
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        </section>
      )}
    </div>
  );
};
