import React, { useEffect, useState } from 'react';
import { CloudOff, RefreshCw, Save, UploadCloud, Wifi } from 'lucide-react';
import { ApiError, apiRequest } from '../api/client';
import {
  LOAN_PRODUCT_LABELS,
  type LoanApplication,
  type LoanProduct,
  type OfflineDraftItem,
  type SourcingChannel,
  type UserAccount,
} from '../shared/types';
import { formatLakhsOrCrores } from '../shared/calculations';

interface FieldMobileViewProps {
  applications: LoanApplication[];
  currentUser: UserAccount;
  onSynced: () => Promise<void>;
  onOpenApplication: (id: string) => void;
}

const STORAGE_KEY = 'loanfac_field_offline_drafts_v1';

export const FieldMobileView: React.FC<FieldMobileViewProps> = ({
  applications,
  currentUser,
  onSynced,
  onOpenApplication,
}) => {
  const [isOffline, setIsOffline] = useState(true);
  const [drafts, setDrafts] = useState<OfflineDraftItem[]>(() => {
    try {
      const raw = window.localStorage.getItem(STORAGE_KEY);
      if (raw) return JSON.parse(raw) as OfflineDraftItem[];
    } catch {
      // ignore
    }
    return [];
  });

  // Field capture inputs
  const [product, setProduct] = useState<LoanProduct>('HOME_LOAN');
  const [applicantName, setApplicantName] = useState('');
  const [mobile, setMobile] = useState('');
  const [pan, setPan] = useState('');
  const [requestedAmount, setRequestedAmount] = useState('6200000');
  const [requestedTenureMonths, setRequestedTenureMonths] = useState('240');
  const [propertyCity, setPropertyCity] = useState('Navi Mumbai');
  const [sourcingChannel, setSourcingChannel] = useState<SourcingChannel>('Direct');
  const [busyId, setBusyId] = useState<string | null>(null);
  const [feedback, setFeedback] = useState<{ type: 'ok' | 'err'; text: string } | null>(null);

  useEffect(() => {
    try {
      window.localStorage.setItem(STORAGE_KEY, JSON.stringify(drafts));
    } catch {
      // ignore quota errors
    }
  }, [drafts]);

  const isReadOnly = currentUser.role === 'AUDITOR';

  const handleSaveOfflineDraft = (e: React.FormEvent) => {
    e.preventDefault();
    if (!applicantName.trim()) return;
    const item: OfflineDraftItem = {
      localDraftId: `OFF-${Date.now().toString(36).toUpperCase()}`,
      idempotencyKey: `IDEM-MOB-${Date.now().toString(36).toUpperCase()}-${Math.floor(Math.random() * 999)}`,
      product,
      applicantName: applicantName.trim(),
      mobile: mobile.trim(),
      pan: pan.trim().toUpperCase(),
      requestedAmount: Number(requestedAmount),
      requestedTenureMonths: Number(requestedTenureMonths),
      propertyCity: propertyCity.trim(),
      sourcingChannel,
      updatedAtLocal: new Date().toISOString(),
      syncStatus: isOffline ? 'LOCAL_ONLY' : 'QUEUED',
    };
    setDrafts((prev) => [item, ...prev]);
    setApplicantName('');
    setMobile('');
    setPan('');
    setFeedback({
      type: 'ok',
      text: `Saved offline draft ${item.localDraftId} locally. Survives app reload; idempotency key ${item.idempotencyKey} assigned.`,
    });
  };

  // Seed a stale edit conflict against an existing application to test FR-MOB-006
  const createConflictSimulation = () => {
    const target = applications[0];
    if (!target) return;
    const item: OfflineDraftItem = {
      localDraftId: `OFF-CONF-${Date.now().toString(36).toUpperCase()}`,
      idempotencyKey: `IDEM-CONF-${Date.now().toString(36).toUpperCase()}`,
      targetApplicationId: target.id,
      baseServerVersion: Math.max(0, target.version - 1),
      product: target.product,
      applicantName: target.parties[0]?.fullName || 'Applicant',
      mobile: target.parties[0]?.mobile || '',
      pan: '',
      requestedAmount: target.requestedAmount + 400000,
      requestedTenureMonths: target.requestedTenureMonths,
      propertyCity: target.properties[0]?.streetCity || 'Mumbai',
      sourcingChannel: target.sourcingChannel,
      updatedAtLocal: new Date().toISOString(),
      syncStatus: 'QUEUED',
    };
    setDrafts((prev) => [item, ...prev]);
    setFeedback({
      type: 'ok',
      text: `Queued simulated stale edit for ${target.id} (local base v${item.baseServerVersion} vs server v${target.version}). Switch Online and click Sync to observe conflict detection.`,
    });
  };

  const syncDraft = async (
    draft: OfflineDraftItem,
    resolutionMode: 'DETECT' | 'FORCE_OVERWRITE' = 'DETECT'
  ) => {
    if (isOffline) {
      setFeedback({ type: 'err', text: 'Device is currently Offline. Switch to Online to synchronise queued drafts.' });
      return;
    }
    setFeedback(null);
    setBusyId(draft.localDraftId);
    try {
      const res = await apiRequest<{
        status: 'SYNCED' | 'DEDUPLICATED';
        applicationId: string;
        message?: string;
      }>('/api/offline-sync', {
        method: 'POST',
        body: { draft, resolutionMode },
      });

      setDrafts((prev) =>
        prev.map((d) =>
          d.localDraftId === draft.localDraftId
            ? {
                ...d,
                targetApplicationId: res.applicationId,
                syncStatus: 'SYNCED',
                conflictServerSnapshot: undefined,
              }
            : d
        )
      );
      setFeedback({
        type: 'ok',
        text:
          res.message ||
          `Synchronised ${draft.localDraftId} → Server Application ${res.applicationId}.`,
      });
      await onSynced();
    } catch (err) {
      if (err instanceof ApiError && err.status === 409 && err.data && typeof err.data === 'object') {
        const snap = (err.data as { serverSnapshot?: OfflineDraftItem['conflictServerSnapshot']; message?: string });
        setDrafts((prev) =>
          prev.map((d) =>
            d.localDraftId === draft.localDraftId
              ? { ...d, syncStatus: 'CONFLICT', conflictServerSnapshot: snap.serverSnapshot }
              : d
          )
        );
        setFeedback({
          type: 'err',
          text: snap.message || 'Server version conflict detected. Choose how to resolve without silent data loss.',
        });
      } else {
        setFeedback({ type: 'err', text: err instanceof Error ? err.message : 'Sync failed.' });
      }
    } finally {
      setBusyId(null);
    }
  };

  const keepServerVersion = (localDraftId: string) => {
    setDrafts((prev) => prev.filter((d) => d.localDraftId !== localDraftId));
    setFeedback({ type: 'ok', text: 'Kept authoritative server version and discarded conflicting local draft.' });
  };

  return (
    <div className="space-y-6">
      <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-4">
        <div>
          <h1 className="font-display text-2xl font-bold text-slate-900">
            Field Sales Offline Capture &amp; Sync Workbench
          </h1>
          <p className="text-sm text-slate-600 mt-1">
            Mirrors the Android Sales Executive workflow (FR-MOB-001 to FR-MOB-007): persistent local drafts, idempotent retries, and explicit conflict resolution.
          </p>
        </div>

        <div className="flex items-center gap-2 shrink-0">
          <button
            type="button"
            onClick={() => setIsOffline((v) => !v)}
            className={`inline-flex items-center gap-2 px-4 py-2 text-xs font-medium rounded-md border transition-colors whitespace-nowrap ${
              isOffline
                ? 'bg-amber-50 border-amber-300 text-amber-900'
                : 'bg-emerald-50 border-emerald-300 text-emerald-900'
            }`}
          >
            {isOffline ? <CloudOff className="w-4 h-4" /> : <Wifi className="w-4 h-4" />}
            <span>{isOffline ? 'Mode: Offline (Local Queue)' : 'Mode: Online (Sync Ready)'}</span>
          </button>
        </div>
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

      <div className="grid grid-cols-1 lg:grid-cols-12 gap-6 items-start">
        {/* Field Capture Form */}
        <form
          onSubmit={handleSaveOfflineDraft}
          className="lg:col-span-5 bg-white border border-slate-200 rounded-lg p-6 space-y-4"
        >
          <div className="border-b border-slate-200 pb-3">
            <h2 className="font-display text-base font-semibold text-slate-900">
              Capture Offline Application Draft
            </h2>
            <p className="text-xs text-slate-500 mt-0.5">
              Drafts persist locally across restarts and sync via idempotency keys when connectivity returns.
            </p>
          </div>

          <div className="space-y-3">
            <div>
              <label className="block text-xs font-medium text-slate-600 mb-1">Loan Product</label>
              <select
                disabled={isReadOnly}
                value={product}
                onChange={(e) => setProduct(e.target.value as LoanProduct)}
                className="w-full px-3 py-2 text-sm bg-white border border-slate-300 rounded-md"
              >
                <option value="HOME_LOAN">Home Loan</option>
                <option value="COMMERCIAL_PROPERTY">Commercial Property Purchase Loan</option>
                <option value="LOAN_AGAINST_PROPERTY">Loan Against Property</option>
              </select>
            </div>
            <div>
              <label className="block text-xs font-medium text-slate-600 mb-1">Applicant Full Name *</label>
              <input
                required
                disabled={isReadOnly}
                value={applicantName}
                onChange={(e) => setApplicantName(e.target.value)}
                placeholder="e.g. Pranav Joshi"
                className="w-full px-3 py-2 text-sm border border-slate-300 rounded-md"
              />
            </div>
            <div className="grid grid-cols-2 gap-3">
              <div>
                <label className="block text-xs font-medium text-slate-600 mb-1">Mobile *</label>
                <input
                  required
                  disabled={isReadOnly}
                  value={mobile}
                  onChange={(e) => setMobile(e.target.value.replace(/\D/g, '').slice(0, 10))}
                  placeholder="9820012345"
                  className="w-full px-3 py-2 text-sm font-mono border border-slate-300 rounded-md"
                />
              </div>
              <div>
                <label className="block text-xs font-medium text-slate-600 mb-1">PAN</label>
                <input
                  disabled={isReadOnly}
                  value={pan}
                  onChange={(e) => setPan(e.target.value.toUpperCase().slice(0, 10))}
                  placeholder="ABCDE1234F"
                  className="w-full px-3 py-2 text-sm font-mono uppercase border border-slate-300 rounded-md"
                />
              </div>
            </div>
            <div className="grid grid-cols-2 gap-3">
              <div>
                <label className="block text-xs font-medium text-slate-600 mb-1">Loan Amount (INR)</label>
                <input
                  type="number"
                  required
                  disabled={isReadOnly}
                  value={requestedAmount}
                  onChange={(e) => setRequestedAmount(e.target.value)}
                  className="w-full px-3 py-2 text-sm font-mono border border-slate-300 rounded-md"
                />
              </div>
              <div>
                <label className="block text-xs font-medium text-slate-600 mb-1">Tenure (Months)</label>
                <input
                  type="number"
                  required
                  disabled={isReadOnly}
                  value={requestedTenureMonths}
                  onChange={(e) => setRequestedTenureMonths(e.target.value)}
                  className="w-full px-3 py-2 text-sm font-mono border border-slate-300 rounded-md"
                />
              </div>
            </div>
            <div className="grid grid-cols-2 gap-3">
              <div>
                <label className="block text-xs font-medium text-slate-600 mb-1">Property City</label>
                <input
                  disabled={isReadOnly}
                  value={propertyCity}
                  onChange={(e) => setPropertyCity(e.target.value)}
                  className="w-full px-3 py-2 text-sm border border-slate-300 rounded-md"
                />
              </div>
              <div>
                <label className="block text-xs font-medium text-slate-600 mb-1">Sourcing Channel</label>
                <select
                  disabled={isReadOnly}
                  value={sourcingChannel}
                  onChange={(e) => setSourcingChannel(e.target.value as SourcingChannel)}
                  className="w-full px-3 py-2 text-sm bg-white border border-slate-300 rounded-md"
                >
                  <option>Direct</option>
                  <option>DSA</option>
                  <option>DST</option>
                  <option>Connector</option>
                  <option>Others</option>
                </select>
              </div>
            </div>
          </div>

          {!isReadOnly && (
            <div className="pt-2 flex flex-col gap-2">
              <button
                type="submit"
                className="w-full inline-flex items-center justify-center gap-2 px-4 py-2 text-xs font-medium text-white bg-blue-700 hover:bg-blue-800 rounded-md"
              >
                <Save className="w-3.5 h-3.5" />
                <span>Save to Local Offline Store</span>
              </button>
              <button
                type="button"
                onClick={createConflictSimulation}
                className="w-full px-4 py-2 text-xs font-medium text-slate-700 bg-slate-100 hover:bg-slate-200 rounded-md"
              >
                Simulate Stale Edit Conflict (FR-MOB-006)
              </button>
            </div>
          )}
        </form>

        {/* Local Sync Queue */}
        <section className="lg:col-span-7 bg-white border border-slate-200 rounded-lg overflow-hidden">
          <div className="px-6 py-4 border-b border-slate-200 flex items-center justify-between">
            <div>
              <h2 className="font-display text-base font-semibold text-slate-900">
                Local Device Draft Queue ({drafts.length})
              </h2>
              <p className="text-xs text-slate-500 mt-0.5">
                Server remains authoritative. Retry clicks reuse the same idempotency key to prevent duplicate applications.
              </p>
            </div>
          </div>

          <div className="divide-y divide-slate-200">
            {drafts.map((d) => (
              <div key={d.localDraftId} className="p-5 space-y-3">
                <div className="flex flex-wrap items-start justify-between gap-3">
                  <div>
                    <div className="font-medium text-slate-900 text-sm">
                      {d.applicantName}{' '}
                      <span className="font-mono text-xs text-slate-500">({d.localDraftId})</span>
                    </div>
                    <div className="text-xs text-slate-500 mt-0.5">
                      {LOAN_PRODUCT_LABELS[d.product]} ·{' '}
                      <span className="font-mono">{formatLakhsOrCrores(d.requestedAmount)}</span> · {d.propertyCity}
                    </div>
                    <div className="text-[11px] font-mono text-slate-400 mt-0.5">
                      Idempotency Key: {d.idempotencyKey}
                      {d.targetApplicationId ? ` · Target: ${d.targetApplicationId}` : ''}
                    </div>
                  </div>

                  <div className="flex items-center gap-2">
                    <span
                      className={`text-xs font-semibold ${
                        d.syncStatus === 'SYNCED'
                          ? 'text-emerald-700'
                          : d.syncStatus === 'CONFLICT'
                          ? 'text-red-700'
                          : 'text-amber-700'
                      }`}
                    >
                      {d.syncStatus}
                    </span>

                    {!isReadOnly && d.syncStatus !== 'CONFLICT' && (
                      <button
                        type="button"
                        disabled={busyId === d.localDraftId}
                        onClick={() => syncDraft(d, 'DETECT')}
                        className="inline-flex items-center gap-1.5 px-3 py-1.5 text-xs font-medium text-white bg-[#0B1F3A] hover:bg-slate-800 rounded-md disabled:opacity-50"
                      >
                        {d.syncStatus === 'SYNCED' ? (
                          <>
                            <RefreshCw className="w-3 h-3" />
                            <span>Test Idempotent Retry</span>
                          </>
                        ) : (
                          <>
                            <UploadCloud className="w-3.5 h-3.5" />
                            <span>Sync Now</span>
                          </>
                        )}
                      </button>
                    )}

                    {d.syncStatus === 'SYNCED' && d.targetApplicationId && (
                      <button
                        type="button"
                        onClick={() => onOpenApplication(d.targetApplicationId!)}
                        className="text-xs font-medium text-blue-700 hover:underline"
                      >
                        Open Case
                      </button>
                    )}
                  </div>
                </div>

                {/* Conflict Resolution Box (FR-MOB-006) */}
                {d.syncStatus === 'CONFLICT' && d.conflictServerSnapshot && (
                  <div className="p-4 bg-red-50/70 border border-red-200 rounded-md space-y-2.5 text-xs">
                    <div className="font-semibold text-red-800">
                      Edit Conflict Detected — Silent Overwrite Blocked
                    </div>
                    <div className="grid grid-cols-2 gap-4 font-mono">
                      <div>
                        <div className="text-slate-500">Authoritative Server (v{d.conflictServerSnapshot.version})</div>
                        <div className="text-slate-900 font-semibold">
                          Amount: {formatLakhsOrCrores(d.conflictServerSnapshot.requestedAmount)}
                        </div>
                      </div>
                      <div>
                        <div className="text-slate-500">Local Offline Draft (Base v{d.baseServerVersion})</div>
                        <div className="text-red-800 font-semibold">
                          Amount: {formatLakhsOrCrores(d.requestedAmount)}
                        </div>
                      </div>
                    </div>
                    <div className="flex items-center gap-2 pt-1">
                      <button
                        type="button"
                        onClick={() => keepServerVersion(d.localDraftId)}
                        className="px-3 py-1.5 font-medium text-slate-700 bg-white border border-slate-300 rounded-md"
                      >
                        Keep Server Version
                      </button>
                      <button
                        type="button"
                        onClick={() => syncDraft(d, 'FORCE_OVERWRITE')}
                        className="px-3 py-1.5 font-medium text-white bg-red-700 hover:bg-red-800 rounded-md"
                      >
                        Overwrite with Local Draft
                      </button>
                    </div>
                  </div>
                )}
              </div>
            ))}
            {drafts.length === 0 && (
              <div className="p-10 text-center text-sm text-slate-500">
                No offline drafts queued on this device. Capture an offline application on the left or simulate a version conflict.
              </div>
            )}
          </div>
        </section>
      </div>
    </div>
  );
};
