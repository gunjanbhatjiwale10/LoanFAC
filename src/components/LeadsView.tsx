import React, { useState } from 'react';
import { ArrowRight, Plus, RefreshCw, Search, UserCheck } from 'lucide-react';
import { apiRequest } from '../api/client';
import {
  LOAN_PRODUCT_LABELS,
  type Lead,
  type LoanApplication,
  type LoanProduct,
  type SourcingChannel,
  type UserAccount,
} from '../shared/types';
import { formatLakhsOrCrores } from '../shared/calculations';

interface LeadsViewProps {
  leads: Lead[];
  users: { id: string; name: string; role: string; status: string }[];
  currentUser: UserAccount;
  onRefresh: () => Promise<void>;
  onOpenApplication: (id: string) => void;
}

export const LeadsView: React.FC<LeadsViewProps> = ({
  leads,
  users,
  currentUser,
  onRefresh,
  onOpenApplication,
}) => {
  const [search, setSearch] = useState('');
  const [showCreate, setShowCreate] = useState(false);
  const [reassignLead, setReassignLead] = useState<Lead | null>(null);
  const [reassignTargetId, setReassignTargetId] = useState('');
  const [reassignReason, setReassignReason] = useState('');
  const [error, setError] = useState<string | null>(null);
  const [busyId, setBusyId] = useState<string | null>(null);

  // New lead state
  const [customerName, setCustomerName] = useState('');
  const [mobile, setMobile] = useState('');
  const [email, setEmail] = useState('');
  const [pan, setPan] = useState('');
  const [product, setProduct] = useState<LoanProduct>('HOME_LOAN');
  const [requestedAmount, setRequestedAmount] = useState('7500000');
  const [city, setCity] = useState('Mumbai');
  const [sourcingChannel, setSourcingChannel] = useState<SourcingChannel>('DSA');
  const [sourcingPartnerName, setSourcingPartnerName] = useState('Apex Home Finserv');
  const [sourcingPartnerCode, setSourcingPartnerCode] = useState('DSA-MH-408');

  const isReadOnly = currentUser.role === 'AUDITOR';

  const filtered = leads.filter((l) => {
    const q = search.trim().toLowerCase();
    if (!q) return true;
    return (
      l.id.toLowerCase().includes(q) ||
      l.customerName.toLowerCase().includes(q) ||
      l.mobile.includes(q) ||
      l.sourcingPartnerName.toLowerCase().includes(q)
    );
  });

  const handleCreateLead = async (e: React.FormEvent) => {
    e.preventDefault();
    setError(null);
    setBusyId('CREATE');
    try {
      await apiRequest('/api/leads', {
        method: 'POST',
        body: {
          customerName,
          mobile,
          email,
          pan,
          product,
          requestedAmount: Number(requestedAmount),
          city,
          sourcingChannel,
          sourcingPartnerName,
          sourcingPartnerCode,
        },
      });
      setCustomerName('');
      setMobile('');
      setEmail('');
      setPan('');
      setShowCreate(false);
      await onRefresh();
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Failed to create lead.');
    } finally {
      setBusyId(null);
    }
  };

  const handleConvert = async (leadId: string) => {
    setError(null);
    setBusyId(leadId);
    try {
      const res = await apiRequest<{ application: LoanApplication }>(`/api/leads/${leadId}/convert`, {
        method: 'POST',
      });
      await onRefresh();
      onOpenApplication(res.application.id);
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Failed to convert lead.');
    } finally {
      setBusyId(null);
    }
  };

  const handleReassignSubmit = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!reassignLead) return;
    setError(null);
    setBusyId(reassignLead.id);
    try {
      await apiRequest(`/api/leads/${reassignLead.id}/reassign`, {
        method: 'PATCH',
        body: { targetUserId: reassignTargetId, reason: reassignReason },
      });
      setReassignLead(null);
      setReassignReason('');
      await onRefresh();
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Reassignment failed.');
    } finally {
      setBusyId(null);
    }
  };

  return (
    <div className="space-y-6">
      <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-4">
        <div>
          <h1 className="font-display text-2xl font-bold text-slate-900">
            Leads &amp; Sourcing Management
          </h1>
          <p className="text-sm text-slate-600 mt-1">
            Capture leads with automated duplicate matching, audited ownership transfer, and zero-rekey application conversion.
          </p>
        </div>

        {!isReadOnly && (
          <button
            type="button"
            onClick={() => setShowCreate((v) => !v)}
            className="inline-flex items-center gap-2 px-4 py-2 text-xs font-medium text-white bg-blue-700 hover:bg-blue-800 rounded-md transition-colors whitespace-nowrap shrink-0"
          >
            <Plus className="w-4 h-4" />
            <span>{showCreate ? 'Close Form' : 'New Lead'}</span>
          </button>
        )}
      </div>

      {error && (
        <div className="p-3.5 bg-red-50 border border-red-200 rounded-md text-xs text-red-700">
          {error}
        </div>
      )}

      {/* Create Lead Form */}
      {showCreate && (
        <form
          onSubmit={handleCreateLead}
          className="bg-white border border-slate-200 rounded-lg p-6 space-y-5"
        >
          <div className="border-b border-slate-200 pb-3">
            <h2 className="font-display text-base font-semibold text-slate-900">
              Register New Sourcing Lead
            </h2>
            <p className="text-xs text-slate-500 mt-0.5">
              Duplicate checks run automatically against existing mobile numbers, emails, and PAN records.
            </p>
          </div>

          <div className="grid grid-cols-1 md:grid-cols-3 gap-4">
            <Field label="Customer Full Name *">
              <input
                required
                value={customerName}
                onChange={(e) => setCustomerName(e.target.value)}
                placeholder="e.g. Vikramaditya Kulkarni"
                className="w-full px-3 py-2 text-sm border border-slate-300 rounded-md"
              />
            </Field>
            <Field label="Mobile Number (10 digits) *">
              <input
                required
                value={mobile}
                onChange={(e) => setMobile(e.target.value.replace(/\D/g, '').slice(0, 10))}
                placeholder="9820411822"
                className="w-full px-3 py-2 text-sm font-mono border border-slate-300 rounded-md"
              />
            </Field>
            <Field label="Email Address">
              <input
                type="email"
                value={email}
                onChange={(e) => setEmail(e.target.value)}
                placeholder="name@example.in"
                className="w-full px-3 py-2 text-sm border border-slate-300 rounded-md"
              />
            </Field>
            <Field label="PAN (Optional for Lead)">
              <input
                value={pan}
                onChange={(e) => setPan(e.target.value.toUpperCase().slice(0, 10))}
                placeholder="ABCDE1234F"
                className="w-full px-3 py-2 text-sm font-mono uppercase border border-slate-300 rounded-md"
              />
            </Field>
            <Field label="Loan Product *">
              <select
                value={product}
                onChange={(e) => setProduct(e.target.value as LoanProduct)}
                className="w-full px-3 py-2 text-sm border border-slate-300 rounded-md bg-white"
              >
                <option value="HOME_LOAN">Home Loan</option>
                <option value="COMMERCIAL_PROPERTY">Commercial Property Purchase Loan</option>
                <option value="LOAN_AGAINST_PROPERTY">Loan Against Property (LAP)</option>
              </select>
            </Field>
            <Field label="Requested Loan Amount (INR) *">
              <input
                type="number"
                required
                min={100000}
                step={50000}
                value={requestedAmount}
                onChange={(e) => setRequestedAmount(e.target.value)}
                className="w-full px-3 py-2 text-sm font-mono tabular-nums border border-slate-300 rounded-md"
              />
            </Field>
            <Field label="City / Location *">
              <input
                required
                value={city}
                onChange={(e) => setCity(e.target.value)}
                className="w-full px-3 py-2 text-sm border border-slate-300 rounded-md"
              />
            </Field>
            <Field label="Sourcing Category *">
              <select
                value={sourcingChannel}
                onChange={(e) => setSourcingChannel(e.target.value as SourcingChannel)}
                disabled={currentUser.role === 'DSA_CONNECTOR'}
                className="w-full px-3 py-2 text-sm border border-slate-300 rounded-md bg-white disabled:bg-slate-100"
              >
                <option value="DSA">DSA</option>
                <option value="DST">DST</option>
                <option value="Direct">Direct</option>
                <option value="Connector">Connector</option>
                <option value="Others">Others</option>
              </select>
            </Field>
            <Field label="DSA / DST / Connector Name & Code">
              <div className="grid grid-cols-2 gap-2">
                <input
                  value={sourcingPartnerName}
                  onChange={(e) => setSourcingPartnerName(e.target.value)}
                  placeholder="Partner Name"
                  className="w-full px-2.5 py-2 text-sm border border-slate-300 rounded-md"
                />
                <input
                  value={sourcingPartnerCode}
                  onChange={(e) => setSourcingPartnerCode(e.target.value)}
                  placeholder="Code"
                  className="w-full px-2.5 py-2 text-sm font-mono border border-slate-300 rounded-md"
                />
              </div>
            </Field>
          </div>

          <div className="flex justify-end gap-3 pt-2">
            <button
              type="button"
              onClick={() => setShowCreate(false)}
              className="px-4 py-2 text-xs font-medium text-slate-700 bg-white border border-slate-300 rounded-md hover:bg-slate-50"
            >
              Cancel
            </button>
            <button
              type="submit"
              disabled={busyId === 'CREATE'}
              className="px-4 py-2 text-xs font-medium text-white bg-blue-700 hover:bg-blue-800 rounded-md disabled:opacity-50"
            >
              {busyId === 'CREATE' ? 'Registering...' : 'Save Lead'}
            </button>
          </div>
        </form>
      )}

      {/* Search & Filter */}
      <div className="bg-white border border-slate-200 rounded-lg">
        <div className="px-6 py-4 border-b border-slate-200 flex items-center justify-between gap-4">
          <div className="relative flex-1 max-w-sm">
            <Search className="w-4 h-4 text-slate-400 absolute left-3 top-1/2 -translate-y-1/2" />
            <input
              value={search}
              onChange={(e) => setSearch(e.target.value)}
              placeholder="Search lead ID, customer, mobile, or partner..."
              className="w-full pl-9 pr-3 py-2 text-sm border border-slate-300 rounded-md focus:outline-none focus:ring-2 focus:ring-blue-600"
            />
          </div>
          <div className="text-xs text-slate-500 font-mono tabular-nums">
            {filtered.length} lead(s)
          </div>
        </div>

        <div className="overflow-x-auto">
          <table className="w-full text-sm">
            <thead>
              <tr className="border-b border-slate-200 bg-slate-50/60 text-xs text-slate-500">
                <th className="text-left font-medium px-6 py-3">Lead ID</th>
                <th className="text-left font-medium px-4 py-3">Customer &amp; Contact</th>
                <th className="text-left font-medium px-4 py-3">Product &amp; Amount</th>
                <th className="text-left font-medium px-4 py-3">Sourcing Attribution</th>
                <th className="text-left font-medium px-4 py-3">Owner</th>
                <th className="text-left font-medium px-4 py-3">Status &amp; Duplicate Check</th>
                <th className="text-right font-medium px-6 py-3">Actions</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-slate-200">
              {filtered.map((lead) => (
                <tr key={lead.id} className="hover:bg-slate-50/70">
                  <td className="px-6 py-3.5 font-mono text-xs font-semibold text-slate-900 whitespace-nowrap">
                    {lead.id}
                  </td>
                  <td className="px-4 py-3.5">
                    <div className="font-medium text-slate-900">{lead.customerName}</div>
                    <div className="text-xs text-slate-500 font-mono tabular-nums">
                      {lead.mobile} · {lead.city}
                    </div>
                  </td>
                  <td className="px-4 py-3.5">
                    <div className="text-slate-800">{LOAN_PRODUCT_LABELS[lead.product]}</div>
                    <div className="text-xs font-mono tabular-nums font-medium text-slate-600">
                      {formatLakhsOrCrores(lead.requestedAmount)}
                    </div>
                  </td>
                  <td className="px-4 py-3.5 text-xs">
                    <div className="font-medium text-slate-800">{lead.sourcingChannel}</div>
                    <div className="text-slate-500">
                      {lead.sourcingPartnerName} ({lead.sourcingPartnerCode})
                    </div>
                  </td>
                  <td className="px-4 py-3.5 text-xs text-slate-700">
                    <div>{lead.assignedUserName}</div>
                    {lead.ownershipHistory.length > 0 && (
                      <div className="text-[11px] text-slate-400">
                        Reassigned {lead.ownershipHistory.length}x
                      </div>
                    )}
                  </td>
                  <td className="px-4 py-3.5 text-xs">
                    <div className="font-medium text-slate-800">{lead.status}</div>
                    {lead.duplicateFlag ? (
                      <div className="text-amber-700 font-medium mt-0.5">
                        Duplicate match: {lead.duplicateMatchIds.join(', ')}
                      </div>
                    ) : (
                      <div className="text-emerald-700 mt-0.5">Unique record</div>
                    )}
                  </td>
                  <td className="px-6 py-3.5 text-right whitespace-nowrap">
                    <div className="inline-flex items-center gap-3">
                      {!isReadOnly && !lead.linkedApplicationId && (
                        <>
                          <button
                            type="button"
                            onClick={() => {
                              setReassignLead(lead);
                              setReassignTargetId(users[0]?.id || '');
                            }}
                            className="inline-flex items-center gap-1 text-xs font-medium text-slate-600 hover:text-slate-900"
                          >
                            <UserCheck className="w-3.5 h-3.5" />
                            <span>Reassign</span>
                          </button>
                          <button
                            type="button"
                            disabled={busyId === lead.id}
                            onClick={() => handleConvert(lead.id)}
                            className="inline-flex items-center gap-1 text-xs font-semibold text-blue-700 hover:text-blue-900 disabled:opacity-50"
                          >
                            <RefreshCw className={`w-3.5 h-3.5 ${busyId === lead.id ? 'animate-spin' : ''}`} />
                            <span>Convert to App</span>
                          </button>
                        </>
                      )}
                      {lead.linkedApplicationId && (
                        <button
                          type="button"
                          onClick={() => onOpenApplication(lead.linkedApplicationId!)}
                          className="inline-flex items-center gap-1 text-xs font-medium text-blue-700 hover:text-blue-900 font-mono"
                        >
                          <span>{lead.linkedApplicationId}</span>
                          <ArrowRight className="w-3.5 h-3.5" />
                        </button>
                      )}
                    </div>
                  </td>
                </tr>
              ))}
              {filtered.length === 0 && (
                <tr>
                  <td colSpan={7} className="px-6 py-10 text-center text-sm text-slate-500">
                    No matching leads found.
                  </td>
                </tr>
              )}
            </tbody>
          </table>
        </div>
      </div>

      {/* Ownership Reassignment Modal (FR-LEAD-006) */}
      {reassignLead && (
        <div className="fixed inset-0 bg-slate-900/40 flex items-center justify-center p-4 z-50">
          <form
            onSubmit={handleReassignSubmit}
            className="w-full max-w-md bg-white border border-slate-200 rounded-lg p-6 space-y-4"
          >
            <h3 className="font-display text-base font-semibold text-slate-900">
              Reassign Lead Ownership ({reassignLead.id})
            </h3>
            <p className="text-xs text-slate-500">
              Current Owner: {reassignLead.assignedUserName}. Ownership changes and reasons are recorded in the audit trail.
            </p>
            <Field label="New Assigned User *">
              <select
                required
                value={reassignTargetId}
                onChange={(e) => setReassignTargetId(e.target.value)}
                className="w-full px-3 py-2 text-sm border border-slate-300 rounded-md bg-white"
              >
                {users
                  .filter((u) => u.status === 'ACTIVE')
                  .map((u) => (
                    <option key={u.id} value={u.id}>
                      {u.name} ({u.role})
                    </option>
                  ))}
              </select>
            </Field>
            <Field label="Reason for Ownership Transfer *">
              <textarea
                required
                rows={3}
                value={reassignReason}
                onChange={(e) => setReassignReason(e.target.value)}
                placeholder="e.g. Territory realignment / executive workload balancing"
                className="w-full px-3 py-2 text-sm border border-slate-300 rounded-md"
              />
            </Field>
            <div className="flex justify-end gap-2 pt-2">
              <button
                type="button"
                onClick={() => setReassignLead(null)}
                className="px-3.5 py-2 text-xs font-medium text-slate-700 border border-slate-300 rounded-md"
              >
                Cancel
              </button>
              <button
                type="submit"
                disabled={busyId === reassignLead.id}
                className="px-3.5 py-2 text-xs font-medium text-white bg-blue-700 hover:bg-blue-800 rounded-md"
              >
                Confirm Transfer
              </button>
            </div>
          </form>
        </div>
      )}
    </div>
  );
};

const Field: React.FC<{ label: string; children: React.ReactNode }> = ({ label, children }) => (
  <div>
    <label className="block text-xs font-medium text-slate-700 mb-1">{label}</label>
    {children}
  </div>
);
