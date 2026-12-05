import React, { useState } from 'react';
import { Lock, ShieldCheck } from 'lucide-react';
import { apiRequest } from '../api/client';
import { USER_ROLE_LABELS, type UserAccount } from '../shared/types';

interface AuthScreenProps {
  availableUsers: {
    id: string;
    name: string;
    email: string;
    role: UserAccount['role'];
    branch: string;
    status: string;
    mfaEnabled: boolean;
  }[];
  passcodeEnforced: boolean;
  onAuthenticated: (token: string, user: UserAccount) => void;
}

export const AuthScreen: React.FC<AuthScreenProps> = ({
  availableUsers,
  passcodeEnforced,
  onAuthenticated,
}) => {
  const [email, setEmail] = useState(availableUsers[2]?.email || availableUsers[0]?.email || '');
  const [passcode, setPasscode] = useState('');
  const [mfaCode, setMfaCode] = useState('');
  const [error, setError] = useState<string | null>(null);
  const [loading, setLoading] = useState(false);

  const selectedUser = availableUsers.find((u) => u.email === email);

  const handleSubmit = async (e: React.FormEvent) => {
    e.preventDefault();
    setError(null);
    setLoading(true);
    try {
      const res = await apiRequest<{ token: string; user: UserAccount }>('/api/auth/login', {
        method: 'POST',
        body: { email, passcode, mfaCode },
        skipAuth: true,
      });
      onAuthenticated(res.token, res.user);
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Sign-in failed.');
    } finally {
      setLoading(false);
    }
  };

  return (
    <div className="min-h-screen bg-slate-50 flex items-center justify-center p-6">
      <div className="w-full max-w-md bg-white border border-slate-200 rounded-lg p-8">
        <div className="mb-8">
          <div className="flex items-center gap-2.5 text-[#0B1F3A] mb-2">
            <ShieldCheck className="w-6 h-6 text-blue-700" />
            <span className="font-display text-xl font-bold tracking-tight">LoanFAC LOS</span>
          </div>
          <p className="text-sm text-slate-600">
            Loan Origination System — Sign in with your authorised role credentials.
          </p>
        </div>

        <form onSubmit={handleSubmit} className="space-y-5">
          <div>
            <label className="block text-xs font-medium text-slate-700 mb-1.5">
              Authorised User Account
            </label>
            <select
              value={email}
              onChange={(e) => setEmail(e.target.value)}
              className="w-full px-3 py-2.5 text-sm bg-white border border-slate-300 rounded-md focus:outline-none focus:ring-2 focus:ring-blue-600 focus:border-blue-600"
            >
              {availableUsers.map((u) => (
                <option key={u.id} value={u.email}>
                  {u.name} — {USER_ROLE_LABELS[u.role]} ({u.status})
                </option>
              ))}
            </select>
            {selectedUser && (
              <p className="mt-1.5 text-xs text-slate-500">
                Branch: {selectedUser.branch} · MFA: {selectedUser.mfaEnabled ? 'Required' : 'Optional'}
              </p>
            )}
          </div>

          {passcodeEnforced && (
            <>
              <div>
                <label className="block text-xs font-medium text-slate-700 mb-1.5">
                  Workspace Passcode
                </label>
                <input
                  type="password"
                  required
                  value={passcode}
                  onChange={(e) => setPasscode(e.target.value)}
                  placeholder="Enter workspace passcode"
                  className="w-full px-3 py-2.5 text-sm bg-white border border-slate-300 rounded-md focus:outline-none focus:ring-2 focus:ring-blue-600"
                />
              </div>

              {selectedUser?.mfaEnabled && (
                <div>
                  <label className="block text-xs font-medium text-slate-700 mb-1.5">
                    6-Digit MFA Verification Code
                  </label>
                  <input
                    type="text"
                    inputMode="numeric"
                    maxLength={6}
                    required
                    value={mfaCode}
                    onChange={(e) => setMfaCode(e.target.value.replace(/\D/g, ''))}
                    placeholder="123456"
                    className="w-full px-3 py-2.5 text-sm font-mono tabular-nums bg-white border border-slate-300 rounded-md focus:outline-none focus:ring-2 focus:ring-blue-600"
                  />
                </div>
              )}
            </>
          )}

          {error && (
            <div className="p-3 bg-red-50 border border-red-200 rounded-md text-xs text-red-700">
              {error}
            </div>
          )}

          <button
            type="submit"
            disabled={loading}
            className="w-full flex items-center justify-center gap-2 px-4 py-2.5 text-sm font-medium text-white bg-blue-700 hover:bg-blue-800 rounded-md transition-colors disabled:opacity-50"
          >
            <Lock className="w-4 h-4" />
            <span>{loading ? 'Authenticating...' : 'Sign In to LoanFAC LOS'}</span>
          </button>
        </form>

        <div className="mt-6 pt-5 border-t border-slate-200 text-xs text-slate-500 space-y-1">
          <p>Server-side RBAC, Maker-Checker controls, and role-based PII masking are enforced on every request.</p>
          {!passcodeEnforced && (
            <p className="text-amber-700">
              Evaluation mode active. Configure a workspace passcode in Governance &gt; Users to enforce password sign-in.
            </p>
          )}
        </div>
      </div>
    </div>
  );
};
