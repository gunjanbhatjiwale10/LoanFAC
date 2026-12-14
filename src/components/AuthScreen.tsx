import React, { useState } from 'react';
import { KeyRound, Lock, ShieldCheck, UserPlus } from 'lucide-react';
import { ApiError, apiRequest } from '../api/client';
import type { BootstrapStatus, SecuritySettings, UserAccount } from '../shared/types';

interface AuthScreenProps {
  bootstrapStatus: BootstrapStatus;
  onAuthenticated: (
    token: string,
    user: UserAccount,
    securitySettings: SecuritySettings,
    meta?: {
      mustChangePassword?: boolean;
      mfaRecommendedByPolicy?: boolean;
      mfaEnrollmentRequired?: boolean;
    }
  ) => void;
  onBootstrapCompleted: () => Promise<void>;
}

export const AuthScreen: React.FC<AuthScreenProps> = ({
  bootstrapStatus,
  onAuthenticated,
  onBootstrapCompleted,
}) => {
  // First-time System Administrator Bootstrap state
  const [bootUserId, setBootUserId] = useState('ADMIN-001');
  const [bootName, setBootName] = useState('');
  const [bootEmployeeId, setBootEmployeeId] = useState('EMP-ADMIN-001');
  const [bootEmail, setBootEmail] = useState('');
  const [bootBranch, setBootBranch] = useState('Head Office');
  const [bootPassword, setBootPassword] = useState('');
  const [bootConfirmPassword, setBootConfirmPassword] = useState('');
  const [bootSecret, setBootSecret] = useState('');

  // Standard Sign-In & Password Reset state
  const [authTab, setAuthTab] = useState<'SIGN_IN' | 'REDEEM_RESET'>('SIGN_IN');
  const [identifier, setIdentifier] = useState('');
  const [password, setPassword] = useState('');
  const [totpCode, setTotpCode] = useState('');
  const [mfaPrompted, setMfaPrompted] = useState(false);

  // Redeem single-use password reset state
  const [resetIdentifier, setResetIdentifier] = useState('');
  const [resetToken, setResetToken] = useState('');
  const [resetNewPassword, setResetNewPassword] = useState('');
  const [resetConfirmPassword, setResetConfirmPassword] = useState('');

  const [error, setError] = useState<string | null>(null);
  const [notice, setNotice] = useState<string | null>(null);
  const [loading, setLoading] = useState(false);

  const policy = bootstrapStatus.securitySettings;

  const handleBootstrapSubmit = async (e: React.FormEvent) => {
    e.preventDefault();
    setError(null);
    if (bootPassword !== bootConfirmPassword) {
      setError('Password and confirmation password do not match.');
      return;
    }
    setLoading(true);
    try {
      const res = await apiRequest<{
        token: string;
        user: UserAccount;
        securitySettings: SecuritySettings;
      }>('/api/iam/bootstrap', {
        method: 'POST',
        body: {
          userId: bootUserId.trim().toUpperCase(),
          name: bootName.trim(),
          employeeId: bootEmployeeId.trim(),
          email: bootEmail.trim().toLowerCase(),
          branch: bootBranch.trim() || 'Head Office',
          password: bootPassword,
          bootstrapSecret: bootSecret.trim() || undefined,
        },
        skipAuth: true,
      });
      await onBootstrapCompleted();
      onAuthenticated(res.token, res.user, res.securitySettings);
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Initial System Administrator setup failed.');
    } finally {
      setLoading(false);
    }
  };

  const handleSignInSubmit = async (e: React.FormEvent) => {
    e.preventDefault();
    setError(null);
    setNotice(null);
    setLoading(true);
    try {
      const res = await apiRequest<{
        token: string;
        user: UserAccount;
        securitySettings: SecuritySettings;
        mustChangePassword?: boolean;
        mfaRecommendedByPolicy?: boolean;
        mfaEnrollmentRequired?: boolean;
      }>('/api/auth/login', {
        method: 'POST',
        body: {
          identifier: identifier.trim(),
          password,
          totpCode: totpCode.trim() || undefined,
        },
        skipAuth: true,
      });
      onAuthenticated(res.token, res.user, res.securitySettings, {
        mustChangePassword: res.mustChangePassword,
        mfaRecommendedByPolicy: res.mfaRecommendedByPolicy,
        mfaEnrollmentRequired: res.mfaEnrollmentRequired,
      });
    } catch (err) {
      if (err instanceof ApiError && err.data && typeof err.data === 'object' && 'mfaRequired' in err.data) {
        setMfaPrompted(true);
      }
      setError(err instanceof Error ? err.message : 'Authentication failed.');
    } finally {
      setLoading(false);
    }
  };

  const handleRedeemResetSubmit = async (e: React.FormEvent) => {
    e.preventDefault();
    setError(null);
    setNotice(null);
    if (resetNewPassword !== resetConfirmPassword) {
      setError('New password and confirmation do not match.');
      return;
    }
    setLoading(true);
    try {
      const res = await apiRequest<{ ok: boolean; message: string }>('/api/auth/complete-password-reset', {
        method: 'POST',
        body: {
          identifier: resetIdentifier.trim(),
          resetToken: resetToken.trim(),
          newPassword: resetNewPassword,
        },
        skipAuth: true,
      });
      setNotice(res.message);
      setIdentifier(resetIdentifier.trim());
      setPassword('');
      setResetToken('');
      setResetNewPassword('');
      setResetConfirmPassword('');
      setAuthTab('SIGN_IN');
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Password reset failed.');
    } finally {
      setLoading(false);
    }
  };

  if (!bootstrapStatus.bootstrapped) {
    return (
      <div className="min-h-screen bg-slate-50 flex items-center justify-center p-6">
        <div className="w-full max-w-xl bg-white border border-slate-200 rounded-lg overflow-hidden">
          <div className="bg-[#0B1F3A] px-8 py-6 text-white">
            <div className="flex items-center gap-2.5 mb-2">
              <ShieldCheck className="w-6 h-6 text-blue-400" />
              <span className="font-display text-xl font-bold tracking-tight">LoanFAC LOS</span>
            </div>
            <h1 className="font-display text-lg font-semibold text-white">
              First-Time System Administrator Setup
            </h1>
            <p className="text-xs text-slate-300 mt-1">
              Zero-Cost Local Baseline ({bootstrapStatus.dbEngine.toUpperCase()}) · One-Time Provisioning (IAM-BOOT-001)
            </p>
          </div>

          <div className="p-8">
            <div className="mb-6 p-3.5 bg-slate-50 border border-slate-200 rounded-md text-xs text-slate-700 leading-relaxed">
              No default or hardcoded administrator credentials are shipped with LoanFAC LOS. Create the initial
              System Administrator account below. Once provisioned, this bootstrap route is permanently disabled and
              additional accounts are managed inside System Administration.
            </div>

            {!bootstrapStatus.bootstrapSecretConfigured && (
              <div className="mb-5 p-4 bg-red-50 border border-red-200 rounded-md text-xs text-red-900 space-y-2">
                <div className="font-semibold">
                  Bootstrap Blocked — Mandatory LOS_BOOTSTRAP_SECRET Not Configured
                </div>
                <p>
                  {bootstrapStatus.bootstrapConfigError ||
                    'LOS_BOOTSTRAP_SECRET must be set to a non-placeholder value of at least 16 characters outside the source repository before provisioning the first System Administrator.'}
                </p>
                <div className="p-2.5 bg-white border border-red-200 rounded font-mono text-[11px] text-slate-800 space-y-1 overflow-x-auto">
                  <div># Generate a strong local bootstrap secret (do not commit .env):</div>
                  <div>node -e &quot;console.log(require(&apos;crypto&apos;).randomBytes(24).toString(&apos;hex&apos;))&quot;</div>
                  <div># Set LOS_BOOTSTRAP_SECRET=&lt;generated&gt; in .env and restart the local server</div>
                </div>
              </div>
            )}

            <form onSubmit={handleBootstrapSubmit} className="space-y-4">
              <div>
                <label className="block text-xs font-medium text-slate-700 mb-1.5">
                  Mandatory One-Time Bootstrap Secret (from LOS_BOOTSTRAP_SECRET) *
                </label>
                <input
                  type="password"
                  required
                  disabled={!bootstrapStatus.bootstrapSecretConfigured}
                  value={bootSecret}
                  onChange={(e) => setBootSecret(e.target.value)}
                  placeholder="Enter externally supplied LOS_BOOTSTRAP_SECRET"
                  className="w-full px-3 py-2 text-sm bg-white border border-slate-300 rounded-md focus:outline-none focus:ring-2 focus:ring-blue-600 disabled:bg-slate-100"
                />
              </div>

              <div className="grid grid-cols-1 sm:grid-cols-2 gap-4">
                <div>
                  <label className="block text-xs font-medium text-slate-700 mb-1.5">
                    Unique User ID
                  </label>
                  <input
                    type="text"
                    required
                    value={bootUserId}
                    onChange={(e) => setBootUserId(e.target.value.toUpperCase())}
                    placeholder="ADMIN-001"
                    className="w-full px-3 py-2 text-sm font-mono bg-white border border-slate-300 rounded-md focus:outline-none focus:ring-2 focus:ring-blue-600"
                  />
                </div>
                <div>
                  <label className="block text-xs font-medium text-slate-700 mb-1.5">
                    Employee Identifier
                  </label>
                  <input
                    type="text"
                    required
                    value={bootEmployeeId}
                    onChange={(e) => setBootEmployeeId(e.target.value)}
                    placeholder="EMP-ADMIN-001"
                    className="w-full px-3 py-2 text-sm font-mono bg-white border border-slate-300 rounded-md focus:outline-none focus:ring-2 focus:ring-blue-600"
                  />
                </div>
              </div>

              <div className="grid grid-cols-1 sm:grid-cols-2 gap-4">
                <div>
                  <label className="block text-xs font-medium text-slate-700 mb-1.5">
                    Administrator Full Name
                  </label>
                  <input
                    type="text"
                    required
                    value={bootName}
                    onChange={(e) => setBootName(e.target.value)}
                    placeholder="e.g. Rajesh Verma"
                    className="w-full px-3 py-2 text-sm bg-white border border-slate-300 rounded-md focus:outline-none focus:ring-2 focus:ring-blue-600"
                  />
                </div>
                <div>
                  <label className="block text-xs font-medium text-slate-700 mb-1.5">
                    Corporate Email Address
                  </label>
                  <input
                    type="email"
                    required
                    value={bootEmail}
                    onChange={(e) => setBootEmail(e.target.value)}
                    placeholder="admin@loanfac.in"
                    className="w-full px-3 py-2 text-sm bg-white border border-slate-300 rounded-md focus:outline-none focus:ring-2 focus:ring-blue-600"
                  />
                </div>
              </div>

              <div>
                <label className="block text-xs font-medium text-slate-700 mb-1.5">
                  Primary Branch / Office
                </label>
                <input
                  type="text"
                  required
                  value={bootBranch}
                  onChange={(e) => setBootBranch(e.target.value)}
                  className="w-full px-3 py-2 text-sm bg-white border border-slate-300 rounded-md focus:outline-none focus:ring-2 focus:ring-blue-600"
                />
              </div>

              <div className="grid grid-cols-1 sm:grid-cols-2 gap-4">
                <div>
                  <label className="block text-xs font-medium text-slate-700 mb-1.5">
                    Strong Password
                  </label>
                  <input
                    type="password"
                    required
                    value={bootPassword}
                    onChange={(e) => setBootPassword(e.target.value)}
                    placeholder={`Min ${policy.minPasswordLength} chars`}
                    className="w-full px-3 py-2 text-sm bg-white border border-slate-300 rounded-md focus:outline-none focus:ring-2 focus:ring-blue-600"
                  />
                </div>
                <div>
                  <label className="block text-xs font-medium text-slate-700 mb-1.5">
                    Confirm Password
                  </label>
                  <input
                    type="password"
                    required
                    value={bootConfirmPassword}
                    onChange={(e) => setBootConfirmPassword(e.target.value)}
                    placeholder="Re-enter password"
                    className="w-full px-3 py-2 text-sm bg-white border border-slate-300 rounded-md focus:outline-none focus:ring-2 focus:ring-blue-600"
                  />
                </div>
              </div>

              <p className="text-xs text-slate-500">
                Password policy: at least {policy.minPasswordLength} characters
                {policy.requireUppercase ? ', 1 uppercase letter' : ''}
                {policy.requireNumber ? ', 1 digit' : ''}
                {policy.requireSpecialChar ? ', 1 special character' : ''}. Stored using per-user salted scrypt hashing.
              </p>

              {error && (
                <div className="p-3 bg-red-50 border border-red-200 rounded-md text-xs text-red-700">
                  {error}
                </div>
              )}

              <button
                type="submit"
                disabled={loading || !bootstrapStatus.bootstrapSecretConfigured}
                className="w-full flex items-center justify-center gap-2 px-4 py-2.5 text-sm font-medium text-white bg-blue-700 hover:bg-blue-800 rounded-md transition-colors disabled:opacity-50"
              >
                <UserPlus className="w-4 h-4" />
                <span>{loading ? 'Provisioning System Administrator...' : 'Create First System Administrator'}</span>
              </button>
            </form>
          </div>
        </div>
      </div>
    );
  }

  return (
    <div className="min-h-screen bg-slate-50 flex items-center justify-center p-6">
      <div className="w-full max-w-md bg-white border border-slate-200 rounded-lg overflow-hidden">
        <div className="bg-[#0B1F3A] px-8 py-6 text-white">
          <div className="flex items-center gap-2.5 mb-2">
            <ShieldCheck className="w-6 h-6 text-blue-400" />
            <span className="font-display text-xl font-bold tracking-tight">LoanFAC LOS</span>
          </div>
          <p className="text-xs text-slate-300">
            Loan Origination System · Zero-Cost Local Baseline ({bootstrapStatus.dbEngine.toUpperCase()})
          </p>
        </div>

        <div className="px-8 pt-6">
          <div className="flex border-b border-slate-200 gap-6">
            <button
              type="button"
              onClick={() => {
                setAuthTab('SIGN_IN');
                setError(null);
              }}
              className={`pb-3 text-xs font-semibold border-b-2 transition-colors whitespace-nowrap ${
                authTab === 'SIGN_IN'
                  ? 'border-blue-700 text-blue-700'
                  : 'border-transparent text-slate-500 hover:text-slate-800'
              }`}
            >
              Credential Sign In
            </button>
            <button
              type="button"
              onClick={() => {
                setAuthTab('REDEEM_RESET');
                setError(null);
              }}
              className={`pb-3 text-xs font-semibold border-b-2 transition-colors whitespace-nowrap ${
                authTab === 'REDEEM_RESET'
                  ? 'border-blue-700 text-blue-700'
                  : 'border-transparent text-slate-500 hover:text-slate-800'
              }`}
            >
              Redeem Password Reset Token
            </button>
          </div>
        </div>

        <div className="p-8 pt-6">
          {notice && (
            <div className="mb-4 p-3 bg-emerald-50 border border-emerald-200 rounded-md text-xs text-emerald-800">
              {notice}
            </div>
          )}

          {authTab === 'SIGN_IN' ? (
            <form onSubmit={handleSignInSubmit} className="space-y-4">
              <div>
                <label className="block text-xs font-medium text-slate-700 mb-1.5">
                  User ID or Corporate Email
                </label>
                <input
                  type="text"
                  required
                  autoComplete="username"
                  value={identifier}
                  onChange={(e) => setIdentifier(e.target.value)}
                  placeholder="ADMIN-001 or name@loanfac.in"
                  className="w-full px-3 py-2.5 text-sm bg-white border border-slate-300 rounded-md focus:outline-none focus:ring-2 focus:ring-blue-600"
                />
              </div>

              <div>
                <label className="block text-xs font-medium text-slate-700 mb-1.5">
                  Password
                </label>
                <input
                  type="password"
                  required
                  autoComplete="current-password"
                  value={password}
                  onChange={(e) => setPassword(e.target.value)}
                  placeholder="Enter your password"
                  className="w-full px-3 py-2.5 text-sm bg-white border border-slate-300 rounded-md focus:outline-none focus:ring-2 focus:ring-blue-600"
                />
              </div>

              <div>
                <div className="flex items-center justify-between mb-1.5">
                  <label className="block text-xs font-medium text-slate-700">
                    Authenticator Code (TOTP MFA)
                  </label>
                  <span className="text-[11px] text-slate-500">
                    {mfaPrompted ? 'Required for this account' : 'If MFA enrolled'}
                  </span>
                </div>
                <input
                  type="text"
                  inputMode="numeric"
                  maxLength={6}
                  required={mfaPrompted}
                  value={totpCode}
                  onChange={(e) => setTotpCode(e.target.value.replace(/\D/g, ''))}
                  placeholder="6-digit RFC 6238 TOTP code"
                  className="w-full px-3 py-2.5 text-sm font-mono tabular-nums bg-white border border-slate-300 rounded-md focus:outline-none focus:ring-2 focus:ring-blue-600"
                />
              </div>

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
          ) : (
            <form onSubmit={handleRedeemResetSubmit} className="space-y-4">
              <p className="text-xs text-slate-600">
                Enter the expiring single-use reset token issued by your System Administrator to set a new password.
              </p>

              <div>
                <label className="block text-xs font-medium text-slate-700 mb-1.5">
                  User ID or Corporate Email
                </label>
                <input
                  type="text"
                  required
                  value={resetIdentifier}
                  onChange={(e) => setResetIdentifier(e.target.value)}
                  placeholder="USR-CRED-01 or user@loanfac.in"
                  className="w-full px-3 py-2 text-sm bg-white border border-slate-300 rounded-md focus:outline-none focus:ring-2 focus:ring-blue-600"
                />
              </div>

              <div>
                <label className="block text-xs font-medium text-slate-700 mb-1.5">
                  Single-Use Reset Token
                </label>
                <input
                  type="text"
                  required
                  value={resetToken}
                  onChange={(e) => setResetToken(e.target.value)}
                  placeholder="LFRST-..."
                  className="w-full px-3 py-2 text-sm font-mono bg-white border border-slate-300 rounded-md focus:outline-none focus:ring-2 focus:ring-blue-600"
                />
              </div>

              <div>
                <label className="block text-xs font-medium text-slate-700 mb-1.5">
                  New Password
                </label>
                <input
                  type="password"
                  required
                  value={resetNewPassword}
                  onChange={(e) => setResetNewPassword(e.target.value)}
                  placeholder={`Min ${policy.minPasswordLength} chars`}
                  className="w-full px-3 py-2 text-sm bg-white border border-slate-300 rounded-md focus:outline-none focus:ring-2 focus:ring-blue-600"
                />
              </div>

              <div>
                <label className="block text-xs font-medium text-slate-700 mb-1.5">
                  Confirm New Password
                </label>
                <input
                  type="password"
                  required
                  value={resetConfirmPassword}
                  onChange={(e) => setResetConfirmPassword(e.target.value)}
                  placeholder="Re-enter new password"
                  className="w-full px-3 py-2 text-sm bg-white border border-slate-300 rounded-md focus:outline-none focus:ring-2 focus:ring-blue-600"
                />
              </div>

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
                <KeyRound className="w-4 h-4" />
                <span>{loading ? 'Updating Password...' : 'Complete Password Reset'}</span>
              </button>
            </form>
          )}

          <div className="mt-6 pt-5 border-t border-slate-200 text-xs text-slate-500 space-y-1">
            <p>
              Server-side RBAC, scrypt password hashing, lockout ({policy.maxFailedLoginAttempts} attempts /{' '}
              {policy.lockoutDurationMinutes}m), and RFC 6238 TOTP MFA are enforced.
            </p>
            <p className="text-slate-400">
              Local development baseline using synthetic test fixtures only. Not authorised for live customer data.
            </p>
          </div>
        </div>
      </div>
    </div>
  );
};
