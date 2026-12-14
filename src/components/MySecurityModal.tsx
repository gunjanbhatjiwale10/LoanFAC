import React, { useState } from 'react';
import { CheckCircle2, Copy, KeyRound, ShieldCheck, ShieldOff, X } from 'lucide-react';
import { apiRequest, setAuthToken } from '../api/client';
import type { SecuritySettings, UserAccount } from '../shared/types';

interface MySecurityModalProps {
  currentUser: UserAccount;
  securitySettings: SecuritySettings;
  forcedPasswordChange?: boolean;
  forcedMfaEnrollment?: boolean;
  onUserUpdated: (user: UserAccount) => void;
  onClose: () => void;
}

interface TotpEnrollmentState {
  secret: string;
  otpauthUri: string;
  issuer: string;
  accountLabel: string;
}

export const MySecurityModal: React.FC<MySecurityModalProps> = ({
  currentUser,
  securitySettings,
  forcedPasswordChange = false,
  forcedMfaEnrollment = false,
  onUserUpdated,
  onClose,
}) => {
  const mustEnrollMfa = forcedMfaEnrollment && !currentUser.mfaEnrolled;
  const lockedOpen = forcedPasswordChange || mustEnrollMfa;
  const [tab, setTab] = useState<'PASSWORD' | 'MFA'>(forcedPasswordChange ? 'PASSWORD' : 'MFA');
  const [currentPassword, setCurrentPassword] = useState('');
  const [newPassword, setNewPassword] = useState('');
  const [confirmPassword, setConfirmPassword] = useState('');

  const [enrollment, setEnrollment] = useState<TotpEnrollmentState | null>(null);
  const [verifyCode, setVerifyCode] = useState('');
  const [disableReauthPassword, setDisableReauthPassword] = useState('');
  const [copiedSecret, setCopiedSecret] = useState(false);

  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [success, setSuccess] = useState<string | null>(null);

  const handleChangePassword = async (e: React.FormEvent) => {
    e.preventDefault();
    setError(null);
    setSuccess(null);
    if (newPassword !== confirmPassword) {
      setError('New password and confirmation do not match.');
      return;
    }
    setBusy(true);
    try {
      const res = await apiRequest<{ ok: boolean; user: UserAccount; token?: string }>('/api/auth/change-password', {
        method: 'POST',
        body: { currentPassword, newPassword },
      });
      if (res.token) setAuthToken(res.token);
      onUserUpdated(res.user);
      setCurrentPassword('');
      setNewPassword('');
      setConfirmPassword('');
      setSuccess('Password updated successfully. Stored hash replaced and prior sessions revoked.');
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Failed to change password.');
    } finally {
      setBusy(false);
    }
  };

  const handleStartMfaEnroll = async () => {
    setError(null);
    setSuccess(null);
    setBusy(true);
    try {
      const res = await apiRequest<TotpEnrollmentState>('/api/auth/mfa/enroll', { method: 'POST' });
      setEnrollment(res);
      setVerifyCode('');
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Failed to start TOTP MFA enrollment.');
    } finally {
      setBusy(false);
    }
  };

  const handleVerifyMfaEnroll = async (e: React.FormEvent) => {
    e.preventDefault();
    setError(null);
    setSuccess(null);
    setBusy(true);
    try {
      const res = await apiRequest<{ ok: boolean; user: UserAccount; token?: string }>('/api/auth/mfa/verify-enroll', {
        method: 'POST',
        body: { totpCode: verifyCode.trim() },
      });
      if (res.token) setAuthToken(res.token);
      onUserUpdated(res.user);
      setEnrollment(null);
      setVerifyCode('');
      setSuccess('RFC 6238 TOTP MFA verified, encrypted at rest, and prior sessions rotated.');
    } catch (err) {
      setError(err instanceof Error ? err.message : 'TOTP verification failed.');
    } finally {
      setBusy(false);
    }
  };

  const handleDisableMfa = async (e: React.FormEvent) => {
    e.preventDefault();
    setError(null);
    setSuccess(null);
    setBusy(true);
    try {
      const res = await apiRequest<{ ok: boolean; user: UserAccount; token?: string }>('/api/auth/mfa/disable', {
        method: 'POST',
        body: { reauthPassword: disableReauthPassword },
      });
      if (res.token) setAuthToken(res.token);
      onUserUpdated(res.user);
      setDisableReauthPassword('');
      setSuccess('TOTP MFA has been disabled after password re-authentication and prior sessions rotated.');
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Failed to disable TOTP MFA.');
    } finally {
      setBusy(false);
    }
  };

  const handleCopySecret = async (text: string) => {
    try {
      await navigator.clipboard.writeText(text);
      setCopiedSecret(true);
      setTimeout(() => setCopiedSecret(false), 2000);
    } catch {
      // Clipboard blocked in iframe; user can copy from read-only input
    }
  };

  return (
    <div className="fixed inset-0 z-50 bg-slate-900/50 flex items-center justify-center p-4">
      <div className="bg-white border border-slate-200 rounded-lg w-full max-w-lg overflow-hidden">
        <div className="px-6 py-4 border-b border-slate-200 flex items-center justify-between">
          <div>
            <h2 className="font-display text-base font-semibold text-slate-900">
              {forcedPasswordChange
                ? 'Password Update Required'
                : mustEnrollMfa
                  ? 'MFA Enrollment Required by Policy'
                  : 'Account Security & TOTP MFA'}
            </h2>
            <p className="text-xs text-slate-500 mt-0.5">
              {currentUser.name} ({currentUser.id}) · {currentUser.email}
            </p>
          </div>
          {!lockedOpen && (
            <button
              type="button"
              onClick={onClose}
              className="p-1.5 text-slate-400 hover:text-slate-700 rounded-md"
              aria-label="Close security modal"
            >
              <X className="w-4 h-4" />
            </button>
          )}
        </div>

        {!lockedOpen && (
          <div className="px-6 pt-3 border-b border-slate-200 flex gap-6">
            <button
              type="button"
              onClick={() => {
                setTab('MFA');
                setError(null);
                setSuccess(null);
              }}
              className={`pb-3 text-xs font-semibold border-b-2 transition-colors whitespace-nowrap ${
                tab === 'MFA'
                  ? 'border-blue-700 text-blue-700'
                  : 'border-transparent text-slate-500 hover:text-slate-800'
              }`}
            >
              Authenticator MFA (RFC 6238 TOTP)
            </button>
            <button
              type="button"
              onClick={() => {
                setTab('PASSWORD');
                setError(null);
                setSuccess(null);
              }}
              className={`pb-3 text-xs font-semibold border-b-2 transition-colors whitespace-nowrap ${
                tab === 'PASSWORD'
                  ? 'border-blue-700 text-blue-700'
                  : 'border-transparent text-slate-500 hover:text-slate-800'
              }`}
            >
              Change Password
            </button>
          </div>
        )}

        <div className="p-6 space-y-4">
          {forcedPasswordChange && (
            <div className="p-3 bg-amber-50 border border-amber-200 rounded-md text-xs text-amber-900">
              Your account requires a password change before continuing. Your previous password hash will be replaced
              immediately and prior sessions will be revoked.
            </div>
          )}

          {mustEnrollMfa && !forcedPasswordChange && (
            <div className="p-3 bg-amber-50 border border-amber-200 rounded-md text-xs text-amber-900">
              Organisation MFA policy ({securitySettings.mfaPolicy.replace(/_/g, ' ')}) requires TOTP MFA enrollment for
              your role before protected LoanFAC endpoints can be accessed.
            </div>
          )}

          {error && (
            <div className="p-3 bg-red-50 border border-red-200 rounded-md text-xs text-red-700">{error}</div>
          )}
          {success && (
            <div className="p-3 bg-emerald-50 border border-emerald-200 rounded-md text-xs text-emerald-800 flex items-center gap-2">
              <CheckCircle2 className="w-4 h-4 shrink-0" />
              <span>{success}</span>
            </div>
          )}

          {tab === 'PASSWORD' ? (
            <form onSubmit={handleChangePassword} className="space-y-4">
              <div>
                <label className="block text-xs font-medium text-slate-700 mb-1">Current Password</label>
                <input
                  type="password"
                  required
                  value={currentPassword}
                  onChange={(e) => setCurrentPassword(e.target.value)}
                  className="w-full px-3 py-2 text-sm border border-slate-300 rounded-md focus:outline-none focus:ring-2 focus:ring-blue-600"
                />
              </div>
              <div>
                <label className="block text-xs font-medium text-slate-700 mb-1">New Password</label>
                <input
                  type="password"
                  required
                  value={newPassword}
                  onChange={(e) => setNewPassword(e.target.value)}
                  className="w-full px-3 py-2 text-sm border border-slate-300 rounded-md focus:outline-none focus:ring-2 focus:ring-blue-600"
                />
              </div>
              <div>
                <label className="block text-xs font-medium text-slate-700 mb-1">Confirm New Password</label>
                <input
                  type="password"
                  required
                  value={confirmPassword}
                  onChange={(e) => setConfirmPassword(e.target.value)}
                  className="w-full px-3 py-2 text-sm border border-slate-300 rounded-md focus:outline-none focus:ring-2 focus:ring-blue-600"
                />
              </div>
              <p className="text-xs text-slate-500">
                Policy: minimum {securitySettings.minPasswordLength} characters
                {securitySettings.requireUppercase ? ', uppercase' : ''}
                {securitySettings.requireNumber ? ', number' : ''}
                {securitySettings.requireSpecialChar ? ', special character' : ''}.
              </p>
              <div className="flex justify-end gap-2 pt-2">
                {!forcedPasswordChange && (
                  <button
                    type="button"
                    onClick={onClose}
                    className="px-3.5 py-2 text-xs font-medium text-slate-700 bg-white border border-slate-300 hover:bg-slate-50 rounded-md"
                  >
                    Close
                  </button>
                )}
                <button
                  type="submit"
                  disabled={busy}
                  className="inline-flex items-center gap-1.5 px-4 py-2 text-xs font-medium text-white bg-blue-700 hover:bg-blue-800 rounded-md disabled:opacity-50"
                >
                  <KeyRound className="w-3.5 h-3.5" />
                  <span>{busy ? 'Updating...' : 'Update Password'}</span>
                </button>
              </div>
            </form>
          ) : (
            <div className="space-y-4">
              <div className="flex items-center justify-between py-2 border-b border-slate-100">
                <div>
                  <div className="text-xs font-semibold text-slate-800">TOTP Factor Status</div>
                  <div className="text-xs text-slate-500 mt-0.5">
                    Organisation MFA policy: {securitySettings.mfaPolicy.replace(/_/g, ' ')}
                  </div>
                </div>
                <span
                  className={`text-xs font-semibold ${
                    currentUser.mfaEnrolled ? 'text-emerald-700' : 'text-amber-700'
                  }`}
                >
                  {currentUser.mfaEnrolled ? 'Enrolled & Verified' : 'Not Enrolled'}
                </span>
              </div>

              {!currentUser.mfaEnrolled && !enrollment && (
                <div className="space-y-3">
                  <p className="text-xs text-slate-600 leading-relaxed">
                    Enroll an RFC 6238 TOTP authenticator app (such as Google Authenticator, FreeOTP, or Aegis) to
                    require real server-verified 6-digit codes during sign-in. TOTP secrets are encrypted at rest with
                    AES-256-GCM using the external <span className="font-mono">LOS_TOTP_ENCRYPTION_KEY</span> environment
                    variable.
                  </p>
                  <button
                    type="button"
                    onClick={handleStartMfaEnroll}
                    disabled={busy}
                    className="inline-flex items-center gap-2 px-4 py-2 text-xs font-medium text-white bg-blue-700 hover:bg-blue-800 rounded-md disabled:opacity-50"
                  >
                    <ShieldCheck className="w-4 h-4" />
                    <span>{busy ? 'Generating Secret...' : 'Enroll TOTP Authenticator'}</span>
                  </button>
                </div>
              )}

              {enrollment && (
                <form onSubmit={handleVerifyMfaEnroll} className="space-y-4">
                  <div className="p-4 bg-slate-50 border border-slate-200 rounded-md space-y-3">
                    <div className="text-xs font-semibold text-slate-800">
                      Step 1: Add Secret Key to Your Authenticator App
                    </div>
                    <div>
                      <div className="text-[11px] text-slate-500 mb-1">Base32 Secret Key (SHA1 · 6 digits · 30s)</div>
                      <div className="flex items-center gap-2">
                        <input
                          type="text"
                          readOnly
                          value={enrollment.secret}
                          className="flex-1 px-2.5 py-1.5 text-xs font-mono bg-white border border-slate-300 rounded-md select-all"
                        />
                        <button
                          type="button"
                          onClick={() => handleCopySecret(enrollment.secret)}
                          className="inline-flex items-center gap-1 px-2.5 py-1.5 text-xs font-medium text-slate-700 bg-white border border-slate-300 hover:bg-slate-100 rounded-md whitespace-nowrap shrink-0"
                        >
                          <Copy className="w-3.5 h-3.5" />
                          <span>{copiedSecret ? 'Copied' : 'Copy'}</span>
                        </button>
                      </div>
                    </div>
                    <div>
                      <div className="text-[11px] text-slate-500 mb-1">otpauth:// Provisioning URI</div>
                      <input
                        type="text"
                        readOnly
                        value={enrollment.otpauthUri}
                        className="w-full px-2.5 py-1.5 text-[11px] font-mono bg-white border border-slate-300 rounded-md text-slate-600 select-all"
                      />
                    </div>
                  </div>

                  <div>
                    <label className="block text-xs font-medium text-slate-700 mb-1">
                      Step 2: Enter Current 6-Digit Code to Verify Enrollment
                    </label>
                    <input
                      type="text"
                      inputMode="numeric"
                      maxLength={6}
                      required
                      value={verifyCode}
                      onChange={(e) => setVerifyCode(e.target.value.replace(/\D/g, ''))}
                      placeholder="000000"
                      className="w-full px-3 py-2 text-sm font-mono tabular-nums border border-slate-300 rounded-md focus:outline-none focus:ring-2 focus:ring-blue-600"
                    />
                  </div>

                  <div className="flex justify-end gap-2">
                    <button
                      type="button"
                      onClick={() => setEnrollment(null)}
                      className="px-3.5 py-2 text-xs font-medium text-slate-700 bg-white border border-slate-300 hover:bg-slate-50 rounded-md"
                    >
                      Cancel
                    </button>
                    <button
                      type="submit"
                      disabled={busy || verifyCode.length !== 6}
                      className="px-4 py-2 text-xs font-medium text-white bg-blue-700 hover:bg-blue-800 rounded-md disabled:opacity-50"
                    >
                      {busy ? 'Verifying...' : 'Verify & Activate MFA'}
                    </button>
                  </div>
                </form>
              )}

              {currentUser.mfaEnrolled && (
                <form onSubmit={handleDisableMfa} className="space-y-3 pt-2 border-t border-slate-200">
                  <div className="text-xs font-semibold text-slate-800">Disable TOTP MFA (Re-Authentication Required)</div>
                  <p className="text-xs text-slate-500">
                    Per IAM-AUTH-004, disabling an enrolled authentication factor requires password re-authentication.
                  </p>
                  <input
                    type="password"
                    required
                    value={disableReauthPassword}
                    onChange={(e) => setDisableReauthPassword(e.target.value)}
                    placeholder="Confirm current password"
                    className="w-full px-3 py-2 text-sm border border-slate-300 rounded-md focus:outline-none focus:ring-2 focus:ring-blue-600"
                  />
                  <div className="flex justify-end">
                    <button
                      type="submit"
                      disabled={busy}
                      className="inline-flex items-center gap-1.5 px-3.5 py-2 text-xs font-medium text-red-700 bg-red-50 hover:bg-red-100 border border-red-200 rounded-md disabled:opacity-50"
                    >
                      <ShieldOff className="w-3.5 h-3.5" />
                      <span>{busy ? 'Disabling...' : 'Disable TOTP MFA'}</span>
                    </button>
                  </div>
                </form>
              )}
            </div>
          )}
        </div>
      </div>
    </div>
  );
};
