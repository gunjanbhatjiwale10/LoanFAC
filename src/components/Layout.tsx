import React from 'react';
import {
  BarChart3,
  Briefcase,
  FileText,
  KeyRound,
  LogOut,
  RotateCcw,
  Settings,
  Shield,
  Smartphone,
  Users,
} from 'lucide-react';
import { USER_ROLE_LABELS, type UserAccount } from '../shared/types';

export type NavSection =
  | 'dashboard'
  | 'leads'
  | 'applications'
  | 'field_sync'
  | 'governance'
  | 'admin';

export interface SimulationUserOption {
  id: string;
  name: string;
  email: string;
  role: UserAccount['role'];
  branch: string;
  isSynthetic?: boolean;
}

interface LayoutProps {
  activeNav: NavSection;
  onNavigate: (nav: NavSection) => void;
  breadcrumbs: string[];
  topActions?: React.ReactNode;
  currentUser: UserAccount;
  allowTestRoleSimulation: boolean;
  simulatingFromAdmin: boolean;
  originAdminUserId?: string;
  simulationUsers: SimulationUserOption[];
  onSwitchRole: (userId: string) => void;
  onOpenMySecurity: () => void;
  onLogout: () => void;
  children: React.ReactNode;
}

export const Layout: React.FC<LayoutProps> = ({
  activeNav,
  onNavigate,
  breadcrumbs,
  topActions,
  currentUser,
  allowTestRoleSimulation,
  simulatingFromAdmin,
  originAdminUserId,
  simulationUsers,
  onSwitchRole,
  onOpenMySecurity,
  onLogout,
  children,
}) => {
  const canViewSystemAdmin = currentUser.role === 'SYSTEM_ADMIN' || currentUser.role === 'AUDITOR';

  const navItems: { id: NavSection; label: string; icon: React.ComponentType<{ className?: string }> }[] = [
    { id: 'dashboard', label: 'MIS Dashboard', icon: BarChart3 },
    { id: 'leads', label: 'Leads & Sourcing', icon: Users },
    { id: 'applications', label: 'Loan Applications', icon: FileText },
    { id: 'field_sync', label: 'Field Offline Sync', icon: Smartphone },
    { id: 'governance', label: 'Policies & Governance', icon: Shield },
    ...(canViewSystemAdmin ? [{ id: 'admin' as NavSection, label: 'System Administration', icon: Settings }] : []),
  ];

  const showRoleSimulation =
    allowTestRoleSimulation &&
    simulationUsers.length > 0 &&
    (currentUser.role === 'SYSTEM_ADMIN' || simulatingFromAdmin);

  return (
    <div className="min-h-screen flex bg-slate-50 text-slate-900">
      {/* Institutional Navy Sidebar (260px) */}
      <aside className="w-[260px] shrink-0 bg-[#0B1F3A] text-slate-100 flex flex-col border-r border-slate-800 sticky top-0 h-screen">
        {/* Brand Wordmark */}
        <div className="h-16 px-6 flex items-center border-b border-white/10">
          <button
            type="button"
            onClick={() => onNavigate('dashboard')}
            className="flex items-center gap-2.5 text-left focus:outline-none"
          >
            <Briefcase className="w-5 h-5 text-blue-400 shrink-0" />
            <span className="font-display text-lg font-bold tracking-tight text-white whitespace-nowrap">
              LoanFAC LOS
            </span>
          </button>
        </div>

        {/* Navigation */}
        <nav className="flex-1 px-3 py-5 space-y-1 overflow-y-auto">
          {navItems.map((item) => {
            const Icon = item.icon;
            const active = activeNav === item.id;
            return (
              <button
                key={item.id}
                type="button"
                onClick={() => onNavigate(item.id)}
                className={`w-full flex items-center gap-3 px-3.5 py-2.5 text-sm font-medium rounded-md transition-colors whitespace-nowrap ${
                  active
                    ? 'bg-blue-700 text-white'
                    : 'text-slate-300 hover:bg-white/8 hover:text-white'
                }`}
              >
                <Icon className="w-4 h-4 shrink-0" />
                <span className="truncate">{item.label}</span>
              </button>
            );
          })}
        </nav>

        {/* Signed-in Identity & Controlled Security Actions */}
        <div className="p-4 border-t border-white/10 bg-[#08172B] space-y-3">
          <div className="space-y-0.5">
            <div className="text-sm font-medium text-white truncate">{currentUser.name}</div>
            <div className="text-xs text-slate-300 truncate">
              {USER_ROLE_LABELS[currentUser.role]}
            </div>
            <div className="text-[11px] text-slate-400 truncate">
              {currentUser.id} · {currentUser.branch}
              {currentUser.approvalLimitLakhs > 0 ? ` · Limit ₹${currentUser.approvalLimitLakhs}L` : ''}
            </div>
            <div className="text-[11px] text-slate-400 truncate">
              TOTP MFA: {currentUser.mfaEnrolled ? 'Enrolled' : 'Not enrolled'}
            </div>
          </div>

          {showRoleSimulation && (
            <div className="pt-2 border-t border-white/10 space-y-2">
              <label
                htmlFor="role-persona-select"
                className="block text-[11px] font-medium text-amber-300"
              >
                Local Test Role Simulation
              </label>
              <select
                id="role-persona-select"
                value={currentUser.id}
                onChange={(e) => onSwitchRole(e.target.value)}
                className="w-full px-2.5 py-1.5 text-xs bg-[#0F2747] text-slate-100 border border-white/15 rounded-md focus:outline-none focus:ring-2 focus:ring-blue-500"
              >
                {simulationUsers.map((u) => (
                  <option key={u.id} value={u.id}>
                    {USER_ROLE_LABELS[u.role]} — {u.name.split(' ')[0]}
                    {u.isSynthetic ? ' (Synthetic)' : ''}
                  </option>
                ))}
              </select>
              {simulatingFromAdmin && originAdminUserId && (
                <button
                  type="button"
                  onClick={() => onSwitchRole(originAdminUserId)}
                  className="w-full flex items-center justify-center gap-1.5 px-2.5 py-1.5 text-[11px] font-medium text-amber-200 bg-amber-900/40 hover:bg-amber-900/60 border border-amber-500/30 rounded-md whitespace-nowrap"
                >
                  <RotateCcw className="w-3 h-3" />
                  <span>Return to System Admin</span>
                </button>
              )}
            </div>
          )}

          <div className="space-y-1.5">
            {!simulatingFromAdmin && (
              <button
                type="button"
                onClick={onOpenMySecurity}
                className="w-full flex items-center justify-center gap-2 px-3 py-2 text-xs font-medium text-slate-200 hover:text-white bg-white/8 hover:bg-white/15 rounded-md transition-colors whitespace-nowrap"
              >
                <KeyRound className="w-3.5 h-3.5" />
                <span>Account Security &amp; MFA</span>
              </button>
            )}

            <button
              type="button"
              onClick={onLogout}
              className="w-full flex items-center justify-center gap-2 px-3 py-2 text-xs font-medium text-slate-300 hover:text-white bg-white/5 hover:bg-white/10 rounded-md transition-colors whitespace-nowrap"
            >
              <LogOut className="w-3.5 h-3.5" />
              <span>Sign Out</span>
            </button>
          </div>
        </div>
      </aside>

      {/* Main Content Area */}
      <div className="flex-1 min-w-0 flex flex-col">
        {/* Top Bar Contract: Breadcrumbs left, 1-2 primary actions right */}
        <header className="h-16 bg-white border-b border-slate-200 px-8 flex items-center justify-between gap-8 sticky top-0 z-20">
          <div className="flex items-center gap-2 text-sm text-slate-500 min-w-0">
            {breadcrumbs.map((crumb, idx) => (
              <React.Fragment key={`${crumb}-${idx}`}>
                {idx > 0 && <span className="text-slate-300">/</span>}
                <span
                  className={
                    idx === breadcrumbs.length - 1
                      ? 'font-display font-semibold text-slate-900 truncate'
                      : 'truncate'
                  }
                >
                  {crumb}
                </span>
              </React.Fragment>
            ))}
          </div>

          <div className="flex items-center gap-3 shrink-0">{topActions}</div>
        </header>

        <main className="flex-1 p-8 max-w-[1440px] w-full mx-auto">{children}</main>
      </div>
    </div>
  );
};
