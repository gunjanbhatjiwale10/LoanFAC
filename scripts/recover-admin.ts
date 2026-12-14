import 'dotenv/config';
import os from 'os';
import { createLoanFacDatabase } from '../server/db.ts';
import { HASH_ALGORITHM, hashPassword } from '../server/crypto.ts';
import type { SecuritySettings } from '../src/shared/types.ts';

const COMMON_WEAK_PASSWORDS = new Set([
  'password',
  'password123',
  'password@123',
  'admin123',
  'admin@123',
  'administrator',
  '12345678',
  '123456789',
  '1234567890',
  'qwerty123',
  'qwerty@123',
  'welcome123',
  'welcome@123',
  'letmein123',
  'changeme123',
  'loanfac123',
  'loanfac@123',
  'p@ssw0rd',
  'p@ssword1',
  'pass@1234',
  'test@1234',
]);

function validatePasswordPolicy(password: string, settings: SecuritySettings): string | null {
  if (typeof password !== 'string' || password.length < settings.minPasswordLength) {
    return `Password must be at least ${settings.minPasswordLength} characters long.`;
  }
  if (settings.requireUppercase && !/[A-Z]/.test(password)) {
    return 'Password must contain at least one uppercase letter.';
  }
  if (settings.requireNumber && !/[0-9]/.test(password)) {
    return 'Password must contain at least one number.';
  }
  if (settings.requireSpecialChar && !/[^A-Za-z0-9]/.test(password)) {
    return 'Password must contain at least one special character.';
  }
  if (settings.rejectCommonPasswords && COMMON_WEAK_PASSWORDS.has(password.toLowerCase())) {
    return 'Password is too common and is rejected by security policy.';
  }
  return null;
}

function parseArgs(argv: string[]): {
  userId?: string;
  passwordEnv?: string;
  reason?: string;
  databaseUrl?: string;
  confirmLocalRecovery: boolean;
  resetMfa: boolean;
  help: boolean;
} {
  const out: {
    userId?: string;
    passwordEnv?: string;
    reason?: string;
    databaseUrl?: string;
    confirmLocalRecovery: boolean;
    resetMfa: boolean;
    help: boolean;
  } = {
    confirmLocalRecovery: false,
    resetMfa: false,
    help: false,
  };

  for (let i = 0; i < argv.length; i += 1) {
    const arg = argv[i];
    if (arg === '--help' || arg === '-h') {
      out.help = true;
    } else if (arg === '--confirm-local-recovery') {
      out.confirmLocalRecovery = true;
    } else if (arg === '--reset-mfa') {
      out.resetMfa = true;
    } else if (arg === '--user-id' && argv[i + 1]) {
      out.userId = argv[++i];
    } else if (arg === '--password-env' && argv[i + 1]) {
      out.passwordEnv = argv[++i];
    } else if (arg === '--reason' && argv[i + 1]) {
      out.reason = argv[++i];
    } else if (arg === '--database-url' && argv[i + 1]) {
      out.databaseUrl = argv[++i];
    }
  }
  return out;
}

function printUsage(): void {
  console.log(
    [
      'LoanFAC Local System Administrator Recovery CLI (Zero-Cost Host-Only Procedure)',
      '',
      'Usage:',
      '  LOS_RECOVERY_PASSWORD="<strong-password>" npm run admin:recover -- \\',
      '    --user-id <ADMIN_USER_ID> \\',
      '    --password-env LOS_RECOVERY_PASSWORD \\',
      '    --reason "<incident/ticket reason (min 8 chars)>" \\',
      '    --confirm-local-recovery [--reset-mfa] [--database-url <DATABASE_URL>]',
      '',
      'Security Rules:',
      '  - Local shell execution only; never exposed over HTTP.',
      '  - Password MUST be supplied via an environment variable (--password-env), never via CLI arguments.',
      '  - Target account must already hold the SYSTEM_ADMIN role (cannot escalate non-admin accounts).',
      '  - Revokes all active sessions, unlocks/reactivates the admin, enforces mustChangePassword=true,',
      '    and writes immutable ADMIN_RECOVERY / LOCAL_ADMIN_RECOVERY audit events.',
    ].join('\n')
  );
}

async function main(): Promise<void> {
  const args = parseArgs(process.argv.slice(2));
  if (args.help) {
    printUsage();
    process.exit(0);
  }

  if (!args.confirmLocalRecovery) {
    console.error('ERROR: Refusing recovery without explicit --confirm-local-recovery acknowledgement.');
    printUsage();
    process.exit(2);
  }

  const userId = (args.userId || '').trim();
  const reason = (args.reason || '').trim();
  const passwordEnvName = (args.passwordEnv || '').trim();

  if (!userId) {
    console.error('ERROR: --user-id is required.');
    process.exit(2);
  }
  if (reason.length < 8) {
    console.error('ERROR: --reason is required (minimum 8 characters for audit record).');
    process.exit(2);
  }
  if (!passwordEnvName || !/^[A-Z0-9_]+$/i.test(passwordEnvName)) {
    console.error('ERROR: --password-env <ENV_VAR_NAME> is required (passwords must not be passed in argv).');
    process.exit(2);
  }

  const newPassword = process.env[passwordEnvName] || '';
  if (!newPassword) {
    console.error(`ERROR: Environment variable "${passwordEnvName}" is empty or unset.`);
    process.exit(2);
  }

  const db = createLoanFacDatabase(args.databaseUrl || process.env.DATABASE_URL);
  try {
    await db.ensureReady();
    const settings = await db.getSecuritySettings();
    const policyError = validatePasswordPolicy(newPassword, settings);
    if (policyError) {
      console.error(`ERROR: Password policy violation — ${policyError}`);
      process.exit(3);
    }

    const { saltHex, hashHex } = hashPassword(newPassword);
    const operatorHost = `${os.userInfo().username}@${os.hostname()}`;
    const result = await db.recoverSystemAdminAtomic({
      targetUserId: userId,
      passwordHash: hashHex,
      saltHex,
      hashAlgorithm: HASH_ALGORITHM,
      resetMfa: args.resetMfa,
      reason,
      operatorHost,
    });

    console.log(
      JSON.stringify(
        {
          ok: true,
          action: 'LOCAL_ADMIN_RECOVERY',
          userId: result.user.id,
          email: result.user.email,
          previousStatus: result.previousStatus,
          currentStatus: result.user.status,
          mustChangePassword: Boolean(result.user.mustChangePassword),
          mfaReset: result.mfaReset,
          sessionsRevoked: result.revokedSessions,
          auditRecorded: true,
        },
        null,
        2
      )
    );
  } catch (err) {
    console.error(`ERROR: ${err instanceof Error ? err.message : 'Administrator recovery failed.'}`);
    process.exit(1);
  } finally {
    await db.close();
  }
}

main();
