import crypto from 'crypto';

export const HASH_ALGORITHM = 'scrypt-n16384-r8-p1';
export const TOTP_CIPHER_PREFIX = 'enc:aes256gcm:v1:';
export const MIN_BOOTSTRAP_SECRET_LENGTH = 16;

const PLACEHOLDER_TOKENS = [
  'MY_',
  'CHANGE_ME',
  'CHANGEME',
  'REPLACE_ME',
  'REPLACEME',
  'YOUR_',
  'EXAMPLE',
  'PLACEHOLDER',
  'DEFAULT',
  'BOOTSTRAP_SECRET',
  'TOTP_ENCRYPTION_KEY',
  'TODO',
  'TEST_SECRET',
  'SECRET123',
  'ADMIN123',
  'PASSWORD',
  '12345678',
];

export class TotpEncryptionConfigError extends Error {
  public readonly code: 'MISSING_KEY' | 'INVALID_KEY' | 'DECRYPT_FAILED';

  constructor(code: 'MISSING_KEY' | 'INVALID_KEY' | 'DECRYPT_FAILED', message: string) {
    super(message);
    this.name = 'TotpEncryptionConfigError';
    this.code = code;
  }
}

export function sha256Hex(raw: string): string {
  return crypto.createHash('sha256').update(raw, 'utf8').digest('hex');
}

export function hashPassword(password: string, saltHex?: string): { saltHex: string; hashHex: string } {
  const salt = saltHex ? Buffer.from(saltHex, 'hex') : crypto.randomBytes(16);
  const derived = crypto.scryptSync(password, salt, 64, { N: 16384, r: 8, p: 1 });
  return { saltHex: salt.toString('hex'), hashHex: derived.toString('hex') };
}

export function verifyPassword(password: string, saltHex: string, expectedHashHex: string): boolean {
  try {
    if (!saltHex || !expectedHashHex) return false;
    const { hashHex } = hashPassword(password, saltHex);
    const a = Buffer.from(hashHex, 'hex');
    const b = Buffer.from(expectedHashHex, 'hex');
    if (a.length !== b.length) return false;
    return crypto.timingSafeEqual(a, b);
  } catch {
    return false;
  }
}

function isPlaceholderSecret(raw: string): boolean {
  const upper = raw.toUpperCase();
  if (PLACEHOLDER_TOKENS.some((tok) => upper.includes(tok))) {
    return true;
  }
  const uniqueChars = new Set(raw.split('')).size;
  if (uniqueChars < 6) {
    return true;
  }
  return false;
}

export interface BootstrapSecretCheck {
  configured: boolean;
  secret?: string;
  reason?: string;
}

/**
 * Workstream 1: LOS_BOOTSTRAP_SECRET is mandatory on an uninitialized database.
 * Rejects missing, too short (<16 chars), low-entropy, or placeholder values.
 */
export function validateBootstrapSecretConfig(
  rawSecret: string | undefined = process.env.LOS_BOOTSTRAP_SECRET
): BootstrapSecretCheck {
  const trimmed = typeof rawSecret === 'string' ? rawSecret.trim() : '';
  if (!trimmed) {
    return {
      configured: false,
      reason:
        'LOS_BOOTSTRAP_SECRET is not configured. Set a high-entropy secret (minimum 16 characters) in your local environment before initializing the first System Administrator.',
    };
  }
  if (trimmed.length < MIN_BOOTSTRAP_SECRET_LENGTH) {
    return {
      configured: false,
      reason: `LOS_BOOTSTRAP_SECRET is too short (minimum ${MIN_BOOTSTRAP_SECRET_LENGTH} characters required).`,
    };
  }
  if (isPlaceholderSecret(trimmed)) {
    return {
      configured: false,
      reason:
        'LOS_BOOTSTRAP_SECRET appears to be a placeholder or low-entropy value. Replace it with a cryptographically random secret.',
    };
  }
  return { configured: true, secret: trimmed };
}

/**
 * Constant-time comparison using fixed-length SHA-256 digests so neither content nor length leaks via timing.
 */
export function constantTimeSecretEqual(candidate: string, expected: string): boolean {
  if (!candidate || !expected) return false;
  const a = crypto.createHash('sha256').update(candidate, 'utf8').digest();
  const b = crypto.createHash('sha256').update(expected, 'utf8').digest();
  return crypto.timingSafeEqual(a, b);
}

/**
 * Workstream 2: Validates and parses LOS_TOTP_ENCRYPTION_KEY (32-byte key in 64-char hex or base64).
 * Fails closed whenever the key is missing, placeholder, or malformed.
 */
export function getTotpEncryptionKey(
  rawKey: string | undefined = process.env.LOS_TOTP_ENCRYPTION_KEY
): Buffer {
  const trimmed = typeof rawKey === 'string' ? rawKey.trim() : '';
  if (!trimmed) {
    throw new TotpEncryptionConfigError(
      'MISSING_KEY',
      'LOS_TOTP_ENCRYPTION_KEY is not configured. Set a 32-byte hex (64 chars) or base64 encryption key outside the database and repository to enable TOTP MFA.'
    );
  }
  if (isPlaceholderSecret(trimmed)) {
    throw new TotpEncryptionConfigError(
      'INVALID_KEY',
      'LOS_TOTP_ENCRYPTION_KEY appears to be a placeholder or low-entropy value. Generate a random 32-byte key.'
    );
  }

  let keyBuf: Buffer | null = null;
  if (/^[0-9a-fA-F]{64}$/.test(trimmed)) {
    keyBuf = Buffer.from(trimmed, 'hex');
  } else {
    const decoded = Buffer.from(trimmed, 'base64');
    if (decoded.length === 32 && trimmed.length >= 42) {
      keyBuf = decoded;
    }
  }

  if (!keyBuf || keyBuf.length !== 32) {
    throw new TotpEncryptionConfigError(
      'INVALID_KEY',
      'LOS_TOTP_ENCRYPTION_KEY must be exactly 32 bytes encoded as 64 hexadecimal characters or base64.'
    );
  }

  if (keyBuf.every((b) => b === 0) || keyBuf.every((b) => b === 0xff)) {
    throw new TotpEncryptionConfigError(
      'INVALID_KEY',
      'LOS_TOTP_ENCRYPTION_KEY cannot be an all-zero or all-FF buffer.'
    );
  }

  return keyBuf;
}

export function isTotpEncryptionKeyConfigured(
  rawKey: string | undefined = process.env.LOS_TOTP_ENCRYPTION_KEY
): boolean {
  try {
    getTotpEncryptionKey(rawKey);
    return true;
  } catch {
    return false;
  }
}

/**
 * Encrypts a TOTP Base32 secret at rest using AES-256-GCM with per-record 96-bit IV and user-bound AAD.
 */
export function encryptTotpSecret(
  plaintextBase32: string,
  userId: string,
  rawKey: string | undefined = process.env.LOS_TOTP_ENCRYPTION_KEY
): string {
  const key = getTotpEncryptionKey(rawKey);
  const iv = crypto.randomBytes(12);
  const aad = Buffer.from(`loanfac:totp:v1:${userId}`, 'utf8');
  const cipher = crypto.createCipheriv('aes-256-gcm', key, iv);
  cipher.setAAD(aad);
  const encrypted = Buffer.concat([cipher.update(plaintextBase32, 'utf8'), cipher.final()]);
  const authTag = cipher.getAuthTag();
  return `${TOTP_CIPHER_PREFIX}${iv.toString('hex')}:${authTag.toString('hex')}:${encrypted.toString('hex')}`;
}

/**
 * Decrypts and authenticates a stored AES-256-GCM TOTP secret bound to the specified userId.
 * Rejects unencrypted values, tampered tags, wrong keys, or cross-user ciphertext substitution.
 */
export function decryptTotpSecret(
  storedCiphertext: string,
  userId: string,
  rawKey: string | undefined = process.env.LOS_TOTP_ENCRYPTION_KEY
): string {
  const key = getTotpEncryptionKey(rawKey);
  if (!storedCiphertext || !storedCiphertext.startsWith(TOTP_CIPHER_PREFIX)) {
    throw new TotpEncryptionConfigError(
      'DECRYPT_FAILED',
      'Stored TOTP secret is not in valid authenticated encrypted format.'
    );
  }
  const payload = storedCiphertext.slice(TOTP_CIPHER_PREFIX.length);
  const parts = payload.split(':');
  if (parts.length !== 3) {
    throw new TotpEncryptionConfigError('DECRYPT_FAILED', 'Malformed encrypted TOTP secret envelope.');
  }
  const [ivHex, tagHex, dataHex] = parts;
  try {
    const iv = Buffer.from(ivHex, 'hex');
    const authTag = Buffer.from(tagHex, 'hex');
    const ciphertext = Buffer.from(dataHex, 'hex');
    if (iv.length !== 12 || authTag.length !== 16 || ciphertext.length === 0) {
      throw new Error('Invalid AES-256-GCM parameters');
    }
    const aad = Buffer.from(`loanfac:totp:v1:${userId}`, 'utf8');
    const decipher = crypto.createDecipheriv('aes-256-gcm', key, iv);
    decipher.setAAD(aad);
    decipher.setAuthTag(authTag);
    const decrypted = Buffer.concat([decipher.update(ciphertext), decipher.final()]);
    return decrypted.toString('utf8');
  } catch {
    throw new TotpEncryptionConfigError(
      'DECRYPT_FAILED',
      'Failed to decrypt TOTP secret: encryption key mismatch or ciphertext authentication failed.'
    );
  }
}
