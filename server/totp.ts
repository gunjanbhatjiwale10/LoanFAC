import crypto from 'crypto';

const BASE32_ALPHABET = 'ABCDEFGHIJKLMNOPQRSTUVWXYZ234567';

export function base32Encode(buffer: Buffer): string {
  let bits = 0;
  let value = 0;
  let output = '';
  for (let i = 0; i < buffer.length; i++) {
    value = (value << 8) | buffer[i];
    bits += 8;
    while (bits >= 5) {
      output += BASE32_ALPHABET[(value >>> (bits - 5)) & 31];
      bits -= 5;
    }
  }
  if (bits > 0) {
    output += BASE32_ALPHABET[(value << (5 - bits)) & 31];
  }
  return output;
}

export function base32Decode(input: string): Buffer {
  const cleaned = input.toUpperCase().replace(/[^A-Z2-7]/g, '');
  let bits = 0;
  let value = 0;
  const bytes: number[] = [];
  for (let i = 0; i < cleaned.length; i++) {
    const idx = BASE32_ALPHABET.indexOf(cleaned[i]);
    if (idx === -1) continue;
    value = (value << 5) | idx;
    bits += 5;
    if (bits >= 8) {
      bytes.push((value >>> (bits - 8)) & 255);
      bits -= 8;
    }
  }
  return Buffer.from(bytes);
}

/**
 * Generates a cryptographically random 160-bit Base32 TOTP secret (RFC 6238 / RFC 4226).
 */
export function generateTotpSecret(): string {
  return base32Encode(crypto.randomBytes(20));
}

export function buildOtpAuthUri(accountLabel: string, secret: string, issuer = 'LoanFAC LOS'): string {
  const encodedIssuer = encodeURIComponent(issuer);
  const encodedAccount = encodeURIComponent(accountLabel);
  return `otpauth://totp/${encodedIssuer}:${encodedAccount}?secret=${secret}&issuer=${encodedIssuer}&algorithm=SHA1&digits=6&period=30`;
}

/**
 * Computes a 6-digit RFC 6238 HMAC-SHA1 TOTP code for the given 30s time step offset.
 */
export function generateTotpCode(secret: string, timeStepOffset = 0, nowMs = Date.now()): string {
  const key = base32Decode(secret);
  const counter = Math.floor(nowMs / 1000 / 30) + timeStepOffset;
  const counterBuf = Buffer.alloc(8);
  const high = Math.floor(counter / 0x100000000);
  const low = counter >>> 0;
  counterBuf.writeUInt32BE(high, 0);
  counterBuf.writeUInt32BE(low, 4);

  const hmac = crypto.createHmac('sha1', key).update(counterBuf).digest();
  const offset = hmac[hmac.length - 1] & 0x0f;
  const binary =
    ((hmac[offset] & 0x7f) << 24) |
    ((hmac[offset + 1] & 0xff) << 16) |
    ((hmac[offset + 2] & 0xff) << 8) |
    (hmac[offset + 3] & 0xff);
  return String(binary % 1_000_000).padStart(6, '0');
}

export interface TotpVerificationResult {
  valid: boolean;
  matchedStep: number | null;
}

/**
 * Verifies a 6-digit TOTP token against the enrolled secret using timing-safe comparison
 * across a +/- 1 window (30 seconds clock skew tolerance) and returns the matched 30s time step
 * so callers can atomically enforce single-use replay protection.
 */
export function verifyTotpCodeWithStep(secret: string, token: string, nowMs = Date.now()): TotpVerificationResult {
  const cleaned = token.replace(/\s+/g, '');
  if (!/^\d{6}$/.test(cleaned)) {
    return { valid: false, matchedStep: null };
  }
  const baseStep = Math.floor(nowMs / 1000 / 30);
  const candidateBuf = Buffer.from(cleaned, 'utf8');
  for (const offset of [-1, 0, 1]) {
    const expected = generateTotpCode(secret, offset, nowMs);
    const expectedBuf = Buffer.from(expected, 'utf8');
    if (candidateBuf.length === expectedBuf.length && crypto.timingSafeEqual(candidateBuf, expectedBuf)) {
      return { valid: true, matchedStep: baseStep + offset };
    }
  }
  return { valid: false, matchedStep: null };
}

/**
 * Verifies a 6-digit TOTP token against the enrolled secret using timing-safe comparison
 * across a +/- 1 window (30 seconds clock skew tolerance).
 */
export function verifyTotpCode(secret: string, token: string, nowMs = Date.now()): boolean {
  return verifyTotpCodeWithStep(secret, token, nowMs).valid;
}
