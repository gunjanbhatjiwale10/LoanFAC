package com.loanfac.los.security;

import com.loanfac.los.config.SecurityProperties;
import java.nio.ByteBuffer;
import java.nio.charset.StandardCharsets;
import java.security.GeneralSecurityException;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.security.SecureRandom;
import java.util.Base64;
import java.util.HexFormat;
import java.util.OptionalLong;
import javax.crypto.Cipher;
import javax.crypto.Mac;
import javax.crypto.spec.GCMParameterSpec;
import javax.crypto.spec.SecretKeySpec;
import org.springframework.security.crypto.argon2.Argon2PasswordEncoder;
import org.springframework.stereotype.Service;

/**
 * Cryptographic foundation for LoanFAC LOS Java/Spring Boot backend:
 * - Salted adaptive Argon2id password hashing (Spring Security Argon2PasswordEncoder)
 * - AES-256-GCM authenticated encryption at rest for TOTP secrets with user-ID AAD
 * - RFC 6238 HMAC-SHA1 TOTP verification returning the matched 30s time step for atomic replay prevention
 * - Cryptographically random opaque session tokens hashed with SHA-256 before DB storage
 */
@Service
public class CryptoService {

    public static final String TOTP_CIPHER_PREFIX = "enc:v1:aes256gcm:";
    private static final String BASE32_ALPHABET = "ABCDEFGHIJKLMNOPQRSTUVWXYZ234567";
    private static final int GCM_IV_BYTES = 12;
    private static final int GCM_TAG_BITS = 128;

    private final SecurityProperties securityProperties;
    private final Argon2PasswordEncoder passwordEncoder;
    private final SecureRandom secureRandom = new SecureRandom();

    public CryptoService(SecurityProperties securityProperties) {
        this.securityProperties = securityProperties;
        this.passwordEncoder = Argon2PasswordEncoder.defaultsForSpringSecurity_v5_8();
    }

    public String hashPassword(String rawPassword) {
        return passwordEncoder.encode(rawPassword);
    }

    public boolean verifyPassword(String rawPassword, String encodedHash) {
        if (rawPassword == null || encodedHash == null || encodedHash.isBlank()) {
            return false;
        }
        return passwordEncoder.matches(rawPassword, encodedHash);
    }

    public String generateOpaqueTokenHex() {
        byte[] bytes = new byte[32];
        secureRandom.nextBytes(bytes);
        return HexFormat.of().formatHex(bytes);
    }

    public String sha256Hex(String input) {
        try {
            byte[] digest = MessageDigest.getInstance("SHA-256").digest(input.getBytes(StandardCharsets.UTF_8));
            return HexFormat.of().formatHex(digest);
        } catch (NoSuchAlgorithmException ex) {
            throw new IllegalStateException("SHA-256 unavailable", ex);
        }
    }

    public String encryptTotpSecret(String base32Secret, String userId) {
        byte[] key = securityProperties.resolveTotpAesKeyOrThrow();
        byte[] iv = new byte[GCM_IV_BYTES];
        secureRandom.nextBytes(iv);
        try {
            Cipher cipher = Cipher.getInstance("AES/GCM/NoPadding");
            cipher.init(Cipher.ENCRYPT_MODE, new SecretKeySpec(key, "AES"), new GCMParameterSpec(GCM_TAG_BITS, iv));
            cipher.updateAAD(("loanfac:totp:" + userId).getBytes(StandardCharsets.UTF_8));
            byte[] ciphertextAndTag = cipher.doFinal(base32Secret.getBytes(StandardCharsets.UTF_8));
            return TOTP_CIPHER_PREFIX
                + Base64.getEncoder().encodeToString(iv)
                + ":"
                + Base64.getEncoder().encodeToString(ciphertextAndTag);
        } catch (GeneralSecurityException ex) {
            throw new IllegalStateException("Failed to encrypt TOTP secret.", ex);
        }
    }

    public String decryptTotpSecret(String encryptedValue, String userId) {
        if (encryptedValue == null || !encryptedValue.startsWith(TOTP_CIPHER_PREFIX)) {
            throw new IllegalStateException("Stored TOTP secret is not validly encrypted.");
        }
        byte[] key = securityProperties.resolveTotpAesKeyOrThrow();
        String body = encryptedValue.substring(TOTP_CIPHER_PREFIX.length());
        String[] parts = body.split(":");
        if (parts.length != 2) {
            throw new IllegalStateException("Malformed encrypted TOTP secret payload.");
        }
        try {
            byte[] iv = Base64.getDecoder().decode(parts[0]);
            byte[] ciphertextAndTag = Base64.getDecoder().decode(parts[1]);
            Cipher cipher = Cipher.getInstance("AES/GCM/NoPadding");
            cipher.init(Cipher.DECRYPT_MODE, new SecretKeySpec(key, "AES"), new GCMParameterSpec(GCM_TAG_BITS, iv));
            cipher.updateAAD(("loanfac:totp:" + userId).getBytes(StandardCharsets.UTF_8));
            byte[] plaintext = cipher.doFinal(ciphertextAndTag);
            return new String(plaintext, StandardCharsets.UTF_8);
        } catch (GeneralSecurityException | IllegalArgumentException ex) {
            throw new IllegalStateException("TOTP secret decryption failed authentication.", ex);
        }
    }

    public String generateTotpCode(String base32Secret, long timeStep) {
        byte[] keyBytes = base32Decode(base32Secret);
        byte[] counterBytes = ByteBuffer.allocate(8).putLong(timeStep).array();
        try {
            Mac mac = Mac.getInstance("HmacSHA1");
            mac.init(new SecretKeySpec(keyBytes, "HmacSHA1"));
            byte[] hmac = mac.doFinal(counterBytes);
            int offset = hmac[hmac.length - 1] & 0x0F;
            int binary = ((hmac[offset] & 0x7F) << 24)
                | ((hmac[offset + 1] & 0xFF) << 16)
                | ((hmac[offset + 2] & 0xFF) << 8)
                | (hmac[offset + 3] & 0xFF);
            return String.format("%06d", binary % 1_000_000);
        } catch (GeneralSecurityException ex) {
            throw new IllegalStateException("RFC 6238 TOTP computation failed", ex);
        }
    }

    /**
     * Verifies a 6-digit RFC 6238 TOTP code across a +/- 1 step skew window using constant-time comparison
     * and returns the matched 30s time-step so callers can atomically reject replays.
     */
    public OptionalLong verifyTotpAndReturnStep(String base32Secret, String candidateCode, long epochMillis) {
        if (candidateCode == null) {
            return OptionalLong.empty();
        }
        String cleaned = candidateCode.replaceAll("\\s+", "");
        if (!cleaned.matches("^\\d{6}$")) {
            return OptionalLong.empty();
        }
        long baseStep = Math.floorDiv(epochMillis, 30_000L);
        byte[] candidateBytes = cleaned.getBytes(StandardCharsets.UTF_8);
        for (long offset = -1; offset <= 1; offset++) {
            long step = baseStep + offset;
            String expected = generateTotpCode(base32Secret, step);
            if (MessageDigest.isEqual(candidateBytes, expected.getBytes(StandardCharsets.UTF_8))) {
                return OptionalLong.of(step);
            }
        }
        return OptionalLong.empty();
    }

    private static byte[] base32Decode(String input) {
        String cleaned = input.toUpperCase().replaceAll("[^A-Z2-7]", "");
        byte[] out = new byte[(cleaned.length() * 5) / 8];
        int buffer = 0;
        int bitsLeft = 0;
        int outIndex = 0;
        for (int i = 0; i < cleaned.length(); i++) {
            int val = BASE32_ALPHABET.indexOf(cleaned.charAt(i));
            if (val < 0) {
                continue;
            }
            buffer = (buffer << 5) | val;
            bitsLeft += 5;
            if (bitsLeft >= 8) {
                out[outIndex++] = (byte) ((buffer >>> (bitsLeft - 8)) & 0xFF);
                bitsLeft -= 8;
            }
        }
        return out;
    }
}
