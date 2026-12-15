package com.loanfac.los.config;

import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.util.Base64;
import java.util.List;
import org.springframework.boot.context.properties.ConfigurationProperties;

/**
 * Externalized security configuration properties for LoanFAC LOS.
 * All secrets MUST come from environment variables outside source code and the database.
 */
@ConfigurationProperties(prefix = "los.security")
public class SecurityProperties {

    private static final int MIN_BOOTSTRAP_SECRET_LENGTH = 16;
    private static final List<String> PLACEHOLDER_MARKERS = List.of(
        "REPLACE_WITH",
        "MY_",
        "CHANGEME",
        "DEFAULT",
        "EXAMPLE",
        "PLACEHOLDER",
        "SECRET123"
    );

    private String bootstrapSecret = "";
    private String totpEncryptionKey = "";
    private boolean releaseBuild = true;
    private int sessionDurationMinutes = 480;
    private int maxFailedLoginAttempts = 5;
    private int lockoutDurationMinutes = 15;

    public String getBootstrapSecret() {
        return bootstrapSecret;
    }

    public void setBootstrapSecret(String bootstrapSecret) {
        this.bootstrapSecret = bootstrapSecret == null ? "" : bootstrapSecret.trim();
    }

    public String getTotpEncryptionKey() {
        return totpEncryptionKey;
    }

    public void setTotpEncryptionKey(String totpEncryptionKey) {
        this.totpEncryptionKey = totpEncryptionKey == null ? "" : totpEncryptionKey.trim();
    }

    public boolean isReleaseBuild() {
        return releaseBuild;
    }

    public void setReleaseBuild(boolean releaseBuild) {
        this.releaseBuild = releaseBuild;
    }

    public int getSessionDurationMinutes() {
        return sessionDurationMinutes;
    }

    public void setSessionDurationMinutes(int sessionDurationMinutes) {
        this.sessionDurationMinutes = sessionDurationMinutes;
    }

    public int getMaxFailedLoginAttempts() {
        return maxFailedLoginAttempts;
    }

    public void setMaxFailedLoginAttempts(int maxFailedLoginAttempts) {
        this.maxFailedLoginAttempts = maxFailedLoginAttempts;
    }

    public int getLockoutDurationMinutes() {
        return lockoutDurationMinutes;
    }

    public void setLockoutDurationMinutes(int lockoutDurationMinutes) {
        this.lockoutDurationMinutes = lockoutDurationMinutes;
    }

    public boolean isBootstrapSecretValid() {
        if (bootstrapSecret == null || bootstrapSecret.length() < MIN_BOOTSTRAP_SECRET_LENGTH) {
            return false;
        }
        String upper = bootstrapSecret.toUpperCase();
        for (String marker : PLACEHOLDER_MARKERS) {
            if (upper.contains(marker)) {
                return false;
            }
        }
        return true;
    }

    public boolean matchesBootstrapSecretConstantTime(String candidate) {
        if (!isBootstrapSecretValid() || candidate == null || candidate.isBlank()) {
            return false;
        }
        byte[] expectedDigest = sha256(bootstrapSecret);
        byte[] candidateDigest = sha256(candidate.trim());
        return MessageDigest.isEqual(expectedDigest, candidateDigest);
    }

    /**
     * Parses a 32-byte AES-256 key from either 64 hex chars or base64 encoding.
     * Fails closed if absent, placeholder, or invalid length.
     */
    public byte[] resolveTotpAesKeyOrThrow() {
        if (totpEncryptionKey == null || totpEncryptionKey.isBlank()) {
            throw new IllegalStateException("LOS_TOTP_ENCRYPTION_KEY is missing. MFA operations fail closed.");
        }
        String upper = totpEncryptionKey.toUpperCase();
        for (String marker : PLACEHOLDER_MARKERS) {
            if (upper.contains(marker)) {
                throw new IllegalStateException("LOS_TOTP_ENCRYPTION_KEY contains a placeholder value. Refusing insecure key.");
            }
        }
        if (totpEncryptionKey.matches("^[0-9a-fA-F]{64}$")) {
            byte[] key = new byte[32];
            for (int i = 0; i < 32; i++) {
                int hi = Character.digit(totpEncryptionKey.charAt(i * 2), 16);
                int lo = Character.digit(totpEncryptionKey.charAt(i * 2 + 1), 16);
                key[i] = (byte) ((hi << 4) | lo);
            }
            return key;
        }
        try {
            byte[] decoded = Base64.getDecoder().decode(totpEncryptionKey);
            if (decoded.length == 32) {
                return decoded;
            }
        } catch (IllegalArgumentException ignored) {
            // Fall through to fail-closed error
        }
        throw new IllegalStateException("LOS_TOTP_ENCRYPTION_KEY must be exactly 32 bytes (64 hex chars or base64).");
    }

    public boolean isTotpEncryptionKeyConfigured() {
        try {
            resolveTotpAesKeyOrThrow();
            return true;
        } catch (IllegalStateException ex) {
            return false;
        }
    }

    private static byte[] sha256(String value) {
        try {
            return MessageDigest.getInstance("SHA-256").digest(value.getBytes(StandardCharsets.UTF_8));
        } catch (NoSuchAlgorithmException ex) {
            throw new IllegalStateException("SHA-256 unavailable", ex);
        }
    }
}
