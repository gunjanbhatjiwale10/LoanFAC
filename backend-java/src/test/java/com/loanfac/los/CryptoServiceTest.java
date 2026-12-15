package com.loanfac.los;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

import com.loanfac.los.config.SecurityProperties;
import com.loanfac.los.security.CryptoService;
import java.util.OptionalLong;
import org.junit.jupiter.api.Test;

class CryptoServiceTest {

    private static final String VALID_HEX_KEY =
        "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";

    @Test
    void argon2idHashesAreSaltedAndVerifyCorrectly() {
        SecurityProperties props = new SecurityProperties();
        CryptoService crypto = new CryptoService(props);

        String hash1 = crypto.hashPassword("Admin#Synth2026!");
        String hash2 = crypto.hashPassword("Admin#Synth2026!");

        assertThat(hash1).startsWith("$argon2id$");
        assertThat(hash1).isNotEqualTo(hash2);
        assertThat(crypto.verifyPassword("Admin#Synth2026!", hash1)).isTrue();
        assertThat(crypto.verifyPassword("WrongPassword#1!", hash1)).isFalse();
    }

    @Test
    void totpAes256GcmEncryptsWithUserAadAndFailsClosedOnMissingOrWrongKey() {
        SecurityProperties props = new SecurityProperties();
        CryptoService missingKeyCrypto = new CryptoService(props);
        assertThatThrownBy(() -> missingKeyCrypto.encryptTotpSecret("JBSWY3DPEHPK3PXP", "ADMIN-001"))
            .isInstanceOf(IllegalStateException.class);

        props.setTotpEncryptionKey(VALID_HEX_KEY);
        CryptoService crypto = new CryptoService(props);
        String ciphertext = crypto.encryptTotpSecret("JBSWY3DPEHPK3PXP", "ADMIN-001");

        assertThat(ciphertext).startsWith(CryptoService.TOTP_CIPHER_PREFIX);
        assertThat(ciphertext).doesNotContain("JBSWY3DPEHPK3PXP");
        assertThat(crypto.decryptTotpSecret(ciphertext, "ADMIN-001")).isEqualTo("JBSWY3DPEHPK3PXP");

        // Wrong AAD (different userId) must fail authentication
        assertThatThrownBy(() -> crypto.decryptTotpSecret(ciphertext, "ADMIN-002"))
            .isInstanceOf(IllegalStateException.class);
    }

    @Test
    void rfc6238TotpVerificationReturnsMatchedStepAndRejectsInvalidCodes() {
        SecurityProperties props = new SecurityProperties();
        props.setTotpEncryptionKey(VALID_HEX_KEY);
        CryptoService crypto = new CryptoService(props);

        long nowMs = 1_765_800_000_000L;
        long expectedStep = Math.floorDiv(nowMs, 30_000L);
        String validCode = crypto.generateTotpCode("JBSWY3DPEHPK3PXP", expectedStep);

        OptionalLong matched = crypto.verifyTotpAndReturnStep("JBSWY3DPEHPK3PXP", validCode, nowMs);
        assertThat(matched).isPresent();
        assertThat(matched.getAsLong()).isEqualTo(expectedStep);
        assertThat(crypto.verifyTotpAndReturnStep("JBSWY3DPEHPK3PXP", "000000", nowMs)).isEmpty();
    }

    @Test
    void bootstrapSecretRejectsShortAndPlaceholderValues() {
        SecurityProperties props = new SecurityProperties();
        props.setBootstrapSecret("MY_REPLACE_WITH_SECRET_1234567890");
        assertThat(props.isBootstrapSecretValid()).isFalse();

        props.setBootstrapSecret("short-secret");
        assertThat(props.isBootstrapSecretValid()).isFalse();

        props.setBootstrapSecret("synth-bootstrap-secret-9f8e7d6c5b4a3210");
        assertThat(props.isBootstrapSecretValid()).isTrue();
        assertThat(props.matchesBootstrapSecretConstantTime("synth-bootstrap-secret-9f8e7d6c5b4a3210")).isTrue();
        assertThat(props.matchesBootstrapSecretConstantTime("wrong-bootstrap-secret-9f8e7d6c5b4a3210")).isFalse();
    }
}
