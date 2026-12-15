package com.loanfac.los;

import static org.assertj.core.api.Assertions.assertThatCode;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

import com.loanfac.los.config.PostgresTlsStartupValidator;
import org.junit.jupiter.api.Test;

/**
 * Unit verification for M3.0-05 remote PostgreSQL TLS fail-closed enforcement.
 */
class PostgresTlsStartupValidatorTest {

    @Test
    void loopbackLocalDevelopmentUrlsArePermitted() {
        assertThatCode(() -> PostgresTlsStartupValidator.validateJdbcUrl(
            "jdbc:postgresql://127.0.0.1:5432/loanfac_los_dev"
        )).doesNotThrowAnyException();

        assertThatCode(() -> PostgresTlsStartupValidator.validateJdbcUrl(
            "jdbc:postgresql://localhost:5432/loanfac_los_dev"
        )).doesNotThrowAnyException();
    }

    @Test
    void remoteUrlsRequireVerifyFullAndRejectInsecureOverrides() {
        assertThatCode(() -> PostgresTlsStartupValidator.validateJdbcUrl(
            "jdbc:postgresql://pg-prod.loanfac.internal:5432/loanfac_los?sslmode=verify-full&sslrootcert=/etc/certs/ca.pem"
        )).doesNotThrowAnyException();

        assertThatThrownBy(() -> PostgresTlsStartupValidator.validateJdbcUrl(
            "jdbc:postgresql://pg-prod.loanfac.internal:5432/loanfac_los"
        )).isInstanceOf(IllegalStateException.class).hasMessageContaining("sslmode=verify-full");

        assertThatThrownBy(() -> PostgresTlsStartupValidator.validateJdbcUrl(
            "jdbc:postgresql://pg-prod.loanfac.internal:5432/loanfac_los?sslmode=require"
        )).isInstanceOf(IllegalStateException.class).hasMessageContaining("sslmode=verify-full");

        assertThatThrownBy(() -> PostgresTlsStartupValidator.validateJdbcUrl(
            "jdbc:postgresql://pg-prod.loanfac.internal:5432/loanfac_los?sslmode=verify-ca"
        )).isInstanceOf(IllegalStateException.class).hasMessageContaining("sslmode=verify-full");

        assertThatThrownBy(() -> PostgresTlsStartupValidator.validateJdbcUrl(
            "jdbc:postgresql://pg-prod.loanfac.internal:5432/loanfac_los?sslmode=verify-full"
                + "&sslfactory=org.postgresql.ssl.NonValidatingFactory"
        )).isInstanceOf(IllegalStateException.class).hasMessageContaining("NonValidatingFactory");
    }
}
