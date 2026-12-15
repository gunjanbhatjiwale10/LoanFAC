package com.loanfac.los;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

import com.loanfac.los.identity.BootstrapAndAuthService;
import com.loanfac.los.identity.IdentityRepository;
import java.time.Instant;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.condition.EnabledIfEnvironmentVariable;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.test.context.DynamicPropertyRegistry;
import org.springframework.test.context.DynamicPropertySource;
import org.springframework.web.server.ResponseStatusException;

/**
 * Live PostgreSQL integration test for M3 Prompt 4 foundation.
 * Explicitly requires a real PostgreSQL Community Edition database via TEST_POSTGRES_JDBC_URL;
 * never substitutes SQLite or H2.
 */
@SpringBootTest
@EnabledIfEnvironmentVariable(named = "TEST_POSTGRES_JDBC_URL", matches = "^jdbc:postgresql://.+")
class PostgreSqlFoundationIT {

    private static final String TEST_BOOTSTRAP_SECRET = "java-synth-bootstrap-secret-9f8e7d6c5b4a";
    private static final String TEST_TOTP_KEY =
        "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";

    @DynamicPropertySource
    static void registerPostgresProperties(DynamicPropertyRegistry registry) {
        registry.add("spring.datasource.url", () -> System.getenv("TEST_POSTGRES_JDBC_URL"));
        registry.add("spring.datasource.username", () -> System.getenv().getOrDefault("TEST_POSTGRES_USERNAME", "postgres"));
        registry.add("spring.datasource.password", () -> System.getenv().getOrDefault("TEST_POSTGRES_PASSWORD", ""));
        registry.add("los.security.bootstrap-secret", () -> TEST_BOOTSTRAP_SECRET);
        registry.add("los.security.totp-encryption-key", () -> TEST_TOTP_KEY);
    }

    @Autowired
    private IdentityRepository identityRepository;

    @Autowired
    private BootstrapAndAuthService authService;

    @Test
    void postgresFlywayMigrationsBootstrapLoginAndAtomicTotpReplayGuardWorkEndToEnd() {
        assertThat(identityRepository.pingDatabase()).isTrue();

        var boot = authService.bootstrapFirstAdmin(
            TEST_BOOTSTRAP_SECRET,
            "ADMIN-JAVA-01",
            "Synthetic Java Admin",
            "admin.java@loanfac.local",
            "Admin#Synth2026!",
            "Head Office",
            "All",
            "127.0.0.1"
        );
        assertThat(boot.token()).isNotBlank();
        assertThat(authService.isBootstrapped()).isTrue();

        // Second bootstrap attempt must fail closed with 410 GONE
        assertThatThrownBy(() -> authService.bootstrapFirstAdmin(
            TEST_BOOTSTRAP_SECRET,
            "ADMIN-JAVA-02",
            "Duplicate Admin",
            "admin2.java@loanfac.local",
            "Admin#Synth2026!",
            "Head Office",
            "All",
            "127.0.0.1"
        )).isInstanceOf(ResponseStatusException.class);

        // Login succeeds and issues a valid hashed PostgreSQL session
        var login = authService.login("ADMIN-JAVA-01", "Admin#Synth2026!", null, "127.0.0.1");
        assertThat(login.token()).isNotBlank();

        // Atomic TOTP time-step consumption accepts a step once and rejects replay
        long step = 58_860_000L;
        assertThat(identityRepository.consumeTotpTimeStepAtomic("ADMIN-JAVA-01", step, Instant.now())).isTrue();
        assertThat(identityRepository.consumeTotpTimeStepAtomic("ADMIN-JAVA-01", step, Instant.now())).isFalse();
        assertThat(identityRepository.consumeTotpTimeStepAtomic("ADMIN-JAVA-01", step - 1, Instant.now())).isFalse();
        assertThat(identityRepository.consumeTotpTimeStepAtomic("ADMIN-JAVA-01", step + 1, Instant.now())).isTrue();
    }
}
