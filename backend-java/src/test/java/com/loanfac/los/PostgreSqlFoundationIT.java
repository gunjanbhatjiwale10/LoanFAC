package com.loanfac.los;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

import com.loanfac.los.identity.BootstrapAndAuthService;
import com.loanfac.los.identity.IdentityRepository;
import com.loanfac.los.identity.UserAdminService;
import com.loanfac.los.security.AuthenticatedPrincipal;
import com.loanfac.los.security.CryptoService;
import java.sql.Timestamp;
import java.time.Instant;
import java.time.temporal.ChronoUnit;
import java.util.ArrayList;
import java.util.List;
import java.util.UUID;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.Future;
import java.util.concurrent.atomic.AtomicInteger;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.condition.EnabledIfEnvironmentVariable;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.http.HttpStatus;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.test.context.DynamicPropertyRegistry;
import org.springframework.test.context.DynamicPropertySource;
import org.springframework.web.server.ResponseStatusException;

/**
 * Repeatable live PostgreSQL integration suite for M3.0-01, M3.0-02, M3.0-03, and M3.0-04.
 * Explicitly requires a real PostgreSQL Community Edition database via TEST_POSTGRES_JDBC_URL;
 * never substitutes SQLite or H2.
 *
 * Uses dynamically generated synthetic identities and live wall-clock RFC 6238 time-steps so the
 * full test suite passes deterministically on both clean AND reused PostgreSQL databases.
 */
@SpringBootTest
@EnabledIfEnvironmentVariable(named = "TEST_POSTGRES_JDBC_URL", matches = "^jdbc:postgresql://.+")
class PostgreSqlFoundationIT {

    private static final String TEST_BOOTSTRAP_SECRET = "java-synth-bootstrap-secret-9f8e7d6c5b4a";
    private static final String TEST_TOTP_KEY =
        "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";
    private static final String SYNTH_TOTP_BASE32 = "JBSWY3DPEHPK3PXPJBSWY3DPEHPK3PXP";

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

    @Autowired
    private UserAdminService userAdminService;

    @Autowired
    private CryptoService cryptoService;

    @Autowired
    private JdbcTemplate jdbcTemplate;

    @Test
    void atomicBootstrapConcurrentGuardAndDatabaseSecretHygieneHoldAcrossRuns() throws Exception {
        assertThat(identityRepository.pingDatabase()).isTrue();
        String runTag = UUID.randomUUID().toString().substring(0, 8).toUpperCase();
        String adminPassword = "Admin#Synth2026!";

        if (!authService.isBootstrapped()) {
            // Wrong bootstrap secret must fail closed with 403 FORBIDDEN
            assertThatThrownBy(() -> authService.bootstrapFirstAdmin(
                "wrong-secret-000000000000",
                "ADM-BAD-" + runTag,
                "Wrong Secret Admin",
                "bad." + runTag.toLowerCase() + "@loanfac.local",
                adminPassword,
                "Head Office",
                "All",
                "127.0.0.1"
            )).isInstanceOf(ResponseStatusException.class)
                .satisfies(ex -> assertThat(((ResponseStatusException) ex).getStatusCode())
                    .isEqualTo(HttpStatus.FORBIDDEN));

            // Concurrent bootstrap race: exactly ONE caller wins; all others fail with 410 GONE
            int threads = 4;
            ExecutorService pool = Executors.newFixedThreadPool(threads);
            CountDownLatch ready = new CountDownLatch(threads);
            CountDownLatch start = new CountDownLatch(1);
            AtomicInteger wins = new AtomicInteger();
            AtomicInteger rejections = new AtomicInteger();
            List<Future<?>> futures = new ArrayList<>();
            for (int i = 0; i < threads; i++) {
                final int idx = i;
                futures.add(pool.submit(() -> {
                    ready.countDown();
                    try {
                        start.await();
                        authService.bootstrapFirstAdmin(
                            TEST_BOOTSTRAP_SECRET,
                            "ADM-IT-" + runTag + "-" + idx,
                            "Synthetic Admin " + idx,
                            "adm." + runTag.toLowerCase() + "." + idx + "@loanfac.local",
                            adminPassword,
                            "Head Office",
                            "All",
                            "127.0.0.1"
                        );
                        wins.incrementAndGet();
                    } catch (ResponseStatusException ex) {
                        if (ex.getStatusCode().equals(HttpStatus.GONE)) {
                            rejections.incrementAndGet();
                        }
                    } catch (InterruptedException ignored) {
                        Thread.currentThread().interrupt();
                    }
                }));
            }
            ready.await();
            start.countDown();
            for (Future<?> f : futures) {
                f.get();
            }
            pool.shutdown();

            assertThat(wins.get()).isEqualTo(1);
            assertThat(rejections.get()).isEqualTo(threads - 1);
            assertThat(authService.isBootstrapped()).isTrue();
        } else {
            // On a reused PostgreSQL DB, bootstrap must remain permanently closed (410 GONE)
            assertThatThrownBy(() -> authService.bootstrapFirstAdmin(
                TEST_BOOTSTRAP_SECRET,
                "ADM-REUSED-" + runTag,
                "Reused Attempt Admin",
                "reused." + runTag.toLowerCase() + "@loanfac.local",
                adminPassword,
                "Head Office",
                "All",
                "127.0.0.1"
            )).isInstanceOf(ResponseStatusException.class)
                .satisfies(ex -> assertThat(((ResponseStatusException) ex).getStatusCode())
                    .isEqualTo(HttpStatus.GONE));
        }
    }

    @Test
    void totpReplayProtectionIsIsolatedRepeatableAndConcurrencySafe() throws Exception {
        AuthenticatedPrincipal actor = new AuthenticatedPrincipal(
            "SYS-IT-ACTOR",
            "Synthetic IT Actor",
            "sys.it@loanfac.local",
            "SYSTEM_ADMIN",
            "Head Office",
            "All",
            true,
            "synthetic-hash",
            Instant.now().plus(1, ChronoUnit.HOURS)
        );

        String runTag = UUID.randomUUID().toString().substring(0, 8).toUpperCase();
        String userId = "USR-TOTP-" + runTag;
        String email = "totp." + runTag.toLowerCase() + "@loanfac.local";
        String userPw = "User#Totp2026!";

        userAdminService.createUser(actor, userId, "Synthetic TOTP User", email, "CREDIT_MANAGER", "Mumbai", "West", userPw, "127.0.0.1");
        String encryptedTotp = cryptoService.encryptTotpSecret(SYNTH_TOTP_BASE32, userId);
        assertThat(encryptedTotp).startsWith(CryptoService.TOTP_CIPHER_PREFIX);
        assertThat(encryptedTotp).doesNotContain(SYNTH_TOTP_BASE32);
        identityRepository.saveEncryptedTotpSecret(userId, encryptedTotp, true, Instant.now());

        // Live wall-clock derived step (never hardcoded)
        long currentStep = Math.floorDiv(Instant.now().toEpochMilli(), 30_000L);
        String validCode = cryptoService.generateTotpCode(SYNTH_TOTP_BASE32, currentStep);

        // Concurrent login attempts with the exact same valid TOTP code: ONLY ONE must succeed
        int contenders = 4;
        ExecutorService pool = Executors.newFixedThreadPool(contenders);
        CountDownLatch ready = new CountDownLatch(contenders);
        CountDownLatch start = new CountDownLatch(1);
        AtomicInteger accepted = new AtomicInteger();
        AtomicInteger rejected = new AtomicInteger();
        List<Future<?>> futures = new ArrayList<>();

        for (int i = 0; i < contenders; i++) {
            futures.add(pool.submit(() -> {
                ready.countDown();
                try {
                    start.await();
                    authService.login(userId, userPw, validCode, "127.0.0.1");
                    accepted.incrementAndGet();
                } catch (ResponseStatusException ex) {
                    if (ex.getStatusCode().equals(HttpStatus.UNAUTHORIZED)) {
                        rejected.incrementAndGet();
                    }
                } catch (InterruptedException ignored) {
                    Thread.currentThread().interrupt();
                }
            }));
        }
        ready.await();
        start.countDown();
        for (Future<?> f : futures) {
            f.get();
        }
        pool.shutdown();

        assertThat(accepted.get()).isEqualTo(1);
        assertThat(rejected.get()).isEqualTo(contenders - 1);

        // Subsequent sequential replay of the exact same code MUST fail closed with 401
        assertThatThrownBy(() -> authService.login(userId, userPw, validCode, "127.0.0.1"))
            .isInstanceOf(ResponseStatusException.class)
            .satisfies(ex -> assertThat(((ResponseStatusException) ex).getStatusCode())
                .isEqualTo(HttpStatus.UNAUTHORIZED));

        // Direct DB check: credentials row never stores plaintext password or plaintext TOTP secret
        String storedHash = jdbcTemplate.queryForObject(
            "SELECT password_hash FROM credentials WHERE user_id = ?",
            String.class,
            userId
        );
        String storedTotp = jdbcTemplate.queryForObject(
            "SELECT totp_secret FROM credentials WHERE user_id = ?",
            String.class,
            userId
        );
        assertThat(storedHash).startsWith("$argon2").doesNotContain(userPw);
        assertThat(storedTotp).startsWith(CryptoService.TOTP_CIPHER_PREFIX).doesNotContain(SYNTH_TOTP_BASE32);
    }

    @Test
    void passwordResetSessionRevocationSuspendedLoginAndLastAdminGuardEnforceNegativePaths() {
        AuthenticatedPrincipal actor = new AuthenticatedPrincipal(
            "SYS-IT-ACTOR",
            "Synthetic IT Actor",
            "sys.it@loanfac.local",
            "SYSTEM_ADMIN",
            "Head Office",
            "All",
            true,
            "synthetic-hash",
            Instant.now().plus(1, ChronoUnit.HOURS)
        );

        String runTag = UUID.randomUUID().toString().substring(0, 8).toUpperCase();
        String userId = "USR-RST-" + runTag;
        String email = "rst." + runTag.toLowerCase() + "@loanfac.local";
        String initialPw = "Init#Pass2026!";
        String rotatedPw = "Rotated#Pass2026!";

        userAdminService.createUser(
            actor, userId, "Synthetic Reset User", email, "SALES_EXECUTIVE", "Delhi", "North", initialPw, "127.0.0.1"
        );

        // Login and verify session hash storage (never plaintext token in DB)
        var session = authService.login(userId, initialPw, null, "127.0.0.1");
        String sessionHash = cryptoService.sha256Hex(session.token());
        Integer rawMatches = jdbcTemplate.queryForObject(
            "SELECT COUNT(*) FROM sessions WHERE token_hash = ?",
            Integer.class,
            session.token()
        );
        assertThat(rawMatches).isEqualTo(0);
        assertThat(identityRepository.findActiveSessionPrincipal(sessionHash, Instant.now())).isPresent();

        // Issue password reset: DB must contain SHA-256 hash only, never raw reset token
        var reset = userAdminService.initiatePasswordReset(actor, userId, 15, "127.0.0.1");
        assertThat(reset.deliveryMode()).isEqualTo("DEVELOPMENT ONLY");
        Integer rawResetMatches = jdbcTemplate.queryForObject(
            "SELECT COUNT(*) FROM password_resets WHERE token_hash = ?",
            Integer.class,
            reset.devOnlyToken()
        );
        assertThat(rawResetMatches).isEqualTo(0);

        // Invalid token fails with 400
        assertThatThrownBy(() -> userAdminService.completePasswordReset("invalid-token-000", rotatedPw, "127.0.0.1"))
            .isInstanceOf(ResponseStatusException.class)
            .satisfies(ex -> assertThat(((ResponseStatusException) ex).getStatusCode()).isEqualTo(HttpStatus.BAD_REQUEST));

        // Valid single-use completion rotates password and revokes prior session
        userAdminService.completePasswordReset(reset.devOnlyToken(), rotatedPw, "127.0.0.1");
        assertThat(identityRepository.findActiveSessionPrincipal(sessionHash, Instant.now())).isEmpty();

        // Reusing the same reset token must fail closed with 400
        assertThatThrownBy(() -> userAdminService.completePasswordReset(reset.devOnlyToken(), "Another#Pass2026!", "127.0.0.1"))
            .isInstanceOf(ResponseStatusException.class)
            .satisfies(ex -> assertThat(((ResponseStatusException) ex).getStatusCode()).isEqualTo(HttpStatus.BAD_REQUEST));

        // Expired token must fail closed with 400
        var expiredReset = userAdminService.initiatePasswordReset(actor, userId, 15, "127.0.0.1");
        jdbcTemplate.update(
            "UPDATE password_resets SET expires_at = ? WHERE id = ?",
            Timestamp.from(Instant.now().minus(5, ChronoUnit.MINUTES)),
            expiredReset.resetId()
        );
        assertThatThrownBy(() -> userAdminService.completePasswordReset(expiredReset.devOnlyToken(), "Expired#Pass2026!", "127.0.0.1"))
            .isInstanceOf(ResponseStatusException.class)
            .satisfies(ex -> assertThat(((ResponseStatusException) ex).getStatusCode()).isEqualTo(HttpStatus.BAD_REQUEST));

        // Suspended account cannot authenticate (403 FORBIDDEN) and existing sessions are revoked
        var rotatedSession = authService.login(userId, rotatedPw, null, "127.0.0.1");
        userAdminService.updateUserStatusOrRole(actor, userId, "SUSPENDED", "SALES_EXECUTIVE", "127.0.0.1");
        assertThat(identityRepository.findActiveSessionPrincipal(cryptoService.sha256Hex(rotatedSession.token()), Instant.now())).isEmpty();
        assertThatThrownBy(() -> authService.login(userId, rotatedPw, null, "127.0.0.1"))
            .isInstanceOf(ResponseStatusException.class)
            .satisfies(ex -> assertThat(((ResponseStatusException) ex).getStatusCode()).isEqualTo(HttpStatus.FORBIDDEN));

        // Last active System Administrator protection (409 CONFLICT when only 1 active admin exists)
        if (identityRepository.countActiveSystemAdmins() == 1) {
            String soleAdminId = jdbcTemplate.queryForObject(
                "SELECT id FROM users WHERE role = 'SYSTEM_ADMIN' AND status = 'ACTIVE' LIMIT 1",
                String.class
            );
            assertThatThrownBy(() -> userAdminService.updateUserStatusOrRole(actor, soleAdminId, "INACTIVE", "SYSTEM_ADMIN", "127.0.0.1"))
                .isInstanceOf(ResponseStatusException.class)
                .satisfies(ex -> assertThat(((ResponseStatusException) ex).getStatusCode()).isEqualTo(HttpStatus.CONFLICT));
        }
    }
}
