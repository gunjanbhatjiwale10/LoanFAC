package com.loanfac.los.identity;

import com.loanfac.los.config.SecurityProperties;
import com.loanfac.los.security.CryptoService;
import java.time.Instant;
import java.time.temporal.ChronoUnit;
import java.util.OptionalLong;
import org.springframework.http.HttpStatus;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;
import org.springframework.web.server.ResponseStatusException;

/**
 * Transactional authentication and first-administrator bootstrap service.
 * Enforces mandatory external bootstrap secret, Argon2id password hashing, lockout,
 * AES-256-GCM TOTP verification with single-use replay protection, and audit logging.
 */
@Service
public class BootstrapAndAuthService {

    public record BootstrapResult(String token, String userId, String email, String role, Instant expiresAt) {}

    public record LoginResult(String token, String userId, String name, String email, String role, Instant expiresAt) {}

    private final IdentityRepository repository;
    private final SecurityProperties securityProperties;
    private final CryptoService cryptoService;

    public BootstrapAndAuthService(
        IdentityRepository repository,
        SecurityProperties securityProperties,
        CryptoService cryptoService
    ) {
        this.repository = repository;
        this.securityProperties = securityProperties;
        this.cryptoService = cryptoService;
    }

    public boolean isBootstrapped() {
        return repository.isBootstrapped();
    }

    @Transactional
    public BootstrapResult bootstrapFirstAdmin(
        String bootstrapSecret,
        String userId,
        String name,
        String email,
        String password,
        String branch,
        String region,
        String sourceIp
    ) {
        Instant now = Instant.now();
        if (repository.isBootstrapped()) {
            repository.appendAuthEvent(
                "BOOTSTRAP_REJECTED",
                "BLOCKED",
                "ANONYMOUS",
                "Anonymous",
                "UNAUTHENTICATED",
                null,
                email,
                sourceIp,
                "Rejected bootstrap attempt: initial System Administrator already provisioned.",
                now
            );
            throw new ResponseStatusException(HttpStatus.GONE, "Initial System Administrator bootstrap is permanently closed.");
        }

        if (!securityProperties.isBootstrapSecretValid()) {
            throw new ResponseStatusException(
                HttpStatus.SERVICE_UNAVAILABLE,
                "LOS_BOOTSTRAP_SECRET is missing, too short, or a placeholder. Configure a strong secret before bootstrap."
            );
        }

        if (!securityProperties.matchesBootstrapSecretConstantTime(bootstrapSecret)) {
            repository.appendAuthEvent(
                "BOOTSTRAP_REJECTED",
                "FAILURE",
                "ANONYMOUS",
                "Anonymous",
                "UNAUTHENTICATED",
                null,
                email,
                sourceIp,
                "Rejected bootstrap attempt due to invalid bootstrap secret.",
                now
            );
            throw new ResponseStatusException(HttpStatus.FORBIDDEN, "Invalid bootstrap secret.");
        }

        validatePasswordPolicy(password);

        String normalizedId = userId.trim().toUpperCase();
        String normalizedEmail = email.trim().toLowerCase();
        if (!repository.tryClaimBootstrapLock(normalizedId, now)) {
            throw new ResponseStatusException(HttpStatus.GONE, "Initial System Administrator bootstrap has already been completed.");
        }

        String passwordHash = cryptoService.hashPassword(password);
        repository.insertInitialAdmin(
            normalizedId,
            name.trim(),
            normalizedEmail,
            branch.trim(),
            region.trim(),
            passwordHash,
            now
        );

        String rawToken = cryptoService.generateOpaqueTokenHex();
        String tokenHash = cryptoService.sha256Hex(rawToken);
        Instant expiresAt = now.plus(securityProperties.getSessionDurationMinutes(), ChronoUnit.MINUTES);
        repository.insertSession(tokenHash, normalizedId, true, now, expiresAt, sourceIp);

        repository.appendAuthEvent(
            "BOOTSTRAP_COMPLETED",
            "SUCCESS",
            normalizedId,
            name.trim(),
            "SYSTEM_ADMIN",
            normalizedId,
            normalizedEmail,
            sourceIp,
            "Provisioned first System Administrator atomically and permanently closed bootstrap.",
            now
        );

        return new BootstrapResult(rawToken, normalizedId, normalizedEmail, "SYSTEM_ADMIN", expiresAt);
    }

    @Transactional
    public LoginResult login(String identifier, String password, String totpCode, String sourceIp) {
        Instant now = Instant.now();
        IdentityRepository.UserRecord user = repository.findUserByIdentifier(identifier.trim())
            .orElseThrow(() -> new ResponseStatusException(HttpStatus.UNAUTHORIZED, "Invalid credentials."));

        if (!"ACTIVE".equals(user.status())) {
            repository.appendAuthEvent(
                "LOGIN_BLOCKED",
                "BLOCKED",
                user.id(),
                user.name(),
                user.role(),
                user.id(),
                user.email(),
                sourceIp,
                "Sign-in blocked because account status is " + user.status() + ".",
                now
            );
            throw new ResponseStatusException(HttpStatus.FORBIDDEN, "Account is not active.");
        }

        if (user.lockedUntil() != null && user.lockedUntil().isAfter(now)) {
            throw new ResponseStatusException(HttpStatus.LOCKED, "Account is temporarily locked due to failed sign-in attempts.");
        }

        IdentityRepository.CredentialRecord cred = repository.findCredential(user.id())
            .orElseThrow(() -> new ResponseStatusException(HttpStatus.UNAUTHORIZED, "Invalid credentials."));

        if (!cryptoService.verifyPassword(password, cred.passwordHash())) {
            int nextFailures = user.failedLoginCount() + 1;
            Instant lockedUntil = null;
            if (nextFailures >= securityProperties.getMaxFailedLoginAttempts()) {
                lockedUntil = now.plus(securityProperties.getLockoutDurationMinutes(), ChronoUnit.MINUTES);
                repository.revokeAllSessionsForUser(user.id());
            }
            repository.updateLoginFailure(user.id(), nextFailures, lockedUntil, now);
            repository.appendAuthEvent(
                lockedUntil != null ? "ACCOUNT_LOCKED" : "LOGIN_FAILED",
                "FAILURE",
                user.id(),
                user.name(),
                user.role(),
                user.id(),
                user.email(),
                sourceIp,
                "Invalid credential attempt (" + nextFailures + "/" + securityProperties.getMaxFailedLoginAttempts() + ").",
                now
            );
            throw new ResponseStatusException(
                lockedUntil != null ? HttpStatus.LOCKED : HttpStatus.UNAUTHORIZED,
                lockedUntil != null ? "Account temporarily locked after repeated failed attempts." : "Invalid credentials."
            );
        }

        boolean mfaVerified = true;
        if (cred.totpEnrolled() && cred.totpSecret() != null) {
            if (totpCode == null || totpCode.isBlank()) {
                throw new ResponseStatusException(HttpStatus.UNAUTHORIZED, "Enter your 6-digit authenticator code.");
            }
            String decryptedSecret = cryptoService.decryptTotpSecret(cred.totpSecret(), user.id());
            OptionalLong matchedStep = cryptoService.verifyTotpAndReturnStep(decryptedSecret, totpCode, now.toEpochMilli());
            if (matchedStep.isEmpty()) {
                repository.appendAuthEvent(
                    "MFA_FAILED",
                    "FAILURE",
                    user.id(),
                    user.name(),
                    user.role(),
                    user.id(),
                    user.email(),
                    sourceIp,
                    "RFC 6238 TOTP MFA verification failed during sign-in.",
                    now
                );
                throw new ResponseStatusException(HttpStatus.UNAUTHORIZED, "Invalid or expired 6-digit authenticator code.");
            }
            boolean claimed = repository.consumeTotpTimeStepAtomic(user.id(), matchedStep.getAsLong(), now);
            if (!claimed) {
                repository.appendAuthEvent(
                    "MFA_REPLAY_BLOCKED",
                    "BLOCKED",
                    user.id(),
                    user.name(),
                    user.role(),
                    user.id(),
                    user.email(),
                    sourceIp,
                    "Blocked replayed RFC 6238 TOTP time-step during sign-in.",
                    now
                );
                throw new ResponseStatusException(
                    HttpStatus.UNAUTHORIZED,
                    "This 6-digit authenticator code has already been used. Wait for the next 30-second code."
                );
            }
        }

        repository.updateLoginSuccess(user.id(), now);
        String rawToken = cryptoService.generateOpaqueTokenHex();
        String tokenHash = cryptoService.sha256Hex(rawToken);
        Instant expiresAt = now.plus(securityProperties.getSessionDurationMinutes(), ChronoUnit.MINUTES);
        repository.insertSession(tokenHash, user.id(), mfaVerified, now, expiresAt, sourceIp);

        repository.appendAuthEvent(
            "LOGIN_SUCCESS",
            "SUCCESS",
            user.id(),
            user.name(),
            user.role(),
            user.id(),
            user.email(),
            sourceIp,
            "Authenticated via Spring Security session foundation.",
            now
        );

        return new LoginResult(rawToken, user.id(), user.name(), user.email(), user.role(), expiresAt);
    }

    @Transactional
    public void logout(String tokenHash, String userId, String userName, String userRole, String email, String sourceIp) {
        repository.deleteSessionByTokenHash(tokenHash);
        repository.appendAuthEvent(
            "LOGOUT",
            "SUCCESS",
            userId,
            userName,
            userRole,
            userId,
            email,
            sourceIp,
            "Signed out and invalidated session token.",
            Instant.now()
        );
    }

    private static void validatePasswordPolicy(String password) {
        if (password == null || password.length() < 10
            || !password.matches(".*[A-Z].*")
            || !password.matches(".*[0-9].*")
            || !password.matches(".*[^A-Za-z0-9].*")) {
            throw new ResponseStatusException(
                HttpStatus.BAD_REQUEST,
                "Password must be at least 10 characters and include an uppercase letter, a number, and a special character."
            );
        }
    }
}
