package com.loanfac.los.identity;

import com.loanfac.los.security.AuthenticatedPrincipal;
import com.loanfac.los.security.CryptoService;
import java.time.Instant;
import java.time.temporal.ChronoUnit;
import java.util.List;
import java.util.Set;
import java.util.UUID;
import org.springframework.http.HttpStatus;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;
import org.springframework.web.server.ResponseStatusException;

/**
 * Transactional user administration, last-active-admin protection, and
 * single-use expiring password-reset service for LoanFAC LOS Java backend (M3.0-03).
 */
@Service
public class UserAdminService {

    public record PasswordResetIssueResult(
        String resetId,
        String deliveryMode,
        String devOnlyToken,
        Instant expiresAt
    ) {}

    private static final Set<String> ALLOWED_ROLES = Set.of(
        "SYSTEM_ADMIN",
        "SALES_EXECUTIVE",
        "DSA_CONNECTOR",
        "BRANCH_MANAGER",
        "OPERATIONS_EXECUTIVE",
        "OPERATIONS_MANAGER",
        "CREDIT_MANAGER",
        "LEGAL_EXECUTIVE",
        "TECHNICAL_EXECUTIVE",
        "REGIONAL_MANAGER",
        "DISBURSEMENT_EXECUTIVE",
        "FINANCE_MANAGER",
        "AUDITOR"
    );

    private static final Set<String> ALLOWED_STATUSES = Set.of(
        "ACTIVE",
        "INACTIVE",
        "SUSPENDED",
        "LOCKED",
        "ARCHIVED"
    );

    private final IdentityRepository repository;
    private final CryptoService cryptoService;

    public UserAdminService(IdentityRepository repository, CryptoService cryptoService) {
        this.repository = repository;
        this.cryptoService = cryptoService;
    }

    public List<IdentityRepository.UserRecord> listUsers() {
        return repository.findAllUsers();
    }

    @Transactional
    public IdentityRepository.UserRecord createUser(
        AuthenticatedPrincipal actor,
        String userId,
        String name,
        String email,
        String role,
        String branch,
        String region,
        String initialPassword,
        String sourceIp
    ) {
        String normalizedRole = role.trim().toUpperCase();
        if (!ALLOWED_ROLES.contains(normalizedRole)) {
            throw new ResponseStatusException(HttpStatus.BAD_REQUEST, "Unsupported LoanFAC role: " + normalizedRole);
        }
        validatePasswordPolicy(initialPassword);

        String normalizedId = userId.trim().toUpperCase();
        String normalizedEmail = email.trim().toLowerCase();
        Instant now = Instant.now();
        String passwordHash = cryptoService.hashPassword(initialPassword);

        repository.insertUser(
            normalizedId,
            name.trim(),
            normalizedEmail,
            normalizedRole,
            branch.trim(),
            region.trim(),
            passwordHash,
            true,
            now
        );

        repository.appendAuthEvent(
            "USER_CREATED",
            "SUCCESS",
            actor.userId(),
            actor.name(),
            actor.role(),
            normalizedId,
            normalizedEmail,
            sourceIp,
            "Created user with role " + normalizedRole + ".",
            now
        );

        return repository.findUserById(normalizedId)
            .orElseThrow(() -> new ResponseStatusException(HttpStatus.INTERNAL_SERVER_ERROR, "Failed to load created user."));
    }

    @Transactional
    public IdentityRepository.UserRecord updateUserStatusOrRole(
        AuthenticatedPrincipal actor,
        String targetUserId,
        String requestedStatus,
        String requestedRole,
        String sourceIp
    ) {
        IdentityRepository.UserRecord existing = repository.findUserById(targetUserId)
            .orElseThrow(() -> new ResponseStatusException(HttpStatus.NOT_FOUND, "User not found."));

        String nextStatus = requestedStatus == null || requestedStatus.isBlank()
            ? existing.status()
            : requestedStatus.trim().toUpperCase();
        String nextRole = requestedRole == null || requestedRole.isBlank()
            ? existing.role()
            : requestedRole.trim().toUpperCase();

        if (!ALLOWED_STATUSES.contains(nextStatus)) {
            throw new ResponseStatusException(HttpStatus.BAD_REQUEST, "Invalid user status: " + nextStatus);
        }
        if (!ALLOWED_ROLES.contains(nextRole)) {
            throw new ResponseStatusException(HttpStatus.BAD_REQUEST, "Invalid LoanFAC role: " + nextRole);
        }

        boolean removesActiveAdmin = "SYSTEM_ADMIN".equals(existing.role())
            && "ACTIVE".equals(existing.status())
            && (!"SYSTEM_ADMIN".equals(nextRole) || !"ACTIVE".equals(nextStatus));

        if (removesActiveAdmin && repository.countActiveSystemAdmins() <= 1) {
            repository.appendAuthEvent(
                "LAST_ADMIN_PROTECTION_TRIGGERED",
                "BLOCKED",
                actor.userId(),
                actor.name(),
                actor.role(),
                existing.id(),
                existing.email(),
                sourceIp,
                "Blocked attempt to deactivate, suspend, lock, archive, or demote the last active System Administrator.",
                Instant.now()
            );
            throw new ResponseStatusException(
                HttpStatus.CONFLICT,
                "Cannot deactivate, suspend, lock, archive, or demote the last active System Administrator."
            );
        }

        Instant now = Instant.now();
        repository.updateUserStatusAndRole(existing.id(), nextStatus, nextRole, now);

        if (!nextStatus.equals(existing.status()) || !nextRole.equals(existing.role())) {
            repository.revokeAllSessionsForUser(existing.id());
        }

        repository.appendAuthEvent(
            "USER_UPDATED",
            "SUCCESS",
            actor.userId(),
            actor.name(),
            actor.role(),
            existing.id(),
            existing.email(),
            sourceIp,
            "Updated user status=" + nextStatus + ", role=" + nextRole + " and revoked prior sessions.",
            now
        );

        return repository.findUserById(existing.id())
            .orElseThrow(() -> new ResponseStatusException(HttpStatus.INTERNAL_SERVER_ERROR, "Failed to reload updated user."));
    }

    @Transactional
    public PasswordResetIssueResult initiatePasswordReset(
        AuthenticatedPrincipal actor,
        String targetUserId,
        int expiryMinutes,
        String sourceIp
    ) {
        IdentityRepository.UserRecord target = repository.findUserById(targetUserId)
            .orElseThrow(() -> new ResponseStatusException(HttpStatus.NOT_FOUND, "User not found."));

        Instant now = Instant.now();
        int boundedMinutes = Math.max(1, Math.min(expiryMinutes, 60));
        Instant expiresAt = now.plus(boundedMinutes, ChronoUnit.MINUTES);

        repository.invalidateActivePasswordResets(target.id(), now);

        String resetId = "RST-" + UUID.randomUUID().toString().substring(0, 12).toUpperCase();
        String rawToken = cryptoService.generateOpaqueTokenHex();
        String tokenHash = cryptoService.sha256Hex(rawToken);

        repository.insertPasswordReset(
            resetId,
            target.id(),
            tokenHash,
            actor.userId(),
            actor.name(),
            expiresAt,
            now
        );

        repository.appendAuthEvent(
            "PASSWORD_RESET_INITIATED",
            "SUCCESS",
            actor.userId(),
            actor.name(),
            actor.role(),
            target.id(),
            target.email(),
            sourceIp,
            "Initiated single-use expiring password reset (" + resetId + "); raw token never logged.",
            now
        );

        return new PasswordResetIssueResult(resetId, "DEVELOPMENT ONLY", rawToken, expiresAt);
    }

    @Transactional
    public void completePasswordReset(String rawToken, String newPassword, String sourceIp) {
        if (rawToken == null || rawToken.isBlank()) {
            throw new ResponseStatusException(HttpStatus.BAD_REQUEST, "Password reset token is required.");
        }
        validatePasswordPolicy(newPassword);

        Instant now = Instant.now();
        String tokenHash = cryptoService.sha256Hex(rawToken.trim());
        String userId = repository.consumePasswordResetTokenAtomic(tokenHash, now)
            .orElseThrow(() -> {
                repository.appendAuthEvent(
                    "PASSWORD_RESET_FAILED",
                    "FAILURE",
                    "ANONYMOUS",
                    "Anonymous",
                    "UNAUTHENTICATED",
                    null,
                    null,
                    sourceIp,
                    "Rejected invalid, expired, or already-used password reset token.",
                    now
                );
                return new ResponseStatusException(
                    HttpStatus.BAD_REQUEST,
                    "Password reset token is invalid, expired, or already used."
                );
            });

        String newHash = cryptoService.hashPassword(newPassword);
        repository.updatePasswordHashAndUnlock(userId, newHash, false, now);
        repository.revokeAllSessionsForUser(userId);

        repository.appendAuthEvent(
            "PASSWORD_RESET_COMPLETED",
            "SUCCESS",
            userId,
            userId,
            "AUTHENTICATED_RESET",
            userId,
            null,
            sourceIp,
            "Completed single-use password reset and revoked all active sessions.",
            now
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
