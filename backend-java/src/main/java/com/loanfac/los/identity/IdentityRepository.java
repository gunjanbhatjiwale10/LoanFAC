package com.loanfac.los.identity;

import com.loanfac.los.security.AuthenticatedPrincipal;
import java.sql.Timestamp;
import java.time.Instant;
import java.util.List;
import java.util.Optional;
import java.util.UUID;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.stereotype.Repository;

/**
 * Parameterized PostgreSQL repository for LoanFAC IAM, hashed sessions,
 * password resets, TOTP replay steps, and append-only audit logs.
 */
@Repository
public class IdentityRepository {

    public record UserRecord(
        String id,
        String name,
        String email,
        String role,
        String branch,
        String region,
        String status,
        boolean mfaEnrolled,
        boolean mustChangePassword,
        int failedLoginCount,
        Instant lockedUntil
    ) {}

    public record CredentialRecord(
        String userId,
        String passwordHash,
        String hashAlgorithm,
        String totpSecret,
        boolean totpEnrolled
    ) {}

    private final JdbcTemplate jdbc;

    public IdentityRepository(JdbcTemplate jdbc) {
        this.jdbc = jdbc;
    }

    public boolean isBootstrapped() {
        Integer cfgCount = jdbc.queryForObject(
            "SELECT COUNT(*) FROM app_config WHERE key = 'bootstrap_meta'",
            Integer.class
        );
        if (cfgCount != null && cfgCount > 0) {
            return true;
        }
        Integer adminCount = jdbc.queryForObject(
            "SELECT COUNT(*) FROM users WHERE role = 'SYSTEM_ADMIN'",
            Integer.class
        );
        return adminCount != null && adminCount > 0;
    }

    /**
     * Atomically claims the one-time bootstrap lock row in PostgreSQL.
     * Returns true ONLY for the single winner under concurrent bootstrap requests.
     */
    public boolean tryClaimBootstrapLock(String adminUserId, Instant now) {
        String payload = "{\"completed\":true,\"adminUserId\":\"" + adminUserId + "\",\"completedAt\":\"" + now + "\"}";
        int inserted = jdbc.update(
            "INSERT INTO app_config (key, value_json, updated_at) VALUES ('bootstrap_meta', ?, ?) ON CONFLICT (key) DO NOTHING",
            payload,
            Timestamp.from(now)
        );
        return inserted == 1;
    }

    public void insertInitialAdmin(
        String id,
        String name,
        String email,
        String branch,
        String region,
        String passwordHash,
        Instant now
    ) {
        insertUser(id, name, email, "SYSTEM_ADMIN", branch, region, passwordHash, false, now);
    }

    public void insertUser(
        String id,
        String name,
        String email,
        String role,
        String branch,
        String region,
        String passwordHash,
        boolean mustChangePassword,
        Instant now
    ) {
        jdbc.update(
            """
            INSERT INTO users (
              id, name, email, role, branch, region, products_json, status,
              mfa_enabled, mfa_enrolled, must_change_password, failed_login_count,
              is_synthetic, created_at, updated_at, approval_limit_lakhs
            ) VALUES (?, ?, ?, ?, ?, ?, '[]', 'ACTIVE', FALSE, FALSE, ?, 0, FALSE, ?, ?, 0)
            """,
            id,
            name,
            email,
            role,
            branch,
            region,
            mustChangePassword,
            Timestamp.from(now),
            Timestamp.from(now)
        );

        jdbc.update(
            """
            INSERT INTO credentials (user_id, password_hash, salt_hex, hash_algorithm, totp_secret, totp_enrolled, changed_at)
            VALUES (?, ?, '', 'argon2id', NULL, FALSE, ?)
            """,
            id,
            passwordHash,
            Timestamp.from(now)
        );
    }

    public List<UserRecord> findAllUsers() {
        return jdbc.query(
            """
            SELECT id, name, email, role, branch, region, status, mfa_enrolled,
                   must_change_password, failed_login_count, locked_until
            FROM users
            ORDER BY created_at ASC
            """,
            (rs, rowNum) -> {
                Timestamp lockedTs = rs.getTimestamp("locked_until");
                return new UserRecord(
                    rs.getString("id"),
                    rs.getString("name"),
                    rs.getString("email"),
                    rs.getString("role"),
                    rs.getString("branch"),
                    rs.getString("region"),
                    rs.getString("status"),
                    rs.getBoolean("mfa_enrolled"),
                    rs.getBoolean("must_change_password"),
                    rs.getInt("failed_login_count"),
                    lockedTs == null ? null : lockedTs.toInstant()
                );
            }
        );
    }

    public Optional<UserRecord> findUserById(String userId) {
        return jdbc.query(
            """
            SELECT id, name, email, role, branch, region, status, mfa_enrolled,
                   must_change_password, failed_login_count, locked_until
            FROM users
            WHERE id = ?
            LIMIT 1
            """,
            (rs, rowNum) -> {
                Timestamp lockedTs = rs.getTimestamp("locked_until");
                return new UserRecord(
                    rs.getString("id"),
                    rs.getString("name"),
                    rs.getString("email"),
                    rs.getString("role"),
                    rs.getString("branch"),
                    rs.getString("region"),
                    rs.getString("status"),
                    rs.getBoolean("mfa_enrolled"),
                    rs.getBoolean("must_change_password"),
                    rs.getInt("failed_login_count"),
                    lockedTs == null ? null : lockedTs.toInstant()
                );
            },
            userId
        ).stream().findFirst();
    }

    public int countActiveSystemAdmins() {
        Integer count = jdbc.queryForObject(
            "SELECT COUNT(*) FROM users WHERE role = 'SYSTEM_ADMIN' AND status = 'ACTIVE'",
            Integer.class
        );
        return count == null ? 0 : count;
    }

    public void updateUserStatusAndRole(String userId, String status, String role, Instant now) {
        jdbc.update(
            "UPDATE users SET status = ?, role = ?, updated_at = ? WHERE id = ?",
            status,
            role,
            Timestamp.from(now),
            userId
        );
    }

    public void saveEncryptedTotpSecret(String userId, String encryptedSecret, boolean enrolled, Instant now) {
        jdbc.update(
            "UPDATE credentials SET totp_secret = ?, totp_enrolled = ?, changed_at = ? WHERE user_id = ?",
            encryptedSecret,
            enrolled,
            Timestamp.from(now),
            userId
        );
        jdbc.update(
            "UPDATE users SET mfa_enabled = ?, mfa_enrolled = ?, updated_at = ? WHERE id = ?",
            enrolled,
            enrolled,
            Timestamp.from(now),
            userId
        );
    }

    public void invalidateActivePasswordResets(String userId, Instant now) {
        jdbc.update(
            "UPDATE password_resets SET used_at = ? WHERE user_id = ? AND used_at IS NULL",
            Timestamp.from(now),
            userId
        );
    }

    public void insertPasswordReset(
        String resetId,
        String userId,
        String tokenHash,
        String initiatedById,
        String initiatedByName,
        Instant expiresAt,
        Instant now
    ) {
        jdbc.update(
            """
            INSERT INTO password_resets (
              id, user_id, token_hash, initiated_by_id, initiated_by_name, expires_at, used_at, created_at
            ) VALUES (?, ?, ?, ?, ?, ?, NULL, ?)
            """,
            resetId,
            userId,
            tokenHash,
            initiatedById,
            initiatedByName,
            Timestamp.from(expiresAt),
            Timestamp.from(now)
        );
    }

    /**
     * Atomically marks an unused, unexpired password-reset token as consumed and returns its owning userId.
     * Guarantees single-use enforcement under concurrent reset-completion attempts.
     */
    public Optional<String> consumePasswordResetTokenAtomic(String tokenHash, Instant now) {
        return jdbc.query(
            """
            UPDATE password_resets
            SET used_at = ?
            WHERE token_hash = ? AND used_at IS NULL AND expires_at > ?
            RETURNING user_id
            """,
            (rs, rowNum) -> rs.getString("user_id"),
            Timestamp.from(now),
            tokenHash,
            Timestamp.from(now)
        ).stream().findFirst();
    }

    public void updatePasswordHashAndUnlock(String userId, String passwordHash, boolean mustChangePassword, Instant now) {
        jdbc.update(
            "UPDATE credentials SET password_hash = ?, hash_algorithm = 'argon2id', changed_at = ? WHERE user_id = ?",
            passwordHash,
            Timestamp.from(now),
            userId
        );
        jdbc.update(
            """
            UPDATE users
            SET must_change_password = ?, failed_login_count = 0, locked_until = NULL, updated_at = ?
            WHERE id = ?
            """,
            mustChangePassword,
            Timestamp.from(now),
            userId
        );
    }

    public Optional<UserRecord> findUserByIdentifier(String identifier) {
        return jdbc.query(
            """
            SELECT id, name, email, role, branch, region, status, mfa_enrolled,
                   must_change_password, failed_login_count, locked_until
            FROM users
            WHERE LOWER(id) = LOWER(?) OR LOWER(email) = LOWER(?)
            LIMIT 1
            """,
            (rs, rowNum) -> {
                Timestamp lockedTs = rs.getTimestamp("locked_until");
                return new UserRecord(
                    rs.getString("id"),
                    rs.getString("name"),
                    rs.getString("email"),
                    rs.getString("role"),
                    rs.getString("branch"),
                    rs.getString("region"),
                    rs.getString("status"),
                    rs.getBoolean("mfa_enrolled"),
                    rs.getBoolean("must_change_password"),
                    rs.getInt("failed_login_count"),
                    lockedTs == null ? null : lockedTs.toInstant()
                );
            },
            identifier,
            identifier
        ).stream().findFirst();
    }

    public Optional<CredentialRecord> findCredential(String userId) {
        return jdbc.query(
            """
            SELECT user_id, password_hash, hash_algorithm, totp_secret, totp_enrolled
            FROM credentials
            WHERE user_id = ?
            """,
            (rs, rowNum) -> new CredentialRecord(
                rs.getString("user_id"),
                rs.getString("password_hash"),
                rs.getString("hash_algorithm"),
                rs.getString("totp_secret"),
                rs.getBoolean("totp_enrolled")
            ),
            userId
        ).stream().findFirst();
    }

    /**
     * Concurrency-safe single-use TOTP time-step claim in PostgreSQL.
     * Primary key (user_id, time_step) + high-water check guarantees at most one acceptance per time step.
     */
    public boolean consumeTotpTimeStepAtomic(String userId, long timeStep, Instant now) {
        Long maxStep = jdbc.queryForObject(
            "SELECT MAX(time_step) FROM totp_used_steps WHERE user_id = ?",
            Long.class,
            userId
        );
        if (maxStep != null && timeStep <= maxStep) {
            return false;
        }
        int inserted = jdbc.update(
            "INSERT INTO totp_used_steps (user_id, time_step, used_at) VALUES (?, ?, ?) ON CONFLICT (user_id, time_step) DO NOTHING",
            userId,
            timeStep,
            Timestamp.from(now)
        );
        if (inserted != 1) {
            return false;
        }
        jdbc.update("DELETE FROM totp_used_steps WHERE user_id = ? AND time_step < ?", userId, timeStep - 5);
        return true;
    }

    public void updateLoginFailure(String userId, int failedAttempts, Instant lockedUntil, Instant now) {
        jdbc.update(
            "UPDATE users SET failed_login_count = ?, locked_until = ?, updated_at = ? WHERE id = ?",
            failedAttempts,
            lockedUntil == null ? null : Timestamp.from(lockedUntil),
            Timestamp.from(now),
            userId
        );
    }

    public void updateLoginSuccess(String userId, Instant now) {
        jdbc.update(
            "UPDATE users SET failed_login_count = 0, locked_until = NULL, last_login_at = ?, updated_at = ? WHERE id = ?",
            Timestamp.from(now),
            Timestamp.from(now),
            userId
        );
    }

    public void insertSession(
        String tokenHash,
        String userId,
        boolean mfaVerified,
        Instant createdAt,
        Instant expiresAt,
        String sourceIp
    ) {
        jdbc.update(
            """
            INSERT INTO sessions (token_hash, user_id, mfa_verified, created_at, expires_at, source_ip)
            VALUES (?, ?, ?, ?, ?, ?)
            """,
            tokenHash,
            userId,
            mfaVerified,
            Timestamp.from(createdAt),
            Timestamp.from(expiresAt),
            sourceIp
        );
    }

    public Optional<AuthenticatedPrincipal> findActiveSessionPrincipal(String tokenHash, Instant now) {
        return jdbc.query(
            """
            SELECT s.token_hash, s.mfa_verified, s.expires_at,
                   u.id, u.name, u.email, u.role, u.branch, u.region
            FROM sessions s
            JOIN users u ON u.id = s.user_id
            WHERE s.token_hash = ? AND s.expires_at > ? AND u.status = 'ACTIVE'
            LIMIT 1
            """,
            (rs, rowNum) -> new AuthenticatedPrincipal(
                rs.getString("id"),
                rs.getString("name"),
                rs.getString("email"),
                rs.getString("role"),
                rs.getString("branch"),
                rs.getString("region"),
                rs.getBoolean("mfa_verified"),
                rs.getString("token_hash"),
                rs.getTimestamp("expires_at").toInstant()
            ),
            tokenHash,
            Timestamp.from(now)
        ).stream().findFirst();
    }

    public int deleteSessionByTokenHash(String tokenHash) {
        return jdbc.update("DELETE FROM sessions WHERE token_hash = ?", tokenHash);
    }

    public int revokeAllSessionsForUser(String userId) {
        return jdbc.update("DELETE FROM sessions WHERE user_id = ? OR origin_admin_user_id = ?", userId, userId);
    }

    public void appendAuthEvent(
        String eventType,
        String outcome,
        String actorId,
        String actorName,
        String actorRole,
        String targetUserId,
        String targetIdentifier,
        String sourceIp,
        String summary,
        Instant now
    ) {
        String id = "AUTH-" + UUID.randomUUID().toString().substring(0, 12).toUpperCase();
        String correlationId = "CORR-" + UUID.randomUUID().toString().substring(0, 8).toUpperCase();
        jdbc.update(
            """
            INSERT INTO authentication_events (
              id, timestamp, event_type, outcome, actor_id, actor_name, actor_role,
              target_user_id, target_identifier, correlation_id, source_ip, summary
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            """,
            id,
            Timestamp.from(now),
            eventType,
            outcome,
            actorId,
            actorName,
            actorRole,
            targetUserId,
            targetIdentifier,
            correlationId,
            sourceIp,
            summary
        );
    }

    public boolean pingDatabase() {
        Integer one = jdbc.queryForObject("SELECT 1", Integer.class);
        return one != null && one == 1;
    }
}
