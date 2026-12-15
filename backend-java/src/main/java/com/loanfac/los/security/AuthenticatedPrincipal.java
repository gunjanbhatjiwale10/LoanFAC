package com.loanfac.los.security;

import java.time.Instant;

/**
 * Immutable authenticated session principal attached to the Spring SecurityContext.
 */
public record AuthenticatedPrincipal(
    String userId,
    String name,
    String email,
    String role,
    String branch,
    String region,
    boolean mfaVerified,
    String sessionTokenHash,
    Instant sessionExpiresAt
) {}
