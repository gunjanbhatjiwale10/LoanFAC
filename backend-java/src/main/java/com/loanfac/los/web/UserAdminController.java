package com.loanfac.los.web;

import com.loanfac.los.identity.IdentityRepository;
import com.loanfac.los.identity.UserAdminService;
import com.loanfac.los.security.AuthenticatedPrincipal;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.validation.Valid;
import jakarta.validation.constraints.Email;
import jakarta.validation.constraints.NotBlank;
import jakarta.validation.constraints.Size;
import java.util.List;
import java.util.Map;
import org.springframework.http.HttpStatus;
import org.springframework.http.ResponseEntity;
import org.springframework.security.access.prepost.PreAuthorize;
import org.springframework.security.core.annotation.AuthenticationPrincipal;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PatchMapping;
import org.springframework.web.bind.annotation.PathVariable;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestBody;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RestController;

/**
 * Privileged IAM User Administration and Password Reset REST API (M3.0-03).
 * Enforces server-side RBAC via Spring Security @PreAuthorize and never exposes password hashes or TOTP secrets.
 */
@RestController
@RequestMapping("/api")
public class UserAdminController {

    public record CreateUserRequest(
        @NotBlank @Size(min = 3, max = 64) String userId,
        @NotBlank @Size(min = 2, max = 120) String name,
        @NotBlank @Email String email,
        @NotBlank String role,
        @NotBlank String branch,
        @NotBlank String region,
        @NotBlank @Size(min = 10, max = 128) String password
    ) {}

    public record UpdateUserRequest(
        String status,
        String role
    ) {}

    public record CompletePasswordResetRequest(
        @NotBlank String token,
        @NotBlank @Size(min = 10, max = 128) String newPassword
    ) {}

    private final UserAdminService userAdminService;

    public UserAdminController(UserAdminService userAdminService) {
        this.userAdminService = userAdminService;
    }

    @GetMapping("/iam/users")
    @PreAuthorize("hasAnyRole('SYSTEM_ADMIN', 'AUDITOR')")
    public Map<String, Object> listUsers() {
        List<Map<String, Object>> sanitized = userAdminService.listUsers().stream()
            .map(UserAdminController::toSafeUserMap)
            .toList();
        return Map.of("users", sanitized);
    }

    @PostMapping("/iam/users")
    @PreAuthorize("hasRole('SYSTEM_ADMIN')")
    public ResponseEntity<Map<String, Object>> createUser(
        @AuthenticationPrincipal AuthenticatedPrincipal actor,
        @Valid @RequestBody CreateUserRequest body,
        HttpServletRequest request
    ) {
        var created = userAdminService.createUser(
            actor,
            body.userId(),
            body.name(),
            body.email(),
            body.role(),
            body.branch(),
            body.region(),
            body.password(),
            request.getRemoteAddr()
        );
        return ResponseEntity.status(HttpStatus.CREATED).body(Map.of("user", toSafeUserMap(created)));
    }

    @PatchMapping("/iam/users/{userId}")
    @PreAuthorize("hasRole('SYSTEM_ADMIN')")
    public Map<String, Object> updateUser(
        @AuthenticationPrincipal AuthenticatedPrincipal actor,
        @PathVariable String userId,
        @RequestBody UpdateUserRequest body,
        HttpServletRequest request
    ) {
        var updated = userAdminService.updateUserStatusOrRole(
            actor,
            userId,
            body.status(),
            body.role(),
            request.getRemoteAddr()
        );
        return Map.of("user", toSafeUserMap(updated));
    }

    @PostMapping("/iam/users/{userId}/password-reset")
    @PreAuthorize("hasRole('SYSTEM_ADMIN')")
    public ResponseEntity<Map<String, Object>> initiateReset(
        @AuthenticationPrincipal AuthenticatedPrincipal actor,
        @PathVariable String userId,
        HttpServletRequest request
    ) {
        var res = userAdminService.initiatePasswordReset(actor, userId, 30, request.getRemoteAddr());
        return ResponseEntity.status(HttpStatus.CREATED).body(Map.of(
            "resetId", res.resetId(),
            "deliveryMode", res.deliveryMode(),
            "devOnlyToken", res.devOnlyToken(),
            "expiresAt", res.expiresAt().toString()
        ));
    }

    @PostMapping("/auth/complete-password-reset")
    public Map<String, Object> completeReset(
        @Valid @RequestBody CompletePasswordResetRequest body,
        HttpServletRequest request
    ) {
        userAdminService.completePasswordReset(body.token(), body.newPassword(), request.getRemoteAddr());
        return Map.of("ok", true);
    }

    private static Map<String, Object> toSafeUserMap(IdentityRepository.UserRecord user) {
        return Map.of(
            "id", user.id(),
            "name", user.name(),
            "email", user.email(),
            "role", user.role(),
            "branch", user.branch(),
            "region", user.region(),
            "status", user.status(),
            "mfaEnrolled", user.mfaEnrolled(),
            "mustChangePassword", user.mustChangePassword()
        );
    }
}
