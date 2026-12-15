package com.loanfac.los.web;

import com.loanfac.los.config.SecurityProperties;
import com.loanfac.los.identity.BootstrapAndAuthService;
import com.loanfac.los.security.AuthenticatedPrincipal;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.validation.Valid;
import jakarta.validation.constraints.Email;
import jakarta.validation.constraints.NotBlank;
import jakarta.validation.constraints.Size;
import java.util.Map;
import org.springframework.http.HttpStatus;
import org.springframework.http.ResponseEntity;
import org.springframework.security.core.annotation.AuthenticationPrincipal;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestBody;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RestController;

/**
 * Identity, Bootstrap, and Session Auth API contract for LoanFAC LOS Java/Spring Boot foundation.
 */
@RestController
@RequestMapping("/api")
public class AuthController {

    public record BootstrapRequest(
        @NotBlank String bootstrapSecret,
        @NotBlank @Size(min = 3, max = 64) String userId,
        @NotBlank @Size(min = 2, max = 120) String name,
        @NotBlank @Email String email,
        @NotBlank @Size(min = 10, max = 128) String password,
        @NotBlank String branch,
        @NotBlank String region
    ) {}

    public record LoginRequest(
        @NotBlank String identifier,
        @NotBlank String password,
        String totpCode
    ) {}

    private final BootstrapAndAuthService authService;
    private final SecurityProperties securityProperties;

    public AuthController(BootstrapAndAuthService authService, SecurityProperties securityProperties) {
        this.authService = authService;
        this.securityProperties = securityProperties;
    }

    @GetMapping("/auth/config")
    public Map<String, Object> authConfig() {
        return Map.of(
            "bootstrapped", authService.isBootstrapped(),
            "bootstrapSecretRequired", true,
            "bootstrapSecretConfigured", securityProperties.isBootstrapSecretValid(),
            "totpEncryptionKeyConfigured", securityProperties.isTotpEncryptionKeyConfigured(),
            "releaseBuild", securityProperties.isReleaseBuild(),
            "dbEngine", "postgres"
        );
    }

    @PostMapping("/iam/bootstrap")
    public ResponseEntity<Map<String, Object>> bootstrap(
        @Valid @RequestBody BootstrapRequest body,
        HttpServletRequest request
    ) {
        var result = authService.bootstrapFirstAdmin(
            body.bootstrapSecret(),
            body.userId(),
            body.name(),
            body.email(),
            body.password(),
            body.branch(),
            body.region(),
            request.getRemoteAddr()
        );
        return ResponseEntity.status(HttpStatus.CREATED).body(Map.of(
            "token", result.token(),
            "user", Map.of(
                "id", result.userId(),
                "email", result.email(),
                "role", result.role()
            ),
            "sessionExpiresAt", result.expiresAt().toString()
        ));
    }

    @PostMapping("/auth/login")
    public Map<String, Object> login(@Valid @RequestBody LoginRequest body, HttpServletRequest request) {
        var result = authService.login(body.identifier(), body.password(), body.totpCode(), request.getRemoteAddr());
        return Map.of(
            "token", result.token(),
            "user", Map.of(
                "id", result.userId(),
                "name", result.name(),
                "email", result.email(),
                "role", result.role()
            ),
            "sessionExpiresAt", result.expiresAt().toString()
        );
    }

    @GetMapping("/auth/me")
    public Map<String, Object> me(@AuthenticationPrincipal AuthenticatedPrincipal principal) {
        return Map.of(
            "user", Map.of(
                "id", principal.userId(),
                "name", principal.name(),
                "email", principal.email(),
                "role", principal.role(),
                "branch", principal.branch(),
                "region", principal.region()
            ),
            "mfaVerified", principal.mfaVerified(),
            "sessionExpiresAt", principal.sessionExpiresAt().toString()
        );
    }

    @PostMapping("/auth/logout")
    public Map<String, Object> logout(
        @AuthenticationPrincipal AuthenticatedPrincipal principal,
        HttpServletRequest request
    ) {
        authService.logout(
            principal.sessionTokenHash(),
            principal.userId(),
            principal.name(),
            principal.role(),
            principal.email(),
            request.getRemoteAddr()
        );
        return Map.of("ok", true);
    }
}
