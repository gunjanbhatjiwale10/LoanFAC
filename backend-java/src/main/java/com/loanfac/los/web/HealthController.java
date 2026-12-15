package com.loanfac.los.web;

import com.loanfac.los.identity.IdentityRepository;
import java.time.Instant;
import java.util.Map;
import org.springframework.http.HttpStatus;
import org.springframework.http.ResponseEntity;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RestController;

/**
 * Health and PostgreSQL readiness probes for LoanFAC LOS Java/Spring Boot backend foundation.
 */
@RestController
@RequestMapping("/api")
public class HealthController {

    private final IdentityRepository identityRepository;

    public HealthController(IdentityRepository identityRepository) {
        this.identityRepository = identityRepository;
    }

    @GetMapping("/health")
    public Map<String, Object> health() {
        return Map.of(
            "status", "UP",
            "service", "loanfac-los-java-foundation",
            "dbEngine", "postgres",
            "timestamp", Instant.now().toString()
        );
    }

    @GetMapping("/ready")
    public ResponseEntity<Map<String, Object>> ready() {
        try {
            boolean dbUp = identityRepository.pingDatabase();
            if (!dbUp) {
                return ResponseEntity.status(HttpStatus.SERVICE_UNAVAILABLE)
                    .body(Map.of("status", "DOWN", "database", "UNREACHABLE"));
            }
            return ResponseEntity.ok(Map.of(
                "status", "READY",
                "database", "POSTGRESQL_CONNECTED",
                "timestamp", Instant.now().toString()
            ));
        } catch (Exception ex) {
            return ResponseEntity.status(HttpStatus.SERVICE_UNAVAILABLE)
                .body(Map.of("status", "DOWN", "database", "ERROR"));
        }
    }
}
