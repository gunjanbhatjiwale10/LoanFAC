package com.loanfac.los.config;

import jakarta.annotation.PostConstruct;
import java.net.URI;
import java.util.Locale;
import java.util.Set;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.stereotype.Component;

/**
 * Enforces strict TLS certificate-chain and hostname verification (sslmode=verify-full)
 * for all non-loopback PostgreSQL JDBC URLs before the backend accepts traffic.
 * Loopback hosts (localhost, 127.0.0.1, ::1) are permitted for zero-cost local development.
 */
@Component
public class PostgresTlsStartupValidator {

    private static final Set<String> LOOPBACK_HOSTS = Set.of("localhost", "127.0.0.1", "::1", "[::1]");

    private final String datasourceUrl;

    public PostgresTlsStartupValidator(@Value("${spring.datasource.url:}") String datasourceUrl) {
        this.datasourceUrl = datasourceUrl == null ? "" : datasourceUrl.trim();
    }

    @PostConstruct
    public void validateOnStartup() {
        if (!datasourceUrl.isBlank()) {
            validateJdbcUrl(datasourceUrl);
        }
    }

    public static void validateJdbcUrl(String jdbcUrl) {
        if (jdbcUrl == null || !jdbcUrl.startsWith("jdbc:postgresql://")) {
            throw new IllegalStateException(
                "Unsupported datasource URL. LoanFAC Java backend requires a PostgreSQL JDBC URL."
            );
        }

        String stripped = jdbcUrl.substring("jdbc:".length());
        URI uri;
        try {
            uri = URI.create(stripped);
        } catch (IllegalArgumentException ex) {
            throw new IllegalStateException("Malformed PostgreSQL JDBC URL.", ex);
        }

        String host = uri.getHost();
        if (host == null || host.isBlank()) {
            throw new IllegalStateException("PostgreSQL JDBC URL must include a valid host.");
        }

        String normalizedHost = host.toLowerCase(Locale.ROOT);
        boolean isLoopback = LOOPBACK_HOSTS.contains(normalizedHost);
        String query = uri.getRawQuery() == null ? "" : uri.getRawQuery();
        String sslMode = extractQueryParam(query, "sslmode");
        String sslFactory = extractQueryParam(query, "sslfactory");

        if (sslFactory != null && sslFactory.toLowerCase(Locale.ROOT).contains("nonvalidating")) {
            throw new IllegalStateException(
                "Insecure PostgreSQL sslfactory (" + sslFactory + ") is prohibited. Certificate validation must remain enabled."
            );
        }

        if (!isLoopback) {
            if (sslMode == null || !"verify-full".equalsIgnoreCase(sslMode)) {
                throw new IllegalStateException(
                    "Remote PostgreSQL host '" + host + "' requires sslmode=verify-full for certificate-chain and hostname validation."
                );
            }
        }
    }

    private static String extractQueryParam(String query, String targetKey) {
        if (query == null || query.isBlank()) {
            return null;
        }
        String[] pairs = query.split("&");
        for (String pair : pairs) {
            int idx = pair.indexOf('=');
            if (idx <= 0) {
                continue;
            }
            String key = pair.substring(0, idx).trim();
            if (key.equalsIgnoreCase(targetKey)) {
                return pair.substring(idx + 1).trim();
            }
        }
        return null;
    }
}
