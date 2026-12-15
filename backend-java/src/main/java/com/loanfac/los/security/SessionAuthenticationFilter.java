package com.loanfac.los.security;

import com.loanfac.los.identity.IdentityRepository;
import jakarta.servlet.FilterChain;
import jakarta.servlet.ServletException;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;
import java.io.IOException;
import java.time.Instant;
import java.util.List;
import org.springframework.http.HttpHeaders;
import org.springframework.security.authentication.UsernamePasswordAuthenticationToken;
import org.springframework.security.core.authority.SimpleGrantedAuthority;
import org.springframework.security.core.context.SecurityContextHolder;
import org.springframework.stereotype.Component;
import org.springframework.web.filter.OncePerRequestFilter;

/**
 * Validates opaque Bearer session tokens against SHA-256 hashes stored in PostgreSQL sessions.
 */
@Component
public class SessionAuthenticationFilter extends OncePerRequestFilter {

    private final IdentityRepository identityRepository;
    private final CryptoService cryptoService;

    public SessionAuthenticationFilter(IdentityRepository identityRepository, CryptoService cryptoService) {
        this.identityRepository = identityRepository;
        this.cryptoService = cryptoService;
    }

    @Override
    protected void doFilterInternal(
        HttpServletRequest request,
        HttpServletResponse response,
        FilterChain filterChain
    ) throws ServletException, IOException {
        String header = request.getHeader(HttpHeaders.AUTHORIZATION);
        if (header != null && header.startsWith("Bearer ")) {
            String rawToken = header.substring(7).trim();
            if (!rawToken.isEmpty()) {
                String tokenHash = cryptoService.sha256Hex(rawToken);
                identityRepository.findActiveSessionPrincipal(tokenHash, Instant.now()).ifPresent(principal -> {
                    var authorities = List.of(new SimpleGrantedAuthority("ROLE_" + principal.role()));
                    var auth = new UsernamePasswordAuthenticationToken(principal, null, authorities);
                    SecurityContextHolder.getContext().setAuthentication(auth);
                });
            }
        }
        filterChain.doFilter(request, response);
    }
}
