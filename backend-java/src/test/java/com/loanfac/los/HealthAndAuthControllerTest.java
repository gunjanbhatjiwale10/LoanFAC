package com.loanfac.los;

import static org.mockito.Mockito.when;
import static org.springframework.security.test.web.servlet.request.SecurityMockMvcRequestPostProcessors.authentication;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.get;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.patch;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.post;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.jsonPath;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.status;

import com.loanfac.los.config.GlobalExceptionHandler;
import com.loanfac.los.config.SecurityProperties;
import com.loanfac.los.identity.BootstrapAndAuthService;
import com.loanfac.los.identity.IdentityRepository;
import com.loanfac.los.identity.UserAdminService;
import com.loanfac.los.security.AuthenticatedPrincipal;
import com.loanfac.los.security.CryptoService;
import com.loanfac.los.security.SecurityConfig;
import com.loanfac.los.security.SessionAuthenticationFilter;
import com.loanfac.los.web.AuthController;
import com.loanfac.los.web.HealthController;
import com.loanfac.los.web.UserAdminController;
import java.time.Instant;
import java.time.temporal.ChronoUnit;
import java.util.List;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.autoconfigure.web.servlet.WebMvcTest;
import org.springframework.context.annotation.Import;
import org.springframework.http.MediaType;
import org.springframework.security.authentication.UsernamePasswordAuthenticationToken;
import org.springframework.security.core.authority.SimpleGrantedAuthority;
import org.springframework.test.context.bean.override.mockito.MockitoBean;
import org.springframework.test.web.servlet.MockMvc;

@WebMvcTest(controllers = { HealthController.class, AuthController.class, UserAdminController.class })
@Import({ SecurityConfig.class, SessionAuthenticationFilter.class, GlobalExceptionHandler.class, SecurityProperties.class })
class HealthAndAuthControllerTest {

    @Autowired
    private MockMvc mockMvc;

    @MockitoBean
    private IdentityRepository identityRepository;

    @MockitoBean
    private BootstrapAndAuthService bootstrapAndAuthService;

    @MockitoBean
    private UserAdminService userAdminService;

    @MockitoBean
    private CryptoService cryptoService;

    @Test
    void healthAndAuthConfigArePublicAndProtectedMeDeniesUnauthenticatedRequests() throws Exception {
        when(bootstrapAndAuthService.isBootstrapped()).thenReturn(false);

        mockMvc.perform(get("/api/health"))
            .andExpect(status().isOk())
            .andExpect(jsonPath("$.status").value("UP"))
            .andExpect(jsonPath("$.dbEngine").value("postgres"));

        mockMvc.perform(get("/api/auth/config"))
            .andExpect(status().isOk())
            .andExpect(jsonPath("$.bootstrapped").value(false))
            .andExpect(jsonPath("$.bootstrapSecretRequired").value(true));

        mockMvc.perform(get("/api/auth/me"))
            .andExpect(status().isUnauthorized());

        mockMvc.perform(get("/api/iam/users"))
            .andExpect(status().isUnauthorized());
    }

    @Test
    void readinessReturns200WhenDbUpAnd503WhenDbDownWhileLivenessRemainsUp() throws Exception {
        when(identityRepository.pingDatabase()).thenReturn(true);
        mockMvc.perform(get("/api/ready"))
            .andExpect(status().isOk())
            .andExpect(jsonPath("$.status").value("READY"))
            .andExpect(jsonPath("$.database").value("POSTGRESQL_CONNECTED"));

        when(identityRepository.pingDatabase()).thenThrow(new RuntimeException("Connection refused"));
        mockMvc.perform(get("/api/ready"))
            .andExpect(status().isServiceUnavailable())
            .andExpect(jsonPath("$.status").value("DOWN"))
            .andExpect(jsonPath("$.database").value("ERROR"));

        // Liveness probe must still respond 200 UP even when downstream DB is unreachable
        mockMvc.perform(get("/api/health"))
            .andExpect(status().isOk())
            .andExpect(jsonPath("$.status").value("UP"));
    }

    @Test
    void validationErrorsReturnStructuredRfc7807ProblemDetail() throws Exception {
        mockMvc.perform(post("/api/auth/login")
                .contentType(MediaType.APPLICATION_JSON)
                .content("{\"identifier\":\"\",\"password\":\"\"}"))
            .andExpect(status().isBadRequest())
            .andExpect(jsonPath("$.title").value("Validation Error"))
            .andExpect(jsonPath("$.fieldErrors.identifier").exists())
            .andExpect(jsonPath("$.fieldErrors.password").exists());
    }

    @Test
    void nonAdminRolesReceive403ForbiddenOnPrivilegedIamEndpoints() throws Exception {
        AuthenticatedPrincipal salesPrincipal = new AuthenticatedPrincipal(
            "USR-SALES-01",
            "Synthetic Sales Exec",
            "sales@loanfac.local",
            "SALES_EXECUTIVE",
            "Mumbai",
            "West",
            true,
            "hash",
            Instant.now().plus(1, ChronoUnit.HOURS)
        );
        var salesAuth = new UsernamePasswordAuthenticationToken(
            salesPrincipal,
            null,
            List.of(new SimpleGrantedAuthority("ROLE_SALES_EXECUTIVE"))
        );

        mockMvc.perform(get("/api/iam/users").with(authentication(salesAuth)))
            .andExpect(status().isForbidden());

        mockMvc.perform(patch("/api/iam/users/ADM-01")
                .with(authentication(salesAuth))
                .contentType(MediaType.APPLICATION_JSON)
                .content("{\"status\":\"INACTIVE\"}"))
            .andExpect(status().isForbidden());

        AuthenticatedPrincipal auditorPrincipal = new AuthenticatedPrincipal(
            "USR-AUD-01",
            "Synthetic Auditor",
            "auditor@loanfac.local",
            "AUDITOR",
            "Head Office",
            "All",
            true,
            "hash",
            Instant.now().plus(1, ChronoUnit.HOURS)
        );
        var auditorAuth = new UsernamePasswordAuthenticationToken(
            auditorPrincipal,
            null,
            List.of(new SimpleGrantedAuthority("ROLE_AUDITOR"))
        );

        // Auditor has read-only access to /api/iam/users but is denied mutation via @PreAuthorize
        when(userAdminService.listUsers()).thenReturn(List.of());
        mockMvc.perform(get("/api/iam/users").with(authentication(auditorAuth)))
            .andExpect(status().isOk());

        mockMvc.perform(patch("/api/iam/users/ADM-01")
                .with(authentication(auditorAuth))
                .contentType(MediaType.APPLICATION_JSON)
                .content("{\"status\":\"INACTIVE\"}"))
            .andExpect(status().isForbidden());
    }
}
