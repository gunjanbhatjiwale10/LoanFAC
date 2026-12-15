package com.loanfac.los;

import static org.mockito.Mockito.when;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.get;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.post;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.jsonPath;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.status;

import com.loanfac.los.config.GlobalExceptionHandler;
import com.loanfac.los.config.SecurityProperties;
import com.loanfac.los.identity.BootstrapAndAuthService;
import com.loanfac.los.identity.IdentityRepository;
import com.loanfac.los.security.CryptoService;
import com.loanfac.los.security.SecurityConfig;
import com.loanfac.los.security.SessionAuthenticationFilter;
import com.loanfac.los.web.AuthController;
import com.loanfac.los.web.HealthController;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.autoconfigure.web.servlet.WebMvcTest;
import org.springframework.context.annotation.Import;
import org.springframework.http.MediaType;
import org.springframework.test.context.bean.override.mockito.MockitoBean;
import org.springframework.test.web.servlet.MockMvc;

@WebMvcTest(controllers = { HealthController.class, AuthController.class })
@Import({ SecurityConfig.class, SessionAuthenticationFilter.class, GlobalExceptionHandler.class, SecurityProperties.class })
class HealthAndAuthControllerTest {

    @Autowired
    private MockMvc mockMvc;

    @MockitoBean
    private IdentityRepository identityRepository;

    @MockitoBean
    private BootstrapAndAuthService bootstrapAndAuthService;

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
}
