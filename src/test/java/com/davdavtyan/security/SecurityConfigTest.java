package com.davdavtyan.security;

import static org.junit.jupiter.api.Assertions.assertNull;
import static org.springframework.security.test.web.servlet.setup.SecurityMockMvcConfigurers.springSecurity;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.get;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.post;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.content;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.status;

import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;
import org.springframework.security.access.prepost.PreAuthorize;
import org.springframework.test.context.junit.jupiter.web.SpringJUnitWebConfig;
import org.springframework.test.web.servlet.MockMvc;
import org.springframework.test.web.servlet.setup.MockMvcBuilders;
import org.springframework.web.context.WebApplicationContext;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RestController;
import org.springframework.web.servlet.config.annotation.EnableWebMvc;

// Проверяет настоящую цепочку фильтров из SecurityConfig вместе с GatewayHeaderFilter
@SpringJUnitWebConfig(classes = {SecurityConfig.class, GatewayHeaderFilter.class, SecurityConfigTest.WebConfig.class})
class SecurityConfigTest {

    @Configuration
    @EnableWebMvc
    static class WebConfig {
        @Bean
        ProbeController probeController() {
            return new ProbeController();
        }
    }

    @RestController
    public static class ProbeController {

        @GetMapping("/api/v1/auth/login")
        public String open() {
            return "open";
        }

        @GetMapping("/api/v1/secure")
        public String secure() {
            return "secure";
        }

        @PostMapping("/api/v1/secure")
        public String changeSomething() {
            return "changed";
        }

        @GetMapping("/api/v1/admin")
        @PreAuthorize("hasRole('ADMIN')")
        public String adminOnly() {
            return "admin";
        }
    }

    @Autowired
    private WebApplicationContext context;

    private MockMvc mvc;

    @BeforeEach
    void setUp() {
        mvc = MockMvcBuilders.webAppContextSetup(context).apply(springSecurity()).build();
    }

    @Test
    void authEndpointsAreOpenWithoutHeaders() throws Exception {
        mvc.perform(get("/api/v1/auth/login"))
                .andExpect(status().isOk())
                .andExpect(content().string("open"));
    }

    @Test
    void otherEndpointsAreClosedWithoutHeaders() throws Exception {
        mvc.perform(get("/api/v1/secure"))
                .andExpect(status().isForbidden());
    }

    @Test
    void gatewayHeadersOpenOtherEndpoints() throws Exception {
        mvc.perform(get("/api/v1/secure")
                        .header("X-User-Email", "anna@example.com")
                        .header("X-User-Roles", "STUDENT"))
                .andExpect(status().isOk())
                .andExpect(content().string("secure"));
    }

    @Test
    void emptyRolesAreRejectedEvenOnEndpointsWithoutRoleChecks() throws Exception {
        mvc.perform(get("/api/v1/secure")
                        .header("X-User-Email", "anna@example.com")
                        .header("X-User-Roles", ""))
                .andExpect(status().isForbidden());
    }

    @Test
    void methodSecurityLetsInTheRequiredRole() throws Exception {
        mvc.perform(get("/api/v1/admin")
                        .header("X-User-Email", "anna@example.com")
                        .header("X-User-Roles", "ADMIN"))
                .andExpect(status().isOk())
                .andExpect(content().string("admin"));
    }

    @Test
    void methodSecurityRejectsAnotherRole() throws Exception {
        mvc.perform(get("/api/v1/admin")
                        .header("X-User-Email", "anna@example.com")
                        .header("X-User-Roles", "STUDENT"))
                .andExpect(status().isForbidden());
    }

    @Test
    void postNeedsNoCsrfToken() throws Exception {
        mvc.perform(post("/api/v1/secure")
                        .header("X-User-Email", "anna@example.com")
                        .header("X-User-Roles", "STUDENT"))
                .andExpect(status().isOk())
                .andExpect(content().string("changed"));
    }

    @Test
    void noSessionIsCreated() throws Exception {
        var result = mvc.perform(get("/api/v1/secure")
                        .header("X-User-Email", "anna@example.com")
                        .header("X-User-Roles", "STUDENT"))
                .andExpect(status().isOk())
                .andReturn();

        assertNull(result.getRequest().getSession(false));
    }
}
