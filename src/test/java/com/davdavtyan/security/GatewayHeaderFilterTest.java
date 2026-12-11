package com.davdavtyan.security;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertSame;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.util.List;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.Test;
import org.springframework.mock.web.MockFilterChain;
import org.springframework.mock.web.MockHttpServletRequest;
import org.springframework.mock.web.MockHttpServletResponse;
import org.springframework.security.authentication.UsernamePasswordAuthenticationToken;
import org.springframework.security.core.Authentication;
import org.springframework.security.core.context.SecurityContextHolder;

class GatewayHeaderFilterTest {

    private final GatewayHeaderFilter filter = new GatewayHeaderFilter();
    private final MockHttpServletRequest request = new MockHttpServletRequest();
    private final MockHttpServletResponse response = new MockHttpServletResponse();
    private final MockFilterChain chain = new MockFilterChain();

    @AfterEach
    void clearContext() {
        SecurityContextHolder.clearContext();
    }

    private Authentication run() throws Exception {
        filter.doFilter(request, response, chain);
        return SecurityContextHolder.getContext().getAuthentication();
    }

    private List<String> authorities(Authentication authentication) {
        return authentication.getAuthorities().stream()
                .map(authority -> authority.getAuthority())
                .toList();
    }

    @Test
    void authenticatesUserFromGatewayHeaders() throws Exception {
        request.addHeader("X-User-Email", "anna@example.com");
        request.addHeader("X-User-Roles", "ADMIN");

        Authentication authentication = run();

        assertNotNull(authentication);
        assertTrue(authentication.isAuthenticated());
        assertEquals("anna@example.com", authentication.getPrincipal());
        assertNull(authentication.getCredentials());
        assertEquals(List.of("ROLE_ADMIN"), authorities(authentication));
    }

    @Test
    void splitsSeveralRolesByComma() throws Exception {
        request.addHeader("X-User-Email", "anna@example.com");
        request.addHeader("X-User-Roles", "ADMIN,MENTOR");

        assertEquals(List.of("ROLE_ADMIN", "ROLE_MENTOR"), authorities(run()));
    }

    @Test
    void trimsSpacesAndSkipsEmptyRoles() throws Exception {
        request.addHeader("X-User-Email", "anna@example.com");
        request.addHeader("X-User-Roles", " ADMIN , ,MENTOR,");

        assertEquals(List.of("ROLE_ADMIN", "ROLE_MENTOR"), authorities(run()));
    }

    @Test
    void doesNotAddRolePrefixTwice() throws Exception {
        request.addHeader("X-User-Email", "anna@example.com");
        request.addHeader("X-User-Roles", "ROLE_STUDENT,MENTOR");

        assertEquals(List.of("ROLE_STUDENT", "ROLE_MENTOR"), authorities(run()));
    }

    @Test
    void emptyRolesDoNotAuthenticate() throws Exception {
        request.addHeader("X-User-Email", "anna@example.com");
        request.addHeader("X-User-Roles", "");

        assertNull(run());
    }

    @Test
    void rolesMadeOnlyOfSeparatorsDoNotAuthenticate() throws Exception {
        request.addHeader("X-User-Email", "anna@example.com");
        request.addHeader("X-User-Roles", " , ,");

        assertNull(run());
    }

    @Test
    void blankEmailDoesNotAuthenticate() throws Exception {
        request.addHeader("X-User-Email", "  ");
        request.addHeader("X-User-Roles", "ADMIN");

        assertNull(run());
    }

    @Test
    void withoutEmailNobodyIsAuthenticated() throws Exception {
        request.addHeader("X-User-Roles", "ADMIN");

        assertNull(run());
    }

    @Test
    void withoutRolesNobodyIsAuthenticated() throws Exception {
        request.addHeader("X-User-Email", "anna@example.com");

        assertNull(run());
    }

    @Test
    void withoutAnyHeadersNobodyIsAuthenticated() throws Exception {
        assertNull(run());
    }

    @Test
    void keepsAnExistingAuthentication() throws Exception {
        Authentication existing = UsernamePasswordAuthenticationToken.authenticated("boris@example.com", null, List.of());
        SecurityContextHolder.getContext().setAuthentication(existing);
        request.addHeader("X-User-Email", "anna@example.com");
        request.addHeader("X-User-Roles", "ADMIN");

        assertSame(existing, run());
    }

    @Test
    void alwaysPassesTheRequestOn() throws Exception {
        run();
        assertSame(request, chain.getRequest());

        MockFilterChain chainWithHeaders = new MockFilterChain();
        MockHttpServletRequest withHeaders = new MockHttpServletRequest();
        withHeaders.addHeader("X-User-Email", "anna@example.com");
        withHeaders.addHeader("X-User-Roles", "ADMIN");
        filter.doFilter(withHeaders, response, chainWithHeaders);
        assertSame(withHeaders, chainWithHeaders.getRequest());
    }
}
