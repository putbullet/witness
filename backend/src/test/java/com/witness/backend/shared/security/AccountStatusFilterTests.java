package com.witness.backend.shared.security;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.never;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.when;

import com.witness.backend.identity.AuthenticatedUser;
import com.witness.backend.identity.AuthenticatedUserResolver;
import jakarta.servlet.FilterChain;
import java.time.Instant;
import java.util.List;
import java.util.Optional;
import java.util.UUID;
import org.junit.jupiter.api.Test;
import org.springframework.mock.web.MockHttpServletRequest;
import org.springframework.mock.web.MockHttpServletResponse;
import org.springframework.mock.web.MockHttpSession;
import org.springframework.security.authentication.UsernamePasswordAuthenticationToken;
import org.springframework.security.core.context.SecurityContextHolder;

class AccountStatusFilterTests {
    @Test
    void reactivationDoesNotReviveAnOlderAuthenticatedSession() throws Exception {
        UUID id = UUID.randomUUID();
        Instant oldVersion = Instant.parse("2026-01-01T00:00:00Z");
        AuthenticatedUser oldPrincipal = new AuthenticatedUser(id, "user@example.test", "", true,
                List.of(), oldVersion);
        AuthenticatedUser current = new AuthenticatedUser(id, "user@example.test", "", true,
                List.of(), oldVersion.plusSeconds(1));
        AuthenticatedUserResolver resolver = mock(AuthenticatedUserResolver.class);
        when(resolver.resolve("user@example.test")).thenReturn(Optional.of(current));
        AccountStatusFilter filter = new AccountStatusFilter(resolver);
        MockHttpServletRequest request = new MockHttpServletRequest();
        MockHttpSession session = new MockHttpSession();
        request.setSession(session);
        MockHttpServletResponse response = new MockHttpServletResponse();
        FilterChain chain = mock(FilterChain.class);
        SecurityContextHolder.getContext().setAuthentication(
                new UsernamePasswordAuthenticationToken(oldPrincipal, null, List.of()));
        try {
            filter.doFilter(request, response, chain);
            assertEquals(401, response.getStatus());
            assertTrue(session.isInvalid());
            verify(chain, never()).doFilter(request, response);
        } finally {
            SecurityContextHolder.clearContext();
        }
    }
}
