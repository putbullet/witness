
package com.witness.backend.shared.security;

import com.witness.backend.identity.AuthenticatedUser;
import com.witness.backend.identity.AuthenticatedUserResolver;
import jakarta.servlet.FilterChain;
import jakarta.servlet.ServletException;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;
import java.io.IOException;
import org.springframework.context.annotation.Profile;
import org.springframework.security.core.Authentication;
import org.springframework.security.core.context.SecurityContextHolder;
import org.springframework.security.core.userdetails.UserDetails;
import org.springframework.stereotype.Component;
import org.springframework.web.filter.OncePerRequestFilter;

/**
 * Rejects disabled accounts and sessions from an earlier account revision.
 */
@Component
@Profile("!init")
public class AccountStatusFilter extends OncePerRequestFilter {

    private final AuthenticatedUserResolver resolver;

    public AccountStatusFilter(AuthenticatedUserResolver resolver) {
        this.resolver = resolver;
    }

    @Override
    protected void doFilterInternal(
            HttpServletRequest request,
            HttpServletResponse response,
            FilterChain filterChain) throws ServletException, IOException {

        Authentication authentication =
                SecurityContextHolder.getContext().getAuthentication();

        if (authentication != null && authentication.isAuthenticated()
                && authentication.getPrincipal() instanceof UserDetails principal) {
            if (!(principal instanceof AuthenticatedUser user)
                    || user.getAccountUpdatedAt() == null
                    || resolver.resolve(user.getUsername())
                            .filter(current -> current.getId().equals(user.getId()))
                            .filter(current -> current.getAccountUpdatedAt().equals(user.getAccountUpdatedAt()))
                            .isEmpty()) {
                reject(request, response);
                return;
            }
        }

        filterChain.doFilter(request, response);
    }

    private void reject(HttpServletRequest request, HttpServletResponse response) throws IOException {
        SecurityContextHolder.clearContext();
        var session = request.getSession(false);
        if (session != null) {
            session.invalidate();
        }
        response.setStatus(HttpServletResponse.SC_UNAUTHORIZED);
        CaptureSecurityErrorWriter.writeIfCaptureRequest(
                request, response, "AUTHENTICATION_REQUIRED", "Authentication is required.");
        CaptureSecurityErrorWriter.writeIfAnalysisRequest(
                request, response, "AUTHENTICATION_REQUIRED", "Authentication is required.");
    }
}
