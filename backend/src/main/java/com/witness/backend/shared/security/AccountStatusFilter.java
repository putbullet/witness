
package com.witness.backend.shared.security;

import com.witness.backend.identity.AccountStatusChecker;
import com.witness.backend.identity.AuthenticatedUser;
import com.witness.backend.identity.AuthenticatedUserResolver;
import jakarta.servlet.FilterChain;
import jakarta.servlet.ServletException;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;
import java.io.IOException;
import org.springframework.context.annotation.Profile;
import org.springframework.security.authentication.UsernamePasswordAuthenticationToken;
import org.springframework.security.core.Authentication;
import org.springframework.security.core.context.SecurityContextHolder;
import org.springframework.security.core.userdetails.UserDetails;
import org.springframework.stereotype.Component;
import org.springframework.web.filter.OncePerRequestFilter;

/**
 * Rejects requests from accounts that have been deactivated.
 */
@Component
@Profile("!init")
public class AccountStatusFilter extends OncePerRequestFilter {

    private final AccountStatusChecker accountStatusChecker;
    private final AuthenticatedUserResolver resolver;

    public AccountStatusFilter(AccountStatusChecker accountStatusChecker, AuthenticatedUserResolver resolver) {
        this.accountStatusChecker = accountStatusChecker;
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
                && authentication.getPrincipal() instanceof UserDetails
                && !(authentication.getPrincipal() instanceof AuthenticatedUser)) {
            AuthenticatedUser resolved = resolver.resolve(authentication.getName()).orElse(null);
            if (resolved != null) {
                var updated = new UsernamePasswordAuthenticationToken(resolved, null, resolved.getAuthorities());
                updated.setDetails(authentication.getDetails());
                SecurityContextHolder.getContext().setAuthentication(updated);
            }
            if (resolved == null) {
                reject(request, response);
                return;
            }
        } else if (authentication != null
                && authentication.isAuthenticated()
                && authentication.getPrincipal() instanceof AuthenticatedUser user
                && !accountStatusChecker.isActive(user.getId())) {
            reject(request, response);
            return;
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
