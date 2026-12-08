
package com.witness.backend.shared.security;

import com.witness.backend.identity.AccountStatusChecker;
import com.witness.backend.identity.AuthenticatedUser;
import jakarta.servlet.FilterChain;
import jakarta.servlet.ServletException;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;
import java.io.IOException;
import org.springframework.context.annotation.Profile;
import org.springframework.security.core.Authentication;
import org.springframework.security.core.context.SecurityContextHolder;
import org.springframework.stereotype.Component;
import org.springframework.web.filter.OncePerRequestFilter;

/**
 * Rejects requests from accounts that have been deactivated.
 */
@Component
@Profile("!init")
public class AccountStatusFilter extends OncePerRequestFilter {

    private final AccountStatusChecker accountStatusChecker;

    public AccountStatusFilter(AccountStatusChecker accountStatusChecker) {
        this.accountStatusChecker = accountStatusChecker;
    }

    @Override
    protected void doFilterInternal(
            HttpServletRequest request,
            HttpServletResponse response,
            FilterChain filterChain) throws ServletException, IOException {

        Authentication authentication =
                SecurityContextHolder.getContext().getAuthentication();

        if (authentication != null
                && authentication.isAuthenticated()
                && authentication.getPrincipal() instanceof AuthenticatedUser user
                && !accountStatusChecker.isActive(user.getId())) {

            SecurityContextHolder.clearContext();

            var session = request.getSession(false);
            if (session != null) {
                session.invalidate();
            }

            response.setStatus(HttpServletResponse.SC_UNAUTHORIZED);
            CaptureSecurityErrorWriter.writeIfCaptureRequest(
                    request,
                    response,
                    "AUTHENTICATION_REQUIRED",
                    "Authentication is required.");
            return;
        }

        filterChain.doFilter(request, response);
    }
}
