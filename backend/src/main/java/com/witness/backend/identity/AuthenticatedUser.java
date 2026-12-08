package com.witness.backend.identity;

import java.util.Collection;
import java.util.UUID;
import org.springframework.security.core.GrantedAuthority;
import org.springframework.security.core.userdetails.User;

/**
 * Authenticated principal stored in the session after login.
 *
 * <p>It carries the account UUID so other modules can identify the current
 * user without depending on the identity entity or repository. Spring's
 * {@link User} base class erases the password hash after authentication.
 */
public class AuthenticatedUser extends User {

    private static final long serialVersionUID = 1L;

    private final UUID id;

    public AuthenticatedUser(
            UUID id,
            String email,
            String passwordHash,
            boolean enabled,
            Collection<? extends GrantedAuthority> authorities) {
        super(email, passwordHash, enabled, true, true, true, authorities);
        this.id = id;
    }

    /** @return the account UUID */
    public UUID getId() {
        return id;
    }
}