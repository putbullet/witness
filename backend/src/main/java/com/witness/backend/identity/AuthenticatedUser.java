package com.witness.backend.identity;

import java.util.Collection;
import java.time.Instant;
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
    private final Instant accountUpdatedAt;

    public AuthenticatedUser(
            UUID id,
            String email,
            String passwordHash,
            boolean enabled,
            Collection<? extends GrantedAuthority> authorities) {
        this(id, email, passwordHash, enabled, authorities, null);
    }

    public AuthenticatedUser(
            UUID id,
            String email,
            String passwordHash,
            boolean enabled,
            Collection<? extends GrantedAuthority> authorities,
            Instant accountUpdatedAt) {
        super(email, passwordHash, enabled, true, true, true, authorities);
        this.id = id;
        this.accountUpdatedAt = accountUpdatedAt;
    }

    /** @return the account UUID */
    public UUID getId() {
        return id;
    }

    /** The account revision present when this session authenticated. */
    public Instant getAccountUpdatedAt() {
        return accountUpdatedAt;
    }
}
