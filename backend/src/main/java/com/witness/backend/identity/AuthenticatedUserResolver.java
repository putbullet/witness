package com.witness.backend.identity;

import java.util.Optional;

/** Resolves an active account's UUID and authorities for an authenticated email. */
public interface AuthenticatedUserResolver {
    Optional<AuthenticatedUser> resolve(String email);
}
