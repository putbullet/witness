package com.witness.backend.identity;

import java.util.UUID;

/**
 * Account information returned to the authenticated user.
 *
 * @param id account identifier
 * @param email account email
 * @param firstName account holder's first name
 * @param lastName account holder's last name
 * @param role application role
 */
public record AuthenticatedUserResponse(
        UUID id,
        String email,
        String firstName,
        String lastName,
        UserRole role
) {

    static AuthenticatedUserResponse from(User account) {
        return new AuthenticatedUserResponse(
                account.getId(),
                account.getEmail(),
                account.getFirstName(),
                account.getLastName(),
                account.getRole()
        );
    }
}