package com.witness.backend.identity.dto;

import java.util.UUID;
import com.witness.backend.identity.model.User;
import com.witness.backend.identity.model.UserRole;
import io.swagger.v3.oas.annotations.media.Schema;

/**
 * Account information returned to the authenticated user.
 *
 * @param id account identifier
 * @param email account email
 * @param firstName account holder's first name
 * @param lastName account holder's last name
 * @param role application role
 */
@Schema(description = "Safe account profile without authentication credentials.",
        requiredProperties = {"id", "email", "firstName", "lastName", "role"})
public record AuthenticatedUserResponse(
        UUID id,
        @Schema(example = "user@example.org") String email,
        String firstName,
        String lastName,
        UserRole role
) {

    /**
     * Creates the safe API response for an authenticated account.
     *
     * @param account account whose public profile is returned
     * @return a response that does not contain authentication credentials
     */
    public static AuthenticatedUserResponse from(User account) {
        return new AuthenticatedUserResponse(
                account.getId(),
                account.getEmail(),
                account.getFirstName(),
                account.getLastName(),
                account.getRole()
        );
    }
}
