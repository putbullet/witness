
package com.witness.backend.identity.dto;

import com.witness.backend.identity.model.User;
import com.witness.backend.identity.model.UserRole;
import io.swagger.v3.oas.annotations.media.Schema;
import java.time.Instant;
import java.util.UUID;

/**
 * Safe account information returned by administrator management operations.
 */
@Schema(description = "ADMIN-visible USER account profile without credentials.",
        requiredProperties = {"id", "email", "firstName", "lastName", "role",
                "active", "createdAt", "updatedAt"})
public record UserManagementResponse(
        UUID id,
        @Schema(example = "user@example.org") String email,
        String firstName,
        String lastName,
        UserRole role,
        boolean active,
        Instant createdAt,
        Instant updatedAt
) {

    public static UserManagementResponse from(User user) {
        return new UserManagementResponse(
                user.getId(),
                user.getEmail(),
                user.getFirstName(),
                user.getLastName(),
                user.getRole(),
                user.isActive(),
                user.getCreatedAt(),
                user.getUpdatedAt()
        );
    }
}
