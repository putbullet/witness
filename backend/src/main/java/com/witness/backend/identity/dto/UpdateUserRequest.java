
package com.witness.backend.identity.dto;

import io.swagger.v3.oas.annotations.media.Schema;
import jakarta.validation.constraints.Email;
import jakarta.validation.constraints.NotBlank;
import jakarta.validation.constraints.Size;

/**
 * Contains the profile information an administrator can update.
 */
@Schema(description = "ADMIN request to update one USER profile.")
public record UpdateUserRequest(

        @NotBlank
        @Email
        @Size(max = 254)
        @Schema(example = "user@example.org")
        String email,

        @NotBlank
        @Size(max = 100)
        @Schema(example = "Alex")
        String firstName,

        @NotBlank
        @Size(max = 100)
        @Schema(example = "Martin")
        String lastName

) {
    public UpdateUserRequest {
        if (email != null) {
            email = email.trim();
        }
        if (firstName != null) {
            firstName = firstName.trim();
        }
        if (lastName != null) {
            lastName = lastName.trim();
        }
    }
}
