package com.witness.backend.identity.dto;

import com.fasterxml.jackson.annotation.JsonProperty;
import jakarta.validation.constraints.Email;
import jakarta.validation.constraints.NotBlank;
import jakarta.validation.constraints.Size;
import java.util.Locale;

/**
 * Information submitted by an administrator to create a USER account.
 */
public record CreateUserRequest(

        @NotBlank(message = "Please enter your email address.")
        @Email(message = "Please enter a valid email address.")
        @Size(max = 254, message = "Email address must be at most 254 characters.")
        String email,

        @NotBlank(message = "Please enter the first name.")
        @Size(max = 100, message = "First name must be at most 100 characters.")
        String firstName,

        @NotBlank(message = "Please enter the last name.")
        @Size(max = 100, message = "Last name must be at most 100 characters.")
        String lastName,

        @NotBlank(message = "Please enter a password.")
        @Size(
                min = 8,
                max = 72,
                message = "Password must be between 8 and 72 characters."
        )
        @JsonProperty(
                value = "password",
                access = JsonProperty.Access.WRITE_ONLY
        )
        String password
) {

    public CreateUserRequest {
        email = email == null
                ? null
                : email.trim().toLowerCase(Locale.ROOT);

        firstName = firstName == null ? null : firstName.trim();
        lastName = lastName == null ? null : lastName.trim();
    }

    @Override
    public String toString() {
        return "CreateUserRequest[password=<redacted>]";
    }
}
