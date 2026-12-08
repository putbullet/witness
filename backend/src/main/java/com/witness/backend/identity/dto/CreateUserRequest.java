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

        @NotBlank(message = "L’adresse email est obligatoire.")
        @Email(message = "L’adresse email est invalide.")
        @Size(max = 254, message = "L’adresse email est trop longue.")
        String email,

        @NotBlank(message = "Le prénom est obligatoire.")
        @Size(max = 100, message = "Le prénom est trop long.")
        String firstName,

        @NotBlank(message = "Le nom est obligatoire.")
        @Size(max = 100, message = "Le nom est trop long.")
        String lastName,

        @NotBlank(message = "Le mot de passe est obligatoire.")
        @Size(
                min = 8,
                max = 72,
                message = "Le mot de passe doit contenir entre 8 et 72 caractères."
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
