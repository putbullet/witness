package com.witness.backend.identity.dto;

import io.swagger.v3.oas.annotations.media.Schema;
import java.util.Map;

/** Safe response body for account creation errors. */
@Schema(description = "ADMIN user-management error with optional field-level messages.",
        requiredProperties = {"message", "fieldErrors"})
public record UserCreationErrorResponse(
        String message,
        Map<String, String> fieldErrors
) {
}
