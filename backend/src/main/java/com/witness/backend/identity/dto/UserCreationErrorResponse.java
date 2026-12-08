package com.witness.backend.identity.dto;

import java.util.Map;

/** Safe response body for account creation errors. */
public record UserCreationErrorResponse(
        String message,
        Map<String, String> fieldErrors
) {
}
