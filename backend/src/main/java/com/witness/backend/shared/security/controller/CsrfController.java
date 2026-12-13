package com.witness.backend.shared.security.controller;

import io.swagger.v3.oas.annotations.Operation;
import io.swagger.v3.oas.annotations.Parameter;
import io.swagger.v3.oas.annotations.responses.ApiResponse;
import io.swagger.v3.oas.annotations.tags.Tag;
import org.springframework.context.annotation.Profile;
import org.springframework.security.web.csrf.CsrfToken;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.RestController;

/**
 * Provides a CSRF token for browser requests.
 */
@RestController
@Profile("!init")
@Tag(name = "Authentication", description = "Browser session and current account.")
public class CsrfController {

    @GetMapping("/api/auth/csrf")
    @Operation(summary = "Get CSRF token", description = "Call before a state-changing request; send token using the returned headerName.")
    @ApiResponse(responseCode = "200", description = "CSRF token for this browser session")
    public CsrfToken csrf(@Parameter(hidden = true) CsrfToken csrfToken) {
        return csrfToken;
    }
}
