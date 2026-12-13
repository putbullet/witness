package com.witness.backend.identity.controller;

import java.security.Principal;
import com.witness.backend.identity.dto.AuthenticatedUserResponse;
import com.witness.backend.identity.model.User;
import com.witness.backend.identity.repository.UserRepository;
import io.swagger.v3.oas.annotations.Operation;
import io.swagger.v3.oas.annotations.Parameter;
import io.swagger.v3.oas.annotations.media.Content;
import io.swagger.v3.oas.annotations.responses.ApiResponse;
import io.swagger.v3.oas.annotations.responses.ApiResponses;
import io.swagger.v3.oas.annotations.tags.Tag;
import org.springframework.context.annotation.Profile;
import org.springframework.http.HttpStatus;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RestController;
import org.springframework.web.server.ResponseStatusException;

/**
 * Provides account information for the authenticated user.
 */
@RestController
@Profile("!init")
@RequestMapping("/api/auth")
@Tag(name = "Authentication", description = "Browser session and current account.")
public class AuthController {

    private final UserRepository userRepository;

    public AuthController(UserRepository userRepository) {
        this.userRepository = userRepository;
    }

    @GetMapping("/me")
    @Operation(summary = "Get current account")
    @ApiResponses({
            @ApiResponse(responseCode = "200", description = "Safe account profile"),
            @ApiResponse(responseCode = "401", description = "Session required or account inactive",
                    content = @Content)
    })
    public AuthenticatedUserResponse me(@Parameter(hidden = true) Principal principal) {
        if (principal == null) {
            throw authenticationRequired();
        }

        User account = userRepository
                .findByEmailIgnoreCase(principal.getName())
                .filter(User::isActive)
                .orElseThrow(AuthController::authenticationRequired);

        return AuthenticatedUserResponse.from(account);
    }

    private static ResponseStatusException authenticationRequired() {
        return new ResponseStatusException(
                HttpStatus.UNAUTHORIZED,
                "Please sign in again."
        );
    }
}
