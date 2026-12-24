package com.witness.backend.identity.controller;

import java.security.Principal;
import com.witness.backend.identity.dto.AuthenticatedUserResponse;
import com.witness.backend.identity.dto.UpdateOwnProfileRequest;
import com.witness.backend.identity.model.User;
import com.witness.backend.identity.repository.UserRepository;
import com.witness.backend.identity.service.CurrentProfileService;
import com.witness.backend.identity.AuthenticatedUser;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpSession;
import jakarta.validation.Valid;
import io.swagger.v3.oas.annotations.Operation;
import io.swagger.v3.oas.annotations.Parameter;
import io.swagger.v3.oas.annotations.media.Content;
import io.swagger.v3.oas.annotations.responses.ApiResponse;
import io.swagger.v3.oas.annotations.responses.ApiResponses;
import io.swagger.v3.oas.annotations.tags.Tag;
import org.springframework.context.annotation.Profile;
import org.springframework.http.HttpStatus;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.security.core.annotation.AuthenticationPrincipal;
import org.springframework.web.bind.annotation.PutMapping;
import org.springframework.web.bind.annotation.RequestBody;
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
    private final CurrentProfileService currentProfileService;

    public AuthController(UserRepository userRepository, CurrentProfileService currentProfileService) {
        this.userRepository = userRepository;
        this.currentProfileService = currentProfileService;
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

    @PutMapping("/me")
    @Operation(summary = "Update the authenticated account's profile")
    @ApiResponses({
            @ApiResponse(responseCode = "200", description = "Updated profile; the session is invalidated"),
            @ApiResponse(responseCode = "400", description = "Invalid profile fields"),
            @ApiResponse(responseCode = "401", description = "Session required"),
            @ApiResponse(responseCode = "403", description = "CSRF token required"),
            @ApiResponse(responseCode = "409", description = "Email already in use")
    })
    public AuthenticatedUserResponse updateMe(
            @Parameter(hidden = true) @AuthenticationPrincipal AuthenticatedUser principal,
            @Valid @RequestBody UpdateOwnProfileRequest request,
            HttpServletRequest servletRequest) {
        if (principal == null) {
            throw authenticationRequired();
        }
        AuthenticatedUserResponse updated = currentProfileService.update(principal.getId(), request);
        HttpSession session = servletRequest.getSession(false);
        if (session != null) {
            session.invalidate();
        }
        return updated;
    }

    private static ResponseStatusException authenticationRequired() {
        return new ResponseStatusException(
                HttpStatus.UNAUTHORIZED,
                "Please sign in again."
        );
    }
}
