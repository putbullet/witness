
package com.witness.backend.identity.controller;

import com.witness.backend.identity.dto.AuthenticatedUserResponse;
import com.witness.backend.identity.dto.CreateUserRequest;
import com.witness.backend.identity.dto.UpdateUserRequest;
import com.witness.backend.identity.dto.UserManagementResponse;
import com.witness.backend.identity.service.UserCreationService;
import com.witness.backend.identity.service.UserManagementService;
import io.swagger.v3.oas.annotations.Operation;
import io.swagger.v3.oas.annotations.Parameter;
import io.swagger.v3.oas.annotations.media.Content;
import io.swagger.v3.oas.annotations.media.Schema;
import io.swagger.v3.oas.annotations.responses.ApiResponse;
import io.swagger.v3.oas.annotations.responses.ApiResponses;
import io.swagger.v3.oas.annotations.tags.Tag;
import jakarta.validation.Valid;
import com.witness.backend.identity.AuthenticatedUser;
import org.springframework.security.core.annotation.AuthenticationPrincipal;
import java.util.List;
import java.util.UUID;
import org.springframework.context.annotation.Profile;
import org.springframework.http.HttpStatus;
import org.springframework.http.ResponseEntity;
import org.springframework.web.bind.annotation.DeleteMapping;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PatchMapping;
import org.springframework.web.bind.annotation.PathVariable;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.PutMapping;
import org.springframework.web.bind.annotation.RequestBody;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RestController;

/**
 * Provides administrator-only account management endpoints.
 */
@RestController
@Profile("!init")
@RequestMapping("/api/admin/users")
@Tag(name = "Administration", description = "ADMIN-only management of USER accounts.")
public class UserManagementController {

    private final UserCreationService userCreationService;
    private final UserManagementService userManagementService;

    public UserManagementController(
            UserCreationService userCreationService,
            UserManagementService userManagementService) {
        this.userCreationService = userCreationService;
        this.userManagementService = userManagementService;
    }

    /**
     * Creates an active account with the USER role.
     */
    @PostMapping
    @Operation(summary = "Create a USER account", description = "Creates an active USER account; never returns credentials.")
    @ApiResponses({
            @ApiResponse(responseCode = "201", description = "Account created"),
            @ApiResponse(responseCode = "400", description = "Invalid request",
                    content = @Content(schema = @Schema(implementation = com.witness.backend.identity.dto.UserCreationErrorResponse.class))),
            @ApiResponse(responseCode = "401", description = "Session required", content = @Content),
            @ApiResponse(responseCode = "403", description = "ADMIN role and CSRF required", content = @Content),
            @ApiResponse(responseCode = "409", description = "Email already in use",
                    content = @Content(schema = @Schema(implementation = com.witness.backend.identity.dto.UserCreationErrorResponse.class)))
    })
    public ResponseEntity<AuthenticatedUserResponse> createUser(
            @Parameter(hidden = true) @AuthenticationPrincipal AuthenticatedUser actor,
            @Valid @RequestBody CreateUserRequest request) {
        return ResponseEntity.status(HttpStatus.CREATED)
                .body(userCreationService.create(actor.getId(), request));
    }

    /**
     * Lists all USER accounts.
     */
    @GetMapping
    @Operation(summary = "List USER accounts")
    @ApiResponses({
            @ApiResponse(responseCode = "200", description = "USER accounts"),
            @ApiResponse(responseCode = "401", description = "Session required", content = @Content),
            @ApiResponse(responseCode = "403", description = "ADMIN role required", content = @Content)
    })
    public ResponseEntity<List<UserManagementResponse>> listUsers() {
        return ResponseEntity.ok(userManagementService.listUsers());
    }

    /**
     * Updates an existing USER account.
     */
    @PutMapping("/{id}")
    @Operation(summary = "Update a USER account")
    @ApiResponses({
            @ApiResponse(responseCode = "200", description = "Updated account"),
            @ApiResponse(responseCode = "400", description = "Invalid request or account ID",
                    content = @Content(schema = @Schema(implementation = com.witness.backend.identity.dto.UserCreationErrorResponse.class))),
            @ApiResponse(responseCode = "401", description = "Session required", content = @Content),
            @ApiResponse(responseCode = "403", description = "ADMIN role and CSRF required", content = @Content),
            @ApiResponse(responseCode = "404", description = "USER account not found",
                    content = @Content(schema = @Schema(implementation = com.witness.backend.identity.dto.UserCreationErrorResponse.class))),
            @ApiResponse(responseCode = "409", description = "Email already in use",
                    content = @Content(schema = @Schema(implementation = com.witness.backend.identity.dto.UserCreationErrorResponse.class)))
    })
    public ResponseEntity<UserManagementResponse> updateUser(
            @Parameter(hidden = true) @AuthenticationPrincipal AuthenticatedUser actor,
            @Parameter(description = "USER account UUID") @PathVariable UUID id,
            @Valid @RequestBody UpdateUserRequest request) {
        return ResponseEntity.ok(userManagementService.updateUser(actor.getId(), id, request));
    }

    /**
     * Deactivates an existing USER account.
     */
    @PatchMapping("/{id}/deactivate")
    @Operation(summary = "Deactivate a USER account")
    @ApiResponses({
            @ApiResponse(responseCode = "200", description = "Deactivated account"),
            @ApiResponse(responseCode = "400", description = "Malformed account ID", content = @Content),
            @ApiResponse(responseCode = "401", description = "Session required", content = @Content),
            @ApiResponse(responseCode = "403", description = "ADMIN role and CSRF required", content = @Content),
            @ApiResponse(responseCode = "404", description = "USER account not found",
                    content = @Content(schema = @Schema(implementation = com.witness.backend.identity.dto.UserCreationErrorResponse.class)))
    })
    public ResponseEntity<UserManagementResponse> deactivateUser(
            @Parameter(hidden = true) @AuthenticationPrincipal AuthenticatedUser actor,
            @Parameter(description = "USER account UUID") @PathVariable UUID id) {
        return ResponseEntity.ok(userManagementService.deactivateUser(actor.getId(), id));
    }

    @DeleteMapping("/{id}")
    @Operation(summary = "Permanently delete a USER account without retained records")
    @ApiResponses({
            @ApiResponse(responseCode = "204", description = "Account deleted"),
            @ApiResponse(responseCode = "401", description = "Session required"),
            @ApiResponse(responseCode = "403", description = "ADMIN role and CSRF required"),
            @ApiResponse(responseCode = "404", description = "Managed account not found"),
            @ApiResponse(responseCode = "409", description = "Account has retained records")
    })
    public ResponseEntity<Void> deleteUser(@PathVariable UUID id) {
        userManagementService.deleteUser(id);
        return ResponseEntity.noContent().build();
    }

    /** Restores an existing USER account without restoring its old sessions. */
    @PatchMapping("/{id}/activate")
    @Operation(summary = "Activate a USER account")
    @ApiResponses({
            @ApiResponse(responseCode = "200", description = "Active account"),
            @ApiResponse(responseCode = "400", description = "Malformed account ID", content = @Content),
            @ApiResponse(responseCode = "401", description = "Session required", content = @Content),
            @ApiResponse(responseCode = "403", description = "ADMIN role and CSRF required", content = @Content),
            @ApiResponse(responseCode = "404", description = "USER account not found",
                    content = @Content(schema = @Schema(implementation = com.witness.backend.identity.dto.UserCreationErrorResponse.class)))
    })
    public ResponseEntity<UserManagementResponse> activateUser(
            @Parameter(hidden = true) @AuthenticationPrincipal AuthenticatedUser actor,
            @Parameter(description = "USER account UUID") @PathVariable UUID id) {
        return ResponseEntity.ok(userManagementService.activateUser(actor.getId(), id));
    }
}
