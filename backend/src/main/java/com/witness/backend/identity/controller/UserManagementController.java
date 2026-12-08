
package com.witness.backend.identity.controller;

import com.witness.backend.identity.dto.AuthenticatedUserResponse;
import com.witness.backend.identity.dto.CreateUserRequest;
import com.witness.backend.identity.dto.UpdateUserRequest;
import com.witness.backend.identity.dto.UserManagementResponse;
import com.witness.backend.identity.service.UserCreationService;
import com.witness.backend.identity.service.UserManagementService;
import jakarta.validation.Valid;
import java.util.List;
import java.util.UUID;
import org.springframework.context.annotation.Profile;
import org.springframework.http.HttpStatus;
import org.springframework.http.ResponseEntity;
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
    public ResponseEntity<AuthenticatedUserResponse> createUser(
            @Valid @RequestBody CreateUserRequest request) {
        return ResponseEntity.status(HttpStatus.CREATED)
                .body(userCreationService.create(request));
    }

    /**
     * Lists all USER accounts.
     */
    @GetMapping
    public ResponseEntity<List<UserManagementResponse>> listUsers() {
        return ResponseEntity.ok(userManagementService.listUsers());
    }

    /**
     * Updates an existing USER account.
     */
    @PutMapping("/{id}")
    public ResponseEntity<UserManagementResponse> updateUser(
            @PathVariable UUID id,
            @Valid @RequestBody UpdateUserRequest request) {
        return ResponseEntity.ok(userManagementService.updateUser(id, request));
    }

    /**
     * Deactivates an existing USER account.
     */
    @PatchMapping("/{id}/deactivate")
    public ResponseEntity<UserManagementResponse> deactivateUser(
            @PathVariable UUID id) {
        return ResponseEntity.ok(userManagementService.deactivateUser(id));
    }
}
