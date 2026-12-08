package com.witness.backend.identity.controller;

import com.witness.backend.identity.dto.AuthenticatedUserResponse;
import com.witness.backend.identity.dto.CreateUserRequest;
import com.witness.backend.identity.service.UserCreationService;
import jakarta.validation.Valid;
import org.springframework.context.annotation.Profile;
import org.springframework.http.HttpStatus;
import org.springframework.http.ResponseEntity;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestBody;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RestController;

/** Provides administrator-only account management endpoints. */
@RestController
@Profile("!init")
@RequestMapping("/api/admin/users")
public class UserManagementController {

    private final UserCreationService userCreationService;

    public UserManagementController(UserCreationService userCreationService) {
        this.userCreationService = userCreationService;
    }

    /**
     * Creates an active account with the USER role.
     *
     * @param request validated account information
     * @return the public profile of the created account
     */
    @PostMapping
    public ResponseEntity<AuthenticatedUserResponse> createUser(
            @Valid @RequestBody CreateUserRequest request) {
        return ResponseEntity.status(HttpStatus.CREATED)
                .body(userCreationService.create(request));
    }
}
