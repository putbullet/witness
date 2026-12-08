package com.witness.backend.identity.controller;

import java.security.Principal;
import com.witness.backend.identity.dto.AuthenticatedUserResponse;
import com.witness.backend.identity.model.User;
import com.witness.backend.identity.repository.UserRepository;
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
public class AuthController {

    private final UserRepository userRepository;

    public AuthController(UserRepository userRepository) {
        this.userRepository = userRepository;
    }

    @GetMapping("/me")
    public AuthenticatedUserResponse me(Principal principal) {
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
                "Veuillez vous reconnecter."
        );
    }
}
