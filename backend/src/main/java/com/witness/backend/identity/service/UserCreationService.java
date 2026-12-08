package com.witness.backend.identity.service;

import com.witness.backend.identity.dto.AuthenticatedUserResponse;
import com.witness.backend.identity.dto.CreateUserRequest;
import com.witness.backend.identity.model.User;
import com.witness.backend.identity.model.UserRole;
import com.witness.backend.identity.repository.UserRepository;
import org.springframework.context.annotation.Profile;
import org.springframework.security.crypto.password.PasswordEncoder;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;

/** Creates USER accounts from administrator-submitted details. */
@Service
@Profile("!init")
public class UserCreationService {

    private final UserRepository userRepository;
    private final PasswordEncoder passwordEncoder;

    public UserCreationService(
            UserRepository userRepository,
            PasswordEncoder passwordEncoder) {
        this.userRepository = userRepository;
        this.passwordEncoder = passwordEncoder;
    }

    /**
     * Validates email uniqueness, hashes the password and stores an active USER.
     *
     * @param request validated account information
     * @return the safe account response without authentication data
     */
    @Transactional
    public AuthenticatedUserResponse create(CreateUserRequest request) {
        if (userRepository.existsByEmailIgnoreCase(request.email())) {
            throw new UserAlreadyExistsException();
        }

        User account = new User(
                request.email(),
                passwordEncoder.encode(request.password()),
                request.firstName(),
                request.lastName(),
                UserRole.USER
        );

        return AuthenticatedUserResponse.from(userRepository.saveAndFlush(account));
    }
}
