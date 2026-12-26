package com.witness.backend.identity.service;

import com.witness.backend.audit.AccountAudit;
import com.witness.backend.audit.AccountAudit.Action;
import com.witness.backend.identity.dto.AuthenticatedUserResponse;
import com.witness.backend.identity.dto.CreateUserRequest;
import com.witness.backend.identity.model.User;
import com.witness.backend.identity.model.UserRole;
import com.witness.backend.identity.repository.UserRepository;
import java.util.UUID;
import org.springframework.context.annotation.Profile;
import org.springframework.security.crypto.password.PasswordEncoder;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;

/** Creates USER accounts from administrator-submitted details. */
@Service
@Profile("!init")
public class UserCreationService {

    private final AccountAudit audit;
    private final UserRepository userRepository;
    private final PasswordEncoder passwordEncoder;

    public UserCreationService(
            UserRepository userRepository,
            PasswordEncoder passwordEncoder,
            AccountAudit audit) {
        this.audit = audit;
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
    public AuthenticatedUserResponse create(UUID actor, CreateUserRequest request) {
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

        userRepository.saveAndFlush(account);
        audit.record(actor, Action.CREATE, account.getId());
        return AuthenticatedUserResponse.from(account);
    }
}
