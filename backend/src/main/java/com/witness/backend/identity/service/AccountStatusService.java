package com.witness.backend.identity.service;

import com.witness.backend.identity.AccountStatusChecker;
import com.witness.backend.identity.repository.UserRepository;
import java.util.UUID;
import org.springframework.context.annotation.Profile;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;
import com.witness.backend.identity.model.User;

/**
 * Checks account activation status for authenticated requests.
 */
@Service
@Profile("!init")
@Transactional(readOnly = true)
public class AccountStatusService implements AccountStatusChecker {

    private final UserRepository userRepository;

    public AccountStatusService(UserRepository userRepository) {
        this.userRepository = userRepository;
    }

    @Override
    public boolean isActive(UUID userId) {
        return userRepository.findById(userId)
                .map(User::isActive)
                .orElse(false);
    }
}