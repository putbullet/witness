package com.witness.backend.identity.service;

import com.witness.backend.identity.dto.AuthenticatedUserResponse;
import com.witness.backend.identity.dto.UpdateOwnProfileRequest;
import com.witness.backend.identity.model.User;
import com.witness.backend.identity.repository.UserRepository;
import java.util.UUID;
import org.springframework.context.annotation.Profile;
import org.springframework.http.HttpStatus;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;
import org.springframework.web.server.ResponseStatusException;

@Service
@Profile("!init")
public class CurrentProfileService {

    private final UserRepository userRepository;

    public CurrentProfileService(UserRepository userRepository) {
        this.userRepository = userRepository;
    }

    @Transactional
    public AuthenticatedUserResponse update(UUID accountId, UpdateOwnProfileRequest request) {
        User account = userRepository.findById(accountId)
                .filter(User::isActive)
                .orElseThrow(() -> new ResponseStatusException(HttpStatus.UNAUTHORIZED, "Please sign in again."));

        if (userRepository.existsByEmailIgnoreCaseAndIdNot(request.email(), accountId)) {
            throw new UserAlreadyExistsException();
        }

        account.updateProfile(request.email(), request.firstName(), request.lastName());
        return AuthenticatedUserResponse.from(userRepository.saveAndFlush(account));
    }
}
