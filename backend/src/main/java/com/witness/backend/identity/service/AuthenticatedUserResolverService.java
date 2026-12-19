package com.witness.backend.identity.service;

import com.witness.backend.identity.AuthenticatedUser;
import com.witness.backend.identity.AuthenticatedUserResolver;
import com.witness.backend.identity.model.User;
import com.witness.backend.identity.repository.UserRepository;
import java.util.Optional;
import org.springframework.context.annotation.Profile;
import org.springframework.security.core.authority.AuthorityUtils;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;

@Service
@Profile("!init")
@Transactional(readOnly = true)
public class AuthenticatedUserResolverService implements AuthenticatedUserResolver {
    private final UserRepository users;

    public AuthenticatedUserResolverService(UserRepository users) {
        this.users = users;
    }

    @Override
    public Optional<AuthenticatedUser> resolve(String email) {
        return users.findByEmailIgnoreCase(email)
                .filter(User::isActive)
                .map(user -> new AuthenticatedUser(user.getId(), user.getEmail(), "{redacted}", true,
                        AuthorityUtils.createAuthorityList("ROLE_" + user.getRole().name()),
                        user.getUpdatedAt()));
    }
}
