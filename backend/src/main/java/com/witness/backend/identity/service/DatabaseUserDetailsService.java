package com.witness.backend.identity.service;

import com.witness.backend.identity.model.User;
import com.witness.backend.identity.model.UserRole;
import com.witness.backend.identity.repository.UserRepository;
import org.springframework.context.annotation.Profile;
import org.springframework.security.core.userdetails.UserDetails;
import org.springframework.security.core.userdetails.UserDetailsService;
import org.springframework.security.core.userdetails.UsernameNotFoundException;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;

/**
 * Loads WITNESS accounts from PostgreSQL for Spring Security authentication.
 */
@Service
@Profile("!init")
@Transactional(readOnly = true)
public class DatabaseUserDetailsService implements UserDetailsService {

    private final UserRepository userRepository;

    public DatabaseUserDetailsService(UserRepository userRepository) {
        this.userRepository = userRepository;
    }

    /**
     * Loads authentication details using the account email.
     *
     * @param username email submitted during login
     * @return credentials, role and account state for Spring Security
     * @throws UsernameNotFoundException if no matching account exists
     */
    @Override
    public UserDetails loadUserByUsername(String username) {
        String email = username == null ? "" : username.trim();

        User account = userRepository.findByEmailIgnoreCase(email)
                .orElseThrow(() ->
                        new UsernameNotFoundException(
                                "Incorrect email address or password."));

        return org.springframework.security.core.userdetails.User
                .withUsername(account.getEmail())
                .password(account.passwordHash())
                .roles(account.getRole().name())
                .disabled(!account.isActive())
                .build();
    }
}
