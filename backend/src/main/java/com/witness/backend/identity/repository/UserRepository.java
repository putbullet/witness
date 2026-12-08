package com.witness.backend.identity.repository;

import java.util.Optional;
import java.util.UUID;
import com.witness.backend.identity.model.User;
import org.springframework.data.jpa.repository.JpaRepository;

/** Persistence operations for user accounts owned by the identity module. */
public interface UserRepository extends JpaRepository<User, UUID> {

    /**
     * Finds an account by email without case sensitivity.
     *
     * @param email email address to find
     * @return the matching account, if one exists
     */
    Optional<User> findByEmailIgnoreCase(String email);
}
