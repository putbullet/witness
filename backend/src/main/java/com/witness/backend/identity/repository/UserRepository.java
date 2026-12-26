package com.witness.backend.identity.repository;

import org.springframework.data.jpa.repository.Query;
import java.util.Optional;
import java.util.UUID;
import com.witness.backend.identity.model.User;
import org.springframework.data.jpa.repository.JpaRepository;
import java.util.List;
import com.witness.backend.identity.model.UserRole;

/** Persistence operations for user accounts owned by the identity module. */
public interface UserRepository extends JpaRepository<User, UUID> {

    interface AccountCounts {
        long getTotal();
        long getActive();
    }

    @Query("""
            select count(u) as total, count(case when u.active = true then 1 else null end) as active
            from User u where u.role = :role
            """)
    AccountCounts countAccountsByRole(UserRole role);

    @Query(value = "select * from users where id = :id and role = 'USER' for update", nativeQuery = true)
    Optional<User> lockManagedAccount(UUID id);

    @Query(value = """
            select exists(select 1 from captures where owner_id = :id)
                or exists(select 1 from analyses where requested_by = :id)
                or exists(select 1 from audit_logs where actor_id = :id)
            """, nativeQuery = true)
    boolean hasRetainedRecords(UUID id);

    /**
     * Finds an account by email without case sensitivity.
     *
     * @param email email address to find
     * @return the matching account, if one exists
     */
    Optional<User> findByEmailIgnoreCase(String email);

    /**
     * Checks whether an email is already assigned to any account.
     *
     * @param email normalized email address to check
     * @return true when the address is already in use
     */
    boolean existsByEmailIgnoreCase(String email);

    /**
     * Checks whether another account already uses the given email.
     */
    boolean existsByEmailIgnoreCaseAndIdNot(String email, UUID id);

    /**
     * Retrieves accounts belonging to a specific role.
     */
    List<User> findAllByRoleOrderByCreatedAtDesc(UserRole role);
}
