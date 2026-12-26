
package com.witness.backend.identity.service;

import com.witness.backend.audit.AccountAudit;
import com.witness.backend.audit.AccountAudit.Action;
import com.witness.backend.identity.dto.UpdateUserRequest;
import com.witness.backend.identity.dto.UserManagementResponse;
import com.witness.backend.identity.model.User;
import com.witness.backend.identity.model.UserRole;
import com.witness.backend.identity.repository.UserRepository;
import org.springframework.dao.DataIntegrityViolationException;
import java.util.List;
import java.util.UUID;
import org.springframework.context.annotation.Profile;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;

/**
 * Handles administrator operations on USER accounts.
 */
@Service
@Profile("!init")
@Transactional
public class UserManagementService {

    private final AccountAudit audit;
    private final UserRepository userRepository;

    public UserManagementService(UserRepository userRepository, AccountAudit audit) {
        this.audit = audit;
        this.userRepository = userRepository;
    }

    /**
     * Lists all USER accounts.
     */
    @Transactional(readOnly = true)
    public List<UserManagementResponse> listUsers() {
        return userRepository.findAllByRoleOrderByCreatedAtDesc(UserRole.USER)
                .stream()
                .map(UserManagementResponse::from)
                .toList();
    }

    /**
     * Updates the editable profile information of a USER account.
     */
    public UserManagementResponse updateUser(UUID actor, UUID id, UpdateUserRequest request) {
        User user = findManageableUser(id);

        if (userRepository.existsByEmailIgnoreCaseAndIdNot(
                request.email(), id)) {
            throw new UserAlreadyExistsException();
        }

        user.updateProfile(
                request.email(),
                request.firstName(),
                request.lastName()
        );

        userRepository.saveAndFlush(user);
        audit.record(actor, Action.UPDATE, id);
        return UserManagementResponse.from(user);
    }

    /**
     * Deactivates a USER account without deleting its history.
     */
    public UserManagementResponse deactivateUser(UUID actor, UUID id) {
        User user = findManageableUser(id);
        if (!user.isActive()) return UserManagementResponse.from(user);
        user.deactivate();

        userRepository.saveAndFlush(user);
        audit.record(actor, Action.DEACTIVATE, id);
        return UserManagementResponse.from(user);
    }

    /** Reactivates a USER account; existing sessions remain invalidated. */
    public UserManagementResponse activateUser(UUID actor, UUID id) {
        User user = findManageableUser(id);
        if (user.isActive()) return UserManagementResponse.from(user);
        user.activate();
        userRepository.saveAndFlush(user);
        audit.record(actor, Action.ACTIVATE, id);
        return UserManagementResponse.from(user);
    }

    public void deleteUser(UUID id) {
        // Prevent a concurrent foreign-key insert between the retention check and deletion.
        User account = userRepository.lockManagedAccount(id).orElseThrow(UserNotFoundException::new);
        if (userRepository.hasRetainedRecords(id)) {
            throw new AccountInUseException();
        }
        try {
            userRepository.delete(account);
            userRepository.flush();
        } catch (DataIntegrityViolationException conflict) {
            throw new AccountInUseException();
        }
    }

    public static final class AccountInUseException extends RuntimeException {}

    private User findManageableUser(UUID id) {
        return userRepository.lockManagedAccount(id)
                .orElseThrow(UserNotFoundException::new);
    }
}
