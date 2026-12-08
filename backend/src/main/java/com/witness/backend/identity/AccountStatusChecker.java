package com.witness.backend.identity;

import java.util.UUID;

/**
 * Public API for checking whether an account can access WITNESS.
 */
public interface AccountStatusChecker {

    /**
     * Checks whether the specified account exists and is active.
     */
    boolean isActive(UUID userId);
}