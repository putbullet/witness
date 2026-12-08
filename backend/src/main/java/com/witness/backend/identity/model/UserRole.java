package com.witness.backend.identity.model;

/**
 * Roles supported by the WITNESS user account model.
 *
 * <p>The values are persisted as strings and must stay aligned with the
 * {@code ck_users_role} database constraint.
 */
public enum UserRole {

    /** An administrator role for future privileged operations. */
    ADMIN,

    /** The standard role for a WITNESS account. */
    USER
}
