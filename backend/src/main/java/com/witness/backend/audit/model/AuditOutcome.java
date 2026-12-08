package com.witness.backend.audit.model;

/**
 * Records whether an audited application operation succeeded.
 *
 * <p>The values are persisted as strings and match the audit outcome check.
 */
public enum AuditOutcome {

    /** The operation completed successfully. */
    SUCCESS,

    /** The operation did not complete successfully. */
    FAILURE
}
