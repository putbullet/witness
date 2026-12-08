package com.witness.backend.capture.model;

/**
 * Describes the validation and deletion state of a stored capture.
 *
 * <p>New imports remain {@code PENDING_VALIDATION} until WIT-7 confirms that
 * the file is valid and compatible. Only {@code AVAILABLE} captures are
 * eligible for new analyses. A {@code DELETED} capture must have a deletion
 * timestamp; the other states must not.
 */
public enum CaptureStatus {

    /** Stored successfully but not yet validated for analysis. */
    PENDING_VALIDATION,

    /** The capture file passed validation and may be selected for analysis. */
    AVAILABLE,

    /** The capture is hidden from normal use but retained for history. */
    DELETED
}
