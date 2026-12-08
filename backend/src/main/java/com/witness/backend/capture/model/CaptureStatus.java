package com.witness.backend.capture.model;

/**
 * Describes whether a stored capture is available to analyses or logically deleted.
 *
 * <p>Values are persisted as strings. A {@code DELETED} capture must have a
 * deletion timestamp, while an {@code AVAILABLE} capture must not.
 */
public enum CaptureStatus {

    /** The capture file is stored and may be selected for analysis. */
    AVAILABLE,

    /** The capture is hidden from normal use but retained for history. */
    DELETED
}
