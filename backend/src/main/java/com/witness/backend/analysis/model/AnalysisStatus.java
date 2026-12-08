package com.witness.backend.analysis.model;

/**
 * Represents the lifecycle of a network intrusion analysis.
 *
 * <p>These values are persisted as strings in both {@code analyses} and
 * {@code analysis_events}; the Java values and SQL checks must remain aligned.
 */
public enum AnalysisStatus {

    /** The analysis has been requested and is waiting to run. */
    PENDING,

    /** The analysis is being processed. */
    RUNNING,

    /** The analysis completed and its flow counts are available. */
    COMPLETED,

    /** The analysis stopped unsuccessfully and records an error code. */
    FAILED
}
