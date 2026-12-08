package com.witness.backend.analysis.model;

/**
 * Identifies the kind of result file produced for an analysis.
 *
 * <p>Each analysis may have at most one artifact of each kind.
 */
public enum ArtifactKind {

    /** A file containing extracted or prepared flow features. */
    FEATURES,

    /** A file containing flow classification results. */
    PREDICTIONS,

    /** A file containing explanation data. */
    EXPLANATIONS
}
