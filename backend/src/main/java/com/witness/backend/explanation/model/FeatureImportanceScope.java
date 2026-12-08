package com.witness.backend.explanation.model;

/**
 * Defines which population of flows contributed to an aggregate importance result.
 *
 * <p>The scope is persisted with the result so feature summaries are not mistaken
 * for explanations of every flow when they cover only malicious flows.
 */
public enum FeatureImportanceScope {

    /** Aggregate contributions across all sampled flows. */
    ALL_FLOWS,

    /** Aggregate contributions across sampled flows labeled malicious. */
    MALICIOUS_FLOWS
}
