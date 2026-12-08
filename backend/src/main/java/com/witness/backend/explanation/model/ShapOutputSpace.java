package com.witness.backend.explanation.model;

/**
 * Describes the output space in which SHAP values explain a model result.
 *
 * <p>{@link #RAW} is the initial supported computation target. The value is
 * stored explicitly so historical explanations retain their interpretation.
 */
public enum ShapOutputSpace {

    /** Explains the model's raw output, which is not necessarily a probability. */
    RAW,

    /** Reserved for a future explanation of probability output. */
    PROBABILITY
}
