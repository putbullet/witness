package com.witness.backend.analysis;

/**
 * The binary classification label produced for a network flow.
 *
 * <p>Labels are stored by name in prediction and explanation records.
 */
public enum PredictionLabel {

    /** The model classified the flow as normal traffic. */
    BENIGN,

    /** The model classified the flow as potentially malicious traffic. */
    MALICIOUS
}
