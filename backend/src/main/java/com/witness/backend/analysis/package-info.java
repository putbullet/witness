/**
 * Owns analysis lifecycle records, immutable status history, individual flow
 * predictions, and generated artifact metadata. References to identity,
 * capture, and model registry records are stored as UUID values.
 * <p>
 * {@link com.witness.backend.analysis.PredictionLabel} remains at the module
 * root as the narrow type shared with the explanation module; other analysis
 * implementation types stay in internal subpackages.
 */
package com.witness.backend.analysis;
