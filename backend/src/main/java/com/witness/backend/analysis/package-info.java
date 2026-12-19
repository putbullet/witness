/**
 * Owns analysis lifecycle records, immutable status history, individual flow
 * predictions, and generated artifact metadata. References to identity,
 * capture, and model registry records are stored as UUID values.
 * <p>
 * {@link com.witness.backend.analysis.PredictionLabel} remains at the module
 * root as a narrow shared type. {@link com.witness.backend.analysis.PredictionExplanationSource}
 * exposes owner-scoped read-only snapshots to the explanation gateway; other analysis
 * implementation types stay in internal subpackages.
 */
package com.witness.backend.analysis;
