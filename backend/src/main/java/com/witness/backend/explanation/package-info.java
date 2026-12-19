/**
 * Owns per-prediction SHAP explanations and analysis-level aggregate feature
 * importance, and the authenticated on-demand explanation gateway. The gateway
 * reads analysis/model registry APIs and does not persist explanations.
 * Prediction and analysis identifiers keep these records separate
 * from the analysis module's persistence entities.
 */
package com.witness.backend.explanation;
