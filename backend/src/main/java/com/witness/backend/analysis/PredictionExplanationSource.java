package com.witness.backend.analysis;

import java.util.List;
import java.util.UUID;

/** Read-only, owner-scoped boundary for the explanation module. No feature or explanation writes. */
public interface PredictionExplanationSource {
    Snapshot find(UUID analysisId, UUID ownerId, String observationId);

    AnalysisSnapshot findAnalysis(UUID analysisId, UUID ownerId);

    record AnalysisSnapshot(UUID analysisId, UUID modelVersionId, long statusVersion,
            long totalFlows, long benignFlows, long maliciousFlows,
            List<FeatureArtifact> artifacts) {}

    record Snapshot(UUID analysisId, UUID modelVersionId, long statusVersion, long totalFlows, long predictionId,
            String observationId, long flowIndex, String predictedClass, String canonicalLabel,
            double maliciousProbability, Double confidence, List<FeatureArtifact> artifacts) {}
    record FeatureArtifact(String storageKey, long sizeBytes, String sha256) {}
    enum Code { ANALYSIS_NOT_FOUND, RESULTS_NOT_READY, PREDICTION_NOT_FOUND, FEATURES_UNAVAILABLE }
    final class Failure extends RuntimeException {
        private final Code code;
        public Failure(Code code) { super(code.name()); this.code = code; }
        public Code code() { return code; }
    }
}
