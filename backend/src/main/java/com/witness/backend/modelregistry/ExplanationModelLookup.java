package com.witness.backend.modelregistry;

import java.util.Map;
import java.util.Optional;
import java.util.UUID;

/** Historical model metadata; never substitutes the currently active model. */
public interface ExplanationModelLookup {
    Optional<Model> find(UUID modelId);
    record Model(UUID id, String version, String artifactSha256, String preprocessingVersion,
            String preprocessingSha256, String extractorName, String extractorVersion,
            Map<String, Object> extractorConfig, Map<String, Object> featureSchema, double decisionThreshold) {}
}
