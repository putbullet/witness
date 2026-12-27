package com.witness.backend.modelregistry.dto;

import java.time.Instant;
import java.util.List;
import java.util.Map;
import java.util.UUID;

/**
 * Administrative snapshot comparing the active PostgreSQL model registration,
 * optional expected deployment version, and live ML engine runtime status.
 */
public record ModelInfoResponse(
        ConsistencyStatus consistencyStatus,
        String consistencySummary,
        String expectedModelVersion,
        RegisteredModelSummary activeModel,
        EngineModelStatus engineStatus,
        List<RegisteredVersionEntry> registeredVersions) {

    public enum ConsistencyStatus {
        CONSISTENT,
        VERSION_MISMATCH,
        MODEL_NOT_LOADED,
        ENGINE_UNAVAILABLE,
        NO_ACTIVE_MODEL
    }

    public record RegisteredModelSummary(
            UUID id,
            String version,
            String algorithm,
            String artifactKey,
            String artifactSha256,
            String extractorName,
            String extractorVersion,
            Map<String, Object> extractorConfig,
            int featureCount,
            List<String> featureNames,
            String preprocessingVersion,
            String preprocessingSha256,
            String trainingDataset,
            String trainingDatasetVersion,
            double decisionThreshold,
            boolean active,
            Instant createdAt,
            int evaluationCount,
            Instant latestEvaluatedAt) {
    }

    public record EngineModelStatus(
            boolean reachable,
            String status,
            boolean modelReady,
            String modelVersion,
            boolean analysisPipelineReady,
            String detail,
            Instant checkedAt) {
    }

    public record RegisteredVersionEntry(
            UUID id,
            String version,
            String algorithm,
            String trainingDatasetVersion,
            double decisionThreshold,
            boolean active,
            Instant createdAt,
            int evaluationCount) {
    }
}
