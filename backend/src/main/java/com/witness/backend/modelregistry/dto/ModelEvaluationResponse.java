package com.witness.backend.modelregistry.dto;

import java.time.Instant;
import java.util.List;
import java.util.Map;
import java.util.UUID;

/** Administrator view of registered model evaluations, derived metrics, and confusion matrix. */
public record ModelEvaluationResponse(
        boolean hasRegisteredModels,
        ModelVersionSummary selectedVersion,
        List<ModelVersionSummary> availableVersions,
        List<EvaluationRecord> evaluations) {

    public record ModelVersionSummary(
            UUID id,
            String version,
            String algorithm,
            boolean active,
            double decisionThreshold,
            Instant createdAt) {}

    public record ConfusionMatrix(
            List<String> labels,
            String positiveClass,
            List<List<Long>> matrix,
            long truePositive,
            long falseNegative,
            long falsePositive,
            long trueNegative) {}

    public record DerivedMetrics(
            Double accuracy,
            Double precision,
            Double recall,
            Double f1Score,
            Double macroF1,
            Double weightedF1,
            Double balancedAccuracy,
            Double specificity,
            Double falsePositiveRate,
            Double falseNegativeRate,
            Double rocAuc,
            Double prAuc) {}

    public record PerClassMetric(
            String label,
            Double precision,
            Double recall,
            Double f1Score,
            long support) {}

    public record ProtocolSummary(
            String partition,
            Integer randomSeed,
            Long trainRows,
            Long validationRows,
            Long testRows,
            String groupColumn,
            String calibrationMethod,
            Map<String, Object> calibrationMetrics) {}

    public record EvaluationRecord(
            UUID evaluationId,
            UUID modelVersionId,
            String modelVersion,
            String datasetName,
            String datasetVersion,
            String splitStrategy,
            double decisionThreshold,
            Instant evaluatedAt,
            long totalEvaluated,
            ConfusionMatrix confusionMatrix,
            DerivedMetrics metrics,
            List<PerClassMetric> perClass,
            ProtocolSummary protocol,
            List<String> limitations) {}
}
