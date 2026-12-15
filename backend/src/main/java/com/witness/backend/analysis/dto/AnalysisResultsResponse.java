package com.witness.backend.analysis.dto;

import com.witness.backend.analysis.PredictionLabel;
import com.witness.backend.analysis.model.FlowPrediction;
import io.swagger.v3.oas.annotations.media.Schema;
import java.time.Instant;
import java.util.List;
import java.util.UUID;

@Schema(description = "One page of persisted predictions from a completed, owned analysis.",
        requiredProperties = {"analysisId", "page", "totalPages", "filter", "predictions",
                "captureId", "modelVersionId", "modelVersion", "totalFlows",
                "benignFlows", "maliciousFlows", "totalElements"})
public record AnalysisResultsResponse(UUID analysisId, int page, int totalPages, String filter,
        List<ObservationResult> predictions, UUID captureId, UUID modelVersionId,
        String modelVersion,
        @Schema(description = "Total classified observations across all pages.") long totalFlows,
        @Schema(description = "Persisted BENIGN predictions across all pages (Normal).") long benignFlows,
        @Schema(description = "Persisted MALICIOUS predictions across all pages (Suspicious model predictions).") long maliciousFlows,
        @Schema(description = "Prediction rows matching the filter across all pages.") long totalElements) {

    @Schema(description = "Persisted flow result. Detailed class and confidence may be unavailable on legacy rows.",
            requiredProperties = {"flowIndex", "canonicalLabel", "predictedClass", "confidence",
                    "observationId", "maliciousProbability", "sourceIp", "destinationIp",
                    "sourcePort", "destinationPort", "protocolNumber", "flowStartedAt"})
    public record ObservationResult(long flowIndex, PredictionLabel canonicalLabel,
            @Schema(nullable = true) String predictedClass,
            @Schema(nullable = true) Double confidence, String observationId,
            double maliciousProbability, @Schema(nullable = true) String sourceIp,
            @Schema(nullable = true) String destinationIp,
            @Schema(nullable = true) Integer sourcePort,
            @Schema(nullable = true) Integer destinationPort,
            @Schema(nullable = true) Short protocolNumber,
            @Schema(nullable = true) Instant flowStartedAt) {
        public static ObservationResult from(FlowPrediction prediction) {
            return new ObservationResult(prediction.getFlowIndex(), prediction.getPredictedLabel(),
                    prediction.getPredictedClass(), prediction.getConfidence(),
                    prediction.getObservationId(), prediction.getMaliciousProbability(),
                    prediction.getSourceIp() == null ? null : prediction.getSourceIp().getHostAddress(),
                    prediction.getDestinationIp() == null ? null : prediction.getDestinationIp().getHostAddress(),
                    prediction.getSourcePort(), prediction.getDestinationPort(),
                    prediction.getProtocolNumber(), prediction.getFlowStartedAt());
        }
    }
}
