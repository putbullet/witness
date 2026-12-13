package com.witness.backend.analysis.dto;

import com.witness.backend.analysis.PredictionLabel;
import com.witness.backend.analysis.model.FlowPrediction;
import java.time.Instant;
import java.util.List;
import java.util.UUID;

/** Completed results with the existing WIT-12 page and prediction contract. */
public record AnalysisResultsResponse(UUID analysisId, int page, int totalPages,
        List<ObservationResult> predictions, UUID captureId, UUID modelVersionId,
        String modelVersion, long totalFlows, long benignFlows, long maliciousFlows,
        long totalElements) {

    public record ObservationResult(long flowIndex, PredictionLabel canonicalLabel,
            String predictedClass, Double confidence, String observationId,
            double maliciousProbability, String sourceIp, String destinationIp,
            Integer sourcePort, Integer destinationPort, Short protocolNumber,
            Instant flowStartedAt) {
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
