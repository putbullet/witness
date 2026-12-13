package com.witness.backend.analysis.dto;

import com.witness.backend.analysis.PredictionLabel;
import com.witness.backend.analysis.model.FlowPrediction;
import java.util.List;
import java.util.UUID;

public record AnalysisResultsResponse(UUID analysisId, int page, int totalPages,
        List<ObservationResult> predictions) {

    public record ObservationResult(long flowIndex, PredictionLabel canonicalLabel,
            String predictedClass, Double confidence) {
        public static ObservationResult from(FlowPrediction prediction) {
            return new ObservationResult(prediction.getFlowIndex(), prediction.getPredictedLabel(),
                    prediction.getPredictedClass(), prediction.getConfidence());
        }
    }
}
