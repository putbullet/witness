package com.witness.backend.analysis.repository;

import com.witness.backend.analysis.PredictionLabel;
import com.witness.backend.analysis.model.FlowPrediction;
import java.util.List;
import java.util.UUID;
import org.springframework.data.domain.Page;
import org.springframework.data.domain.Pageable;
import org.springframework.data.jpa.repository.JpaRepository;

/** Persistence operations for individually stored flow classifications. */
public interface FlowPredictionRepository extends JpaRepository<FlowPrediction, Long> {

    java.util.Optional<FlowPrediction> findByAnalysisIdAndObservationId(UUID analysisId, String observationId);

    long countByAnalysisId(UUID analysisId);

    long countByAnalysisIdAndPredictedLabel(UUID analysisId, PredictionLabel predictedLabel);

    /**
     * Retrieves a bounded page of an analysis's predictions in flow order.
     *
     * @param analysisId analysis identifier
     * @param pageable requested page and size
     * @return one page of predictions ordered by flow index
     */
    Page<FlowPrediction> findAllByAnalysisIdOrderByFlowIndex(UUID analysisId, Pageable pageable);

    Page<FlowPrediction> findAllByAnalysisIdAndPredictedLabelOrderByFlowIndex(
            UUID analysisId, PredictionLabel predictedLabel, Pageable pageable);

    /**
     * Lists predictions with a particular label in flow order.
     *
     * @param analysisId analysis identifier
     * @param predictedLabel desired classification label
     * @return matching predictions ordered by flow index
     */
    List<FlowPrediction> findAllByAnalysisIdAndPredictedLabelOrderByFlowIndex(
            UUID analysisId, PredictionLabel predictedLabel);
}
