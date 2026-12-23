package com.witness.backend.analysis.repository;

import com.witness.backend.analysis.PredictionLabel;
import com.witness.backend.analysis.model.FlowPrediction;
import java.util.List;
import java.util.UUID;
import org.springframework.data.domain.Page;
import org.springframework.data.domain.Pageable;
import org.springframework.data.jpa.repository.JpaRepository;
import org.springframework.data.jpa.repository.Query;

/** Persistence operations for individually stored flow classifications. */
public interface FlowPredictionRepository extends JpaRepository<FlowPrediction, Long> {

    java.util.Optional<FlowPrediction> findByAnalysisIdAndObservationId(UUID analysisId, String observationId);

    @Query(value = """
            select p.* from flow_predictions p
            where p.analysis_id = :analysisId and (:label = 'ALL' or p.predicted_label = :label)
              and (strpos(lower(p.observation_id), lower(:term)) > 0
                or strpos(lower(host(p.source_ip)), lower(:term)) > 0
                or strpos(lower(host(p.destination_ip)), lower(:term)) > 0)
            order by p.flow_index
            """, nativeQuery = true)
    Page<FlowPrediction> search(UUID analysisId, String label, String term, Pageable pageable);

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
