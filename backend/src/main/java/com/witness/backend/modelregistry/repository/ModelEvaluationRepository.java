package com.witness.backend.modelregistry.repository;

import java.util.List;
import java.util.UUID;
import com.witness.backend.modelregistry.model.ModelEvaluation;
import org.springframework.data.jpa.repository.JpaRepository;
import org.springframework.data.jpa.repository.Query;

/** Persistence operations for the scientific evaluation history of model versions. */
public interface ModelEvaluationRepository extends JpaRepository<ModelEvaluation, UUID> {

    boolean existsByModelVersionId(UUID modelVersionId);

    /**
     * Lists evaluations for a model from newest to oldest.
     *
     * @param modelVersionId model version identifier
     * @return evaluations ordered by evaluation time descending
     */
    List<ModelEvaluation> findAllByModelVersionIdOrderByEvaluatedAtDesc(UUID modelVersionId);

    /** @return persisted evaluation counts grouped by model version ID to avoid N+1 queries */
    @Query("select e.modelVersionId, count(e) from ModelEvaluation e group by e.modelVersionId")
    List<Object[]> countGroupedByModelVersion();
}
