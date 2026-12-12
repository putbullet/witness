package com.witness.backend.modelregistry.repository;

import java.util.List;
import java.util.UUID;
import com.witness.backend.modelregistry.model.ModelEvaluation;
import org.springframework.data.jpa.repository.JpaRepository;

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
}
