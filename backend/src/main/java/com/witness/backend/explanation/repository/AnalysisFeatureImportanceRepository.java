package com.witness.backend.explanation.repository;

import java.util.UUID;
import com.witness.backend.explanation.model.AnalysisFeatureImportance;
import org.springframework.data.jpa.repository.JpaRepository;

/** Persistence operations for an analysis's optional aggregate importance result. */
public interface AnalysisFeatureImportanceRepository
        extends JpaRepository<AnalysisFeatureImportance, UUID> {
}
