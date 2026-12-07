package com.witness.backend.explanation;

import java.util.UUID;
import org.springframework.data.jpa.repository.JpaRepository;

/** Persistence operations for an analysis's optional aggregate importance result. */
public interface AnalysisFeatureImportanceRepository
        extends JpaRepository<AnalysisFeatureImportance, UUID> {
}
