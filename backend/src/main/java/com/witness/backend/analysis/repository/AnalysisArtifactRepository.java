package com.witness.backend.analysis.repository;

import java.util.List;
import java.util.UUID;
import com.witness.backend.analysis.model.AnalysisArtifact;
import org.springframework.data.jpa.repository.JpaRepository;

/** Persistence operations for metadata about generated analysis files. */
public interface AnalysisArtifactRepository extends JpaRepository<AnalysisArtifact, UUID> {

    /**
     * Lists retained artifacts for an analysis, newest first.
     *
     * @param analysisId analysis identifier
     * @return artifacts that have not been logically deleted
     */
    List<AnalysisArtifact> findAllByAnalysisIdAndDeletedAtIsNullOrderByCreatedAtDesc(UUID analysisId);
}
