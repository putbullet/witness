package com.witness.backend.analysis.repository;

import java.util.List;
import java.util.Optional;
import java.util.UUID;
import com.witness.backend.analysis.model.AnalysisEvent;
import com.witness.backend.analysis.model.AnalysisEventId;
import org.springframework.data.repository.Repository;

/** Persistence operations for ordered analysis status history. */
public interface AnalysisEventRepository extends Repository<AnalysisEvent, AnalysisEventId> {

    /**
     * Stores a lifecycle event under its composite, ordered identifier.
     *
     * @param event immutable event to store
     * @return the persisted event
     */
    AnalysisEvent save(AnalysisEvent event);

    void flush();

    /**
     * Looks up one status event by its composite identifier.
     *
     * @param id composite event identifier
     * @return the matching event, if present
     */
    Optional<AnalysisEvent> findById(AnalysisEventId id);

    /**
     * Lists one analysis's events in lifecycle order.
     *
     * @param analysisId analysis identifier
     * @return events ordered by embedded status version
     */
    List<AnalysisEvent> findAllByIdAnalysisIdOrderByIdStatusVersion(UUID analysisId);
}
