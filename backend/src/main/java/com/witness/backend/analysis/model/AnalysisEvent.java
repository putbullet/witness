package com.witness.backend.analysis.model;

import jakarta.persistence.Column;
import jakarta.persistence.EmbeddedId;
import jakarta.persistence.Entity;
import jakarta.persistence.EnumType;
import jakarta.persistence.Enumerated;
import jakarta.persistence.Table;
import java.time.Instant;
import java.util.Objects;
import java.util.UUID;

/**
 * An immutable record of one status change in an analysis lifecycle.
 *
 * <p>The composite identifier combines the analysis UUID and status version.
 * Event writes and updates to the current analysis state must be committed in
 * the same transaction by future lifecycle code.
 *
 * @see Analysis
 * @see AnalysisEventId
 */
@Entity
@Table(name = "analysis_events")
public class AnalysisEvent {

    @EmbeddedId
    private AnalysisEventId id;

    @Enumerated(EnumType.STRING)
    @Column(name = "status", nullable = false, length = 12)
    private AnalysisStatus status;

    @Column(name = "occurred_at", nullable = false, updatable = false)
    private Instant occurredAt;

    /** Required by JPA. Use the public constructor to record an event. */
    protected AnalysisEvent() {
    }

    /**
     * Creates a lifecycle event at a caller-supplied time.
     *
     * @param analysisId analysis whose status changed
     * @param statusVersion event order, beginning at zero
     * @param status status represented by this history row
     * @param occurredAt event timestamp
     * @throws NullPointerException if a required value is {@code null}
     */
    public AnalysisEvent(UUID analysisId, long statusVersion, AnalysisStatus status, Instant occurredAt) {
        this.id = new AnalysisEventId(analysisId, statusVersion);
        this.status = Objects.requireNonNull(status, "status");
        this.occurredAt = Objects.requireNonNull(occurredAt, "occurredAt");
    }

    public AnalysisEventId getId() {
        return id;
    }

    public AnalysisStatus getStatus() {
        return status;
    }

    public Instant getOccurredAt() {
        return occurredAt;
    }
}
