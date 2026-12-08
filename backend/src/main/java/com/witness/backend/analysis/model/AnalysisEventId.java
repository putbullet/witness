package com.witness.backend.analysis.model;

import jakarta.persistence.Column;
import jakarta.persistence.Embeddable;
import java.io.Serial;
import java.io.Serializable;
import java.util.Objects;
import java.util.UUID;

/**
 * Composite key for one immutable analysis lifecycle event.
 *
 * <p>The analysis UUID groups events, while the non-negative status version
 * gives each event its stable order within that analysis.
 */
@Embeddable
public class AnalysisEventId implements Serializable {

    @Serial
    private static final long serialVersionUID = 1L;

    @Column(name = "analysis_id", nullable = false)
    private UUID analysisId;

    @Column(name = "status_version", nullable = false)
    private long statusVersion;

    /** Required by JPA for an embedded identifier. */
    protected AnalysisEventId() {
    }

    /**
     * Creates a composite event key.
     *
     * @param analysisId analysis owning the event
     * @param statusVersion event order within the analysis; must be non-negative
     * @throws NullPointerException if {@code analysisId} is {@code null}
     * @throws IllegalArgumentException if {@code statusVersion} is negative
     */
    public AnalysisEventId(UUID analysisId, long statusVersion) {
        if (statusVersion < 0) {
            throw new IllegalArgumentException("statusVersion must be non-negative");
        }
        this.analysisId = Objects.requireNonNull(analysisId, "analysisId");
        this.statusVersion = statusVersion;
    }

    public UUID getAnalysisId() {
        return analysisId;
    }

    public long getStatusVersion() {
        return statusVersion;
    }

    @Override
    public boolean equals(Object other) {
        if (this == other) {
            return true;
        }
        if (!(other instanceof AnalysisEventId that)) {
            return false;
        }
        return statusVersion == that.statusVersion && Objects.equals(analysisId, that.analysisId);
    }

    @Override
    public int hashCode() {
        return Objects.hash(analysisId, statusVersion);
    }
}
