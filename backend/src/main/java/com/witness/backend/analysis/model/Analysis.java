package com.witness.backend.analysis.model;

import jakarta.persistence.Column;
import jakarta.persistence.Entity;
import jakarta.persistence.EnumType;
import jakarta.persistence.Enumerated;
import jakarta.persistence.Id;
import jakarta.persistence.Table;
import java.time.Instant;
import java.util.Objects;
import java.util.UUID;

/**
 * Represents a requested or completed network intrusion analysis.
 *
 * <p>The analysis module owns the lifecycle and stores UUID references to the
 * capture, requesting user, and model version. The database checks the critical
 * capture-owner pair so a user cannot analyze another user's capture. Creation
 * starts at {@link AnalysisStatus#PENDING} with status version zero.
 *
 * @see AnalysisEvent
 * @see AnalysisStatus
 */
@Entity
@Table(name = "analyses")
public class Analysis {

    @Id
    @Column(name = "id", nullable = false, updatable = false)
    private UUID id;

    @Column(name = "capture_id", nullable = false, updatable = false)
    private UUID captureId;

    @Column(name = "requested_by", nullable = false, updatable = false)
    private UUID requestedBy;

    @Column(name = "model_version_id", nullable = false, updatable = false)
    private UUID modelVersionId;

    @Enumerated(EnumType.STRING)
    @Column(name = "status", nullable = false, length = 12)
    private AnalysisStatus status;

    @Column(name = "status_version", nullable = false)
    private long statusVersion;

    @Column(name = "created_at", nullable = false, updatable = false)
    private Instant createdAt;

    @Column(name = "started_at", nullable = true)
    private Instant startedAt;

    @Column(name = "deadline_at", nullable = true)
    private Instant deadlineAt;

    @Column(name = "finished_at", nullable = true)
    private Instant finishedAt;

    @Column(name = "error_code", nullable = true, length = 80)
    private String errorCode;

    @Column(name = "error_message", nullable = true, length = 1000)
    private String errorMessage;

    @Column(name = "total_flows", nullable = true)
    private Long totalFlows;

    @Column(name = "benign_flows", nullable = true)
    private Long benignFlows;

    @Column(name = "malicious_flows", nullable = true)
    private Long maliciousFlows;

    /** Required by JPA. Use the public constructor to request an analysis. */
    protected Analysis() {
    }

    /**
     * Creates an analysis request in its initial pending state.
     *
     * @param captureId capture selected for analysis
     * @param requestedBy user requesting the analysis; must own the capture
     * @param modelVersionId immutable model version selected for this analysis
     * @param deadlineAt optional execution deadline, not earlier than creation
     * @throws NullPointerException if a required identifier is {@code null}
     * @throws IllegalArgumentException if the deadline precedes creation
     */
    public Analysis(UUID captureId, UUID requestedBy, UUID modelVersionId, Instant deadlineAt) {
        this.createdAt = Instant.now();
        if (deadlineAt != null && deadlineAt.isBefore(createdAt)) {
            throw new IllegalArgumentException("deadlineAt must not be earlier than creation");
        }
        this.id = UUID.randomUUID();
        this.captureId = Objects.requireNonNull(captureId, "captureId");
        this.requestedBy = Objects.requireNonNull(requestedBy, "requestedBy");
        this.modelVersionId = Objects.requireNonNull(modelVersionId, "modelVersionId");
        this.status = AnalysisStatus.PENDING;
        this.statusVersion = 0;
        this.deadlineAt = deadlineAt;
    }

    public void start(Instant at, Instant deadline) {
        if (status != AnalysisStatus.PENDING || at.isBefore(createdAt) || deadline.isBefore(at)) {
            throw new IllegalStateException("Analysis cannot start in its current state");
        }
        status = AnalysisStatus.RUNNING;
        statusVersion++;
        startedAt = at;
        deadlineAt = deadline;
    }

    public void complete(Instant at, long benign, long malicious) {
        requireRunning(at);
        if (benign < 0 || malicious < 0) {
            throw new IllegalArgumentException("Flow counts must be non-negative");
        }
        totalFlows = Math.addExact(benign, malicious);
        benignFlows = benign;
        maliciousFlows = malicious;
        status = AnalysisStatus.COMPLETED;
        statusVersion++;
        finishedAt = at;
    }

    public void fail(Instant at, String code) {
        requireRunning(at);
        if (code == null || code.isBlank() || code.length() > 80) {
            throw new IllegalArgumentException("Invalid failure code");
        }
        status = AnalysisStatus.FAILED;
        statusVersion++;
        finishedAt = at;
        errorCode = code;
        errorMessage = null;
    }

    private void requireRunning(Instant at) {
        if (status != AnalysisStatus.RUNNING || at.isBefore(startedAt)) {
            throw new IllegalStateException("Analysis is not running");
        }
    }

    public UUID getId() {
        return id;
    }

    public UUID getCaptureId() {
        return captureId;
    }

    public UUID getRequestedBy() {
        return requestedBy;
    }

    public UUID getModelVersionId() {
        return modelVersionId;
    }

    public AnalysisStatus getStatus() {
        return status;
    }

    public long getStatusVersion() {
        return statusVersion;
    }

    public Instant getCreatedAt() {
        return createdAt;
    }

    public Instant getStartedAt() {
        return startedAt;
    }

    public Instant getDeadlineAt() {
        return deadlineAt;
    }

    public Instant getFinishedAt() {
        return finishedAt;
    }

    public String getErrorCode() {
        return errorCode;
    }

    public String getErrorMessage() {
        return errorMessage;
    }

    public Long getTotalFlows() {
        return totalFlows;
    }

    public Long getBenignFlows() {
        return benignFlows;
    }

    public Long getMaliciousFlows() {
        return maliciousFlows;
    }
}
