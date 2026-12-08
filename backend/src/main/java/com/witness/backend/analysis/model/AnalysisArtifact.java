package com.witness.backend.analysis.model;

import jakarta.persistence.Column;
import jakarta.persistence.Entity;
import jakarta.persistence.EnumType;
import jakarta.persistence.Enumerated;
import jakarta.persistence.Id;
import jakarta.persistence.Table;
import java.time.Instant;
import java.util.Locale;
import java.util.Objects;
import java.util.UUID;

/**
 * Stores metadata for a file generated during an analysis.
 *
 * <p>Artifact bytes live in the results Docker volume. This entity retains a
 * relative storage key, size, digest, and kind; the unique analysis-kind pair
 * permits at most one artifact of each kind for an analysis.
 *
 * @see ArtifactKind
 * @see Analysis
 */
@Entity
@Table(name = "analysis_artifacts")
public class AnalysisArtifact {

    @Id
    @Column(name = "id", nullable = false, updatable = false)
    private UUID id;

    @Column(name = "analysis_id", nullable = false, updatable = false)
    private UUID analysisId;

    @Enumerated(EnumType.STRING)
    @Column(name = "kind", nullable = false, length = 20)
    private ArtifactKind kind;

    @Column(name = "storage_key", nullable = false, unique = true, columnDefinition = "text")
    private String storageKey;

    @Column(name = "size_bytes", nullable = false)
    private long sizeBytes;

    @Column(name = "sha256", nullable = false, length = 64)
    private String sha256;

    @Column(name = "created_at", nullable = false, updatable = false)
    private Instant createdAt;

    @Column(name = "deleted_at", nullable = true)
    private Instant deletedAt;

    /** Required by JPA. Use the public constructor to register a generated file. */
    protected AnalysisArtifact() {
    }

    /**
     * Registers an analysis artifact without storing its file contents in PostgreSQL.
     *
     * @param analysisId parent analysis identifier
     * @param kind artifact category
     * @param storageKey relative path within the results volume
     * @param sizeBytes file size; an empty file is permitted
     * @param sha256 64-character hexadecimal SHA-256 digest
     * @throws NullPointerException if a required value is {@code null}
     * @throws IllegalArgumentException if the key or digest is invalid
     */
    public AnalysisArtifact(UUID analysisId, ArtifactKind kind, String storageKey, long sizeBytes, String sha256) {
        if (sizeBytes < 0) {
            throw new IllegalArgumentException("sizeBytes must not be negative");
        }
        this.id = UUID.randomUUID();
        this.analysisId = Objects.requireNonNull(analysisId, "analysisId");
        this.kind = Objects.requireNonNull(kind, "kind");
        this.storageKey = requireRelativeKey(storageKey);
        this.sizeBytes = sizeBytes;
        this.sha256 = normalizeSha256(sha256);
        this.createdAt = Instant.now();
    }

    /**
     * Marks the artifact as logically deleted while retaining its metadata.
     *
     * @param deletedAt time at which logical deletion occurred
     * @throws NullPointerException if {@code deletedAt} is {@code null}
     */
    public void markDeleted(Instant deletedAt) {
        this.deletedAt = Objects.requireNonNull(deletedAt, "deletedAt");
    }

    public UUID getId() {
        return id;
    }

    public UUID getAnalysisId() {
        return analysisId;
    }

    public ArtifactKind getKind() {
        return kind;
    }

    public String getStorageKey() {
        return storageKey;
    }

    public long getSizeBytes() {
        return sizeBytes;
    }

    public String getSha256() {
        return sha256;
    }

    public Instant getCreatedAt() {
        return createdAt;
    }

    public Instant getDeletedAt() {
        return deletedAt;
    }

    private static String requireRelativeKey(String storageKey) {
        String value = Objects.requireNonNull(storageKey, "storageKey");
        if (value.isBlank() || value.startsWith("/") || value.matches("(^|.*/)\\.\\.(/.*|$)")) {
            throw new IllegalArgumentException("storageKey must be a relative path without parent segments");
        }
        return value;
    }

    private static String normalizeSha256(String sha256) {
        String value = Objects.requireNonNull(sha256, "sha256").toLowerCase(Locale.ROOT);
        if (!value.matches("[0-9a-f]{64}")) {
            throw new IllegalArgumentException("sha256 must contain 64 hexadecimal characters");
        }
        return value;
    }
}
