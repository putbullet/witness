package com.witness.backend.capture.model;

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
 * Represents metadata for a PCAP or PCAPNG file uploaded by a WITNESS user.
 *
 * <p>The capture module stores the relative file key and integrity metadata;
 * the physical bytes remain in the captures Docker volume. A capture belongs
 * to one user and may be referenced by multiple analyses. Its owner is stored
 * as a UUID to keep this module independent from the identity entity.
 *
 * @see CaptureFormat
 * @see CaptureStatus
 */
@Entity
@Table(name = "captures")
public class Capture {

    @Id
    @Column(name = "id", nullable = false, updatable = false)
    private UUID id;

    @Column(name = "owner_id", nullable = false, updatable = false)
    private UUID ownerId;

    @Column(name = "original_filename", nullable = false, length = 255)
    private String originalFilename;

    @Enumerated(EnumType.STRING)
    @Column(name = "file_format", nullable = false, length = 10)
    private CaptureFormat fileFormat;

    @Column(name = "storage_key", nullable = false, unique = true, columnDefinition = "text")
    private String storageKey;

    @Column(name = "size_bytes", nullable = false)
    private long sizeBytes;

    @Column(name = "sha256", nullable = false, length = 64)
    private String sha256;

    @Enumerated(EnumType.STRING)
    @Column(name = "status", nullable = false, length = 20)
    private CaptureStatus status;

    @Column(name = "created_at", nullable = false, updatable = false)
    private Instant createdAt;

    @Column(name = "deleted_at", nullable = true)
    private Instant deletedAt;

    @Column(name = "validation_attempt_count", nullable = false)
    private int validationAttemptCount;

    @Column(name = "validation_started_at")
    private Instant validationStartedAt;

    @Column(name = "validation_lease_until")
    private Instant validationLeaseUntil;

    @Column(name = "validation_next_attempt_at")
    private Instant validationNextAttemptAt;

    @Column(name = "validation_completed_at")
    private Instant validationCompletedAt;

    @Column(name = "validation_parser_version", length = 64)
    private String validationParserVersion;

    @Column(name = "validation_packet_count")
    private Long validationPacketCount;

    @Column(name = "validation_error_code", length = 64)
    private String validationErrorCode;

    @Column(name = "validation_retryable")
    private Boolean validationRetryable;

    /** Required by JPA. Use the public constructor when registering a new file. */
    protected Capture() {
    }

    /**
     * Registers a pending capture and assigns its UUID in the application.
     *
     * @param ownerId identifier of the user who owns the capture
     * @param originalFilename name supplied with the uploaded file
     * @param fileFormat PCAP or PCAPNG format
     * @param storageKey relative key inside the captures volume
     * @param sizeBytes file size, which must be positive
     * @param sha256 64-character hexadecimal file digest
     * @throws NullPointerException if a required value is {@code null}
     * @throws IllegalArgumentException if size, digest, or storage key is invalid
     */
    public Capture(
            UUID ownerId,
            String originalFilename,
            CaptureFormat fileFormat,
            String storageKey,
            long sizeBytes,
            String sha256) {
        if (sizeBytes <= 0) {
            throw new IllegalArgumentException("sizeBytes must be greater than zero");
        }
        this.id = UUID.randomUUID();
        this.ownerId = Objects.requireNonNull(ownerId, "ownerId");
        this.originalFilename = Objects.requireNonNull(originalFilename, "originalFilename");
        this.fileFormat = Objects.requireNonNull(fileFormat, "fileFormat");
        this.storageKey = requireRelativeKey(storageKey);
        this.sizeBytes = sizeBytes;
        this.sha256 = normalizeSha256(sha256);
        this.status = CaptureStatus.PENDING_VALIDATION;
        this.createdAt = Instant.now();
    }

    /**
     * Marks this capture deleted without removing its database row or file.
     *
     * @param deletedAt time at which the logical deletion occurred
     * @throws NullPointerException if {@code deletedAt} is {@code null}
     * @throws IllegalStateException if the capture is already deleted
     */
    public void markDeleted(Instant deletedAt) {
        Objects.requireNonNull(deletedAt, "deletedAt");
        if (status == CaptureStatus.DELETED) {
            throw new IllegalStateException("Capture is already deleted");
        }
        status = CaptureStatus.DELETED;
        this.deletedAt = deletedAt;
        validationStartedAt = null;
        validationLeaseUntil = null;
        validationNextAttemptAt = null;
    }

    public UUID getId() {
        return id;
    }

    public UUID getOwnerId() {
        return ownerId;
    }

    public String getOriginalFilename() {
        return originalFilename;
    }

    public CaptureFormat getFileFormat() {
        return fileFormat;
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

    public CaptureStatus getStatus() {
        return status;
    }

    public Instant getCreatedAt() {
        return createdAt;
    }

    public Instant getDeletedAt() {
        return deletedAt;
    }

    public int getValidationAttemptCount() {
        return validationAttemptCount;
    }

    public Instant getValidationCompletedAt() {
        return validationCompletedAt;
    }

    public String getValidationParserVersion() {
        return validationParserVersion;
    }

    public Long getValidationPacketCount() {
        return validationPacketCount;
    }

    public String getValidationErrorCode() {
        return validationErrorCode;
    }

    public Boolean getValidationRetryable() {
        return validationRetryable;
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
