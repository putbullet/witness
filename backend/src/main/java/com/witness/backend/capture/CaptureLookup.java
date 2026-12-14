package com.witness.backend.capture;

import java.util.UUID;
import java.util.Optional;

/** Metadata exposed to modules that submit analyses. */
public interface CaptureLookup {
    Optional<CaptureMetadata> find(UUID captureId);

    /** Stored-file metadata for a previously admitted capture; never exposed to the browser. */
    Optional<CaptureProcessingMetadata> findForProcessing(UUID captureId);

    record CaptureMetadata(UUID id, UUID ownerId, boolean available, boolean deleted) {}

    record CaptureProcessingMetadata(UUID id, boolean available, boolean deleted,
            String storageKey, long sizeBytes, String sha256) {}
}
