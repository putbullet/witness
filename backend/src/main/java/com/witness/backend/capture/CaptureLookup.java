package com.witness.backend.capture;

import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.UUID;

/** Metadata exposed to modules that submit analyses. */
public interface CaptureLookup {
    Optional<CaptureMetadata> find(UUID captureId);

    /** Stored-file metadata for a previously admitted capture; never exposed to the browser. */
    Optional<CaptureProcessingMetadata> findForProcessing(UUID captureId);

    /** Display names for the owner's history, including captures that have since been deleted. */
    Map<UUID, String> findNamesForOwner(UUID ownerId, List<UUID> captureIds);

    record CaptureMetadata(UUID id, UUID ownerId, boolean available, boolean deleted) {}

    record CaptureProcessingMetadata(UUID id, boolean available, boolean deleted,
            String storageKey, long sizeBytes, String sha256) {}
}
