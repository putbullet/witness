package com.witness.backend.capture;

import java.util.UUID;
import java.util.Optional;

/** Metadata exposed to modules that submit analyses. */
public interface CaptureLookup {
    Optional<CaptureMetadata> find(UUID captureId);

    record CaptureMetadata(UUID id, UUID ownerId, boolean available, boolean deleted) {}
}
