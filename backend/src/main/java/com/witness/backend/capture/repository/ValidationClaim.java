package com.witness.backend.capture.repository;

import java.util.UUID;

/** Capture metadata and attempt number owned by one validation claim. */
public record ValidationClaim(UUID id, String storageKey, long sizeBytes, String sha256, int attemptCount) {
}
