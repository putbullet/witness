package com.witness.backend.capture.storage;

/** Metadata calculated while a capture is written to the capture volume. */
public record StoredCaptureFile(String storageKey, long sizeBytes, String sha256) {
}
