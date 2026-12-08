package com.witness.backend.capture.service;

/** Server-owned capture metadata sent to the internal engine. */
public record CaptureEngineRequest(String storageKey, long sizeBytes, String sha256) {
}
