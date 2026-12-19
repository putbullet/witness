package com.witness.backend.capture.service;

/** Allowlisted validation outcomes safe to persist and expose to capture owners. */
public enum CaptureValidationErrorCode {
    EMPTY_CAPTURE(true, false),
    MALFORMED_CAPTURE(true, false),
    PACKET_LIMIT_EXCEEDED(true, false),
    FILE_SIZE_MISMATCH(true, false),
    SHA256_MISMATCH(true, false),
    CAPTURE_FILE_UNAVAILABLE(false, true),
    VALIDATION_INTERRUPTED(false, true),
    ENGINE_UNAVAILABLE(false, true),
    ENGINE_INVALID_RESPONSE(false, true),
    ENGINE_AUTHENTICATION_FAILED(false, false),
    INVALID_STORAGE_KEY(false, false);

    private final boolean contentFailure;
    private final boolean retryable;

    CaptureValidationErrorCode(boolean contentFailure, boolean retryable) {
        this.contentFailure = contentFailure;
        this.retryable = retryable;
    }

    public boolean isContentFailure() {
        return contentFailure;
    }

    public boolean isRetryable() {
        return retryable;
    }

    public static CaptureValidationErrorCode fromEngine(String code) {
        try {
            return CaptureValidationErrorCode.valueOf(code);
        } catch (IllegalArgumentException | NullPointerException exception) {
            return ENGINE_INVALID_RESPONSE;
        }
    }
}
