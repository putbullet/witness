package com.witness.backend.capture.dto;

/** Internal FastAPI result; contains no packet payloads or filesystem details. */
public record CaptureValidationResponse(
        boolean valid,
        String parserVersion,
        Long packetCount,
        String errorCode,
        boolean retryable) {

    public static CaptureValidationResponse infrastructureFailure(String errorCode) {
        return new CaptureValidationResponse(false, null, null, errorCode, true);
    }
}
