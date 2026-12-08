package com.witness.backend.capture.dto;

/** Safe error body returned by capture endpoints. */
public record CaptureErrorResponse(String code, String message) {
}
