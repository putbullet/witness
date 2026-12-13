package com.witness.backend.capture.dto;

import io.swagger.v3.oas.annotations.media.Schema;

/** Safe error body returned by capture endpoints. */
@Schema(description = "Safe capture error; security failures use the same shape.",
        requiredProperties = {"code", "message"})
public record CaptureErrorResponse(
        @Schema(example = "CAPTURE_NOT_FOUND") String code,
        @Schema(example = "The requested capture was not found.") String message) {
}
