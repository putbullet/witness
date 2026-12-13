package com.witness.backend.capture.dto;

import com.witness.backend.capture.model.Capture;
import io.swagger.v3.oas.annotations.media.Schema;
import java.time.Instant;

/** Safe validation metadata returned only with an owner's capture response. */
@Schema(description = "Validation progress and outcome; outcome fields are null until available.",
        requiredProperties = {"attemptCount", "completedAt", "parserVersion", "packetCount",
                "errorCode", "retryable"})
public record CaptureValidationDetails(
        int attemptCount,
        @Schema(nullable = true) Instant completedAt,
        @Schema(nullable = true) String parserVersion,
        @Schema(nullable = true) Long packetCount,
        @Schema(nullable = true) String errorCode,
        @Schema(nullable = true) Boolean retryable) {

    public static CaptureValidationDetails from(Capture capture) {
        return new CaptureValidationDetails(
                capture.getValidationAttemptCount(),
                capture.getValidationCompletedAt(),
                capture.getValidationParserVersion(),
                capture.getValidationPacketCount(),
                capture.getValidationErrorCode(),
                capture.getValidationRetryable());
    }
}
