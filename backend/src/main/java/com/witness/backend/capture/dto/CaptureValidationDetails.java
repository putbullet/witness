package com.witness.backend.capture.dto;

import com.witness.backend.capture.model.Capture;
import java.time.Instant;

/** Safe validation metadata returned only with an owner's capture response. */
public record CaptureValidationDetails(
        int attemptCount,
        Instant completedAt,
        String parserVersion,
        Long packetCount,
        String errorCode,
        Boolean retryable) {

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
