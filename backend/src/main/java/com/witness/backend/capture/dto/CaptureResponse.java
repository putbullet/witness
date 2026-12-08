package com.witness.backend.capture.dto;

import com.witness.backend.capture.model.Capture;
import com.witness.backend.capture.model.CaptureFormat;
import com.witness.backend.capture.model.CaptureStatus;
import java.time.Instant;
import java.util.UUID;

/** Public capture metadata; storage keys and owner identifiers are kept private. */
public record CaptureResponse(
        UUID id,
        String originalFilename,
        CaptureFormat format,
        long sizeBytes,
        String sha256,
        CaptureStatus status,
        Instant createdAt,
        CaptureValidationDetails validation) {

    public static CaptureResponse from(Capture capture) {
        return new CaptureResponse(
                capture.getId(),
                capture.getOriginalFilename(),
                capture.getFileFormat(),
                capture.getSizeBytes(),
                capture.getSha256(),
                capture.getStatus(),
                capture.getCreatedAt(),
                CaptureValidationDetails.from(capture));
    }
}
