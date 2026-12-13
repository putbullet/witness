package com.witness.backend.capture.dto;

import com.witness.backend.capture.model.Capture;
import com.witness.backend.capture.model.CaptureFormat;
import com.witness.backend.capture.model.CaptureStatus;
import io.swagger.v3.oas.annotations.media.Schema;
import java.time.Instant;
import java.util.UUID;

/** Public capture metadata; storage keys and owner identifiers are kept private. */
@Schema(description = "Owned capture metadata; no storage key or packet payload.",
        requiredProperties = {"id", "originalFilename", "format", "sizeBytes", "sha256",
                "status", "createdAt", "validation"})
public record CaptureResponse(
        @Schema(example = "550e8400-e29b-41d4-a716-446655440000") UUID id,
        @Schema(example = "sample.pcap") String originalFilename,
        CaptureFormat format,
        @Schema(description = "Stored file size in bytes.", example = "2048") long sizeBytes,
        @Schema(description = "SHA-256 of the stored file.") String sha256,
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
