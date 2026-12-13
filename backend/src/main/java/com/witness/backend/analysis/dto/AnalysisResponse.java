package com.witness.backend.analysis.dto;

import com.witness.backend.analysis.model.Analysis;
import com.witness.backend.analysis.model.AnalysisStatus;
import io.swagger.v3.oas.annotations.media.Schema;
import java.time.Instant;
import java.util.UUID;

@Schema(description = "Accepted asynchronous analysis; no result is available yet.",
        requiredProperties = {"id", "captureId", "status", "createdAt"})
public record AnalysisResponse(
        @Schema(description = "Analysis UUID.", example = "9a31c87e-6e35-4d2b-b5ea-27b11db7e749") UUID id,
        @Schema(description = "Submitted capture UUID.", example = "550e8400-e29b-41d4-a716-446655440000") UUID captureId,
        @Schema(description = "Always PENDING in the 202 response.", example = "PENDING") AnalysisStatus status,
        @Schema(description = "Creation instant in UTC.", example = "2026-12-13T12:00:00Z") Instant createdAt) {
    public static AnalysisResponse from(Analysis analysis) {
        return new AnalysisResponse(analysis.getId(), analysis.getCaptureId(),
                analysis.getStatus(), analysis.getCreatedAt());
    }
}
