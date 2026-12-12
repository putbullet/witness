package com.witness.backend.analysis.dto;

import com.witness.backend.analysis.model.Analysis;
import com.witness.backend.analysis.model.AnalysisStatus;
import java.time.Instant;
import java.util.UUID;

public record AnalysisResponse(UUID id, UUID captureId, AnalysisStatus status, Instant createdAt) {
    public static AnalysisResponse from(Analysis analysis) {
        return new AnalysisResponse(analysis.getId(), analysis.getCaptureId(),
                analysis.getStatus(), analysis.getCreatedAt());
    }
}
