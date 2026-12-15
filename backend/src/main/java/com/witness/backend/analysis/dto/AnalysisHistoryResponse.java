package com.witness.backend.analysis.dto;

import com.witness.backend.analysis.model.AnalysisStatus;
import java.time.Instant;
import java.util.List;
import java.util.UUID;

public record AnalysisHistoryResponse(int page, boolean hasNext, List<Entry> analyses) {
    public record Entry(UUID id, UUID captureId, String captureName, Instant createdAt, AnalysisStatus status) {}
}
