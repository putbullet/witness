package com.witness.backend.analysis.dto;

import com.witness.backend.analysis.model.AnalysisStatus;
import java.time.Instant;
import java.util.List;
import java.util.UUID;

/** Platform-wide job metadata for administrator supervision. */
public record AdminAnalysisHistoryResponse(int page, boolean hasNext, List<AdminAnalysisJob> analyses) {
    public record AdminAnalysisJob(UUID id, Instant createdAt, AnalysisStatus status) {}
}
