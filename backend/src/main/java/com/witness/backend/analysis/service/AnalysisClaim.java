package com.witness.backend.analysis.service;

import java.time.Instant;
import java.util.UUID;

/** Immutable claim used to reject results from stale workers. */
public record AnalysisClaim(UUID id, UUID captureId, UUID modelVersionId,
        long statusVersion, Instant deadlineAt) {}
