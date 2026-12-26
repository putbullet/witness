package com.witness.backend.reporting.dto;

/** Global account, capture, and analysis totals returned to administrators. */
public record StatisticsResponse(
        long active,
        long inactive,
        long waiting,
        long validating,
        long available,
        long rejected,
        long validationFailed,
        long deleted,
        long pending,
        long running,
        long completed,
        long failed,
        long normal,
        long suspicious) {}
