package com.witness.backend.analysis.dto;

import io.swagger.v3.oas.annotations.media.Schema;

/** Safe error body for analysis submission. */
@Schema(description = "Safe analysis error; security and CSRF failures can have a different body.",
        requiredProperties = {"code", "message"})
public record AnalysisErrorResponse(
        @Schema(example = "DUPLICATE_ANALYSIS") String code,
        @Schema(example = "An analysis is already open for this capture.") String message) {}
