package com.witness.backend.analysis.dto;

/** Safe error body for analysis submission. */
public record AnalysisErrorResponse(String code, String message) {}
