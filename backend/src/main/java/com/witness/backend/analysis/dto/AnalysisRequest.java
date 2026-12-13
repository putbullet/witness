package com.witness.backend.analysis.dto;

import io.swagger.v3.oas.annotations.media.Schema;
import jakarta.validation.constraints.NotNull;
import java.util.UUID;

@Schema(description = "Request to queue one owned, AVAILABLE capture.")
public record AnalysisRequest(
        @NotNull
        @Schema(description = "Capture UUID; required and non-null.",
                example = "550e8400-e29b-41d4-a716-446655440000")
        UUID captureId) {}
