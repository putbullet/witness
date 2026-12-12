package com.witness.backend.analysis.dto;

import jakarta.validation.constraints.NotNull;
import java.util.UUID;

public record AnalysisRequest(@NotNull UUID captureId) {}
