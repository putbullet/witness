package com.witness.backend.analysis.controller;

import com.witness.backend.analysis.dto.AnalysisRequest;
import com.witness.backend.analysis.dto.AnalysisResponse;
import com.witness.backend.analysis.service.AnalysisSubmissionService;
import com.witness.backend.identity.AuthenticatedUser;
import io.swagger.v3.oas.annotations.Operation;
import io.swagger.v3.oas.annotations.Parameter;
import io.swagger.v3.oas.annotations.media.Content;
import io.swagger.v3.oas.annotations.media.Schema;
import io.swagger.v3.oas.annotations.responses.ApiResponse;
import io.swagger.v3.oas.annotations.responses.ApiResponses;
import io.swagger.v3.oas.annotations.tags.Tag;
import jakarta.validation.Valid;
import org.springframework.http.ResponseEntity;
import org.springframework.security.core.annotation.AuthenticationPrincipal;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestBody;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RestController;

/** Accepts an analysis request for later worker processing. */
@RestController
@RequestMapping("/api/analyses")
@Tag(name = "Analyses", description = "Asynchronous intrusion analysis requests; USER role and capture ownership required.")
public class AnalysisController {
    private final AnalysisSubmissionService submissions;

    public AnalysisController(AnalysisSubmissionService submissions) {
        this.submissions = submissions;
    }

    @PostMapping
    @Operation(summary = "Queue an analysis", description = "Persists PENDING and returns immediately. Execution and results are asynchronous.")
    @ApiResponses({
            @ApiResponse(responseCode = "202", description = "Analysis queued"),
            @ApiResponse(responseCode = "400", description = "Invalid request",
                    content = @Content(schema = @Schema(implementation = com.witness.backend.analysis.dto.AnalysisErrorResponse.class))),
            @ApiResponse(responseCode = "401", description = "Session required",
                    content = @Content(schema = @Schema(implementation = com.witness.backend.analysis.dto.AnalysisErrorResponse.class))),
            @ApiResponse(responseCode = "403", description = "USER role, active account and CSRF required",
                    content = @Content(schema = @Schema(implementation = com.witness.backend.analysis.dto.AnalysisErrorResponse.class))),
            @ApiResponse(responseCode = "404", description = "Capture missing, deleted or owned by another user",
                    content = @Content(schema = @Schema(implementation = com.witness.backend.analysis.dto.AnalysisErrorResponse.class))),
            @ApiResponse(responseCode = "409", description = "Capture unavailable or open analysis already exists",
                    content = @Content(schema = @Schema(implementation = com.witness.backend.analysis.dto.AnalysisErrorResponse.class))),
            @ApiResponse(responseCode = "503", description = "No active evaluated model",
                    content = @Content(schema = @Schema(implementation = com.witness.backend.analysis.dto.AnalysisErrorResponse.class))),
            @ApiResponse(responseCode = "500", description = "Analysis persistence unavailable",
                    content = @Content(schema = @Schema(implementation = com.witness.backend.analysis.dto.AnalysisErrorResponse.class)))
    })
    public ResponseEntity<AnalysisResponse> submit(@Valid @RequestBody AnalysisRequest request,
            @Parameter(hidden = true) @AuthenticationPrincipal AuthenticatedUser user) {
        return ResponseEntity.accepted().body(submissions.submit(request, user));
    }
}
