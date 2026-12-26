package com.witness.backend.analysis.controller;

import com.witness.backend.analysis.dto.AdminAnalysisHistoryResponse;
import com.witness.backend.analysis.dto.AnalysisErrorResponse;
import com.witness.backend.analysis.service.AnalysisHistoryReader;
import com.witness.backend.identity.AuthenticatedUser;
import io.swagger.v3.oas.annotations.Operation;
import io.swagger.v3.oas.annotations.Parameter;
import io.swagger.v3.oas.annotations.media.Content;
import io.swagger.v3.oas.annotations.media.Schema;
import io.swagger.v3.oas.annotations.responses.ApiResponse;
import jakarta.validation.constraints.Max;
import jakarta.validation.constraints.Min;
import org.springframework.context.annotation.Profile;
import org.springframework.http.CacheControl;
import org.springframework.http.ResponseEntity;
import org.springframework.security.core.annotation.AuthenticationPrincipal;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RequestParam;
import org.springframework.web.bind.annotation.RestController;

@RestController
@Profile("!init")
@RequestMapping("/api/admin/analyses")
public class AdminAnalysisHistoryController {
    private final AnalysisHistoryReader history;

    public AdminAnalysisHistoryController(AnalysisHistoryReader history) {
        this.history = history;
    }

    @GetMapping
    @Operation(operationId = "listPlatformAnalysisHistory", summary = "List platform analysis jobs for administrators",
            description = "Returns up to 25 entries containing the analysis ID, request time and job status.")
    @ApiResponse(responseCode = "200", description = "Platform analysis history")
    @ApiResponse(responseCode = "400", description = "Invalid page",
            content = @Content(schema = @Schema(implementation = AnalysisErrorResponse.class)))
    @ApiResponse(responseCode = "401", description = "Session required", content = @Content)
    @ApiResponse(responseCode = "403", description = "Active ADMIN account required", content = @Content)
    public ResponseEntity<AdminAnalysisHistoryResponse> list(
            @Parameter(description = "Zero-based page, newest requests first")
            @RequestParam(defaultValue = "0") @Min(0) @Max(AnalysisHistoryReader.MAX_PAGE) int page,
            @Parameter(hidden = true) @AuthenticationPrincipal AuthenticatedUser user) {
        return ResponseEntity.ok().cacheControl(CacheControl.noStore()).body(history.listForAdmin(page, user));
    }
}
