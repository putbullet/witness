package com.witness.backend.analysis.controller;

import com.witness.backend.analysis.dto.AnalysisErrorResponse;
import com.witness.backend.analysis.dto.AnalysisHistoryResponse;
import com.witness.backend.analysis.dto.AnalysisRequest;
import com.witness.backend.analysis.dto.AnalysisResponse;
import com.witness.backend.analysis.dto.AnalysisResultsResponse;
import com.witness.backend.analysis.service.AnalysisHistoryReader;
import com.witness.backend.analysis.service.AnalysisResultsReader;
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
import jakarta.validation.constraints.Max;
import jakarta.validation.constraints.Min;
import jakarta.servlet.http.HttpServletResponse;
import java.net.URLDecoder;
import java.nio.charset.StandardCharsets;
import java.util.UUID;
import org.springframework.web.bind.annotation.RequestHeader;
import org.springframework.http.HttpHeaders;
import org.springframework.http.MediaType;
import org.springframework.http.ResponseEntity;
import org.springframework.security.core.annotation.AuthenticationPrincipal;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PathVariable;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestParam;
import org.springframework.web.bind.annotation.RequestBody;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RestController;

/** Accepts analysis requests and serves the owner's history and completed results. */
@RestController
@RequestMapping("/api/analyses")
@Tag(name = "Analyses", description = "Asynchronous intrusion analysis requests; USER role and capture ownership required.")
public class AnalysisController {
    private final AnalysisSubmissionService submissions;
    private final AnalysisResultsReader results;
    private final AnalysisHistoryReader history;

    public AnalysisController(AnalysisSubmissionService submissions, AnalysisResultsReader results,
            AnalysisHistoryReader history) {
        this.submissions = submissions;
        this.results = results;
        this.history = history;
    }

    @GetMapping
    @Operation(summary = "List the signed-in user's analysis history",
            description = "Returns up to 25 entries per page, newest requests first.")
    @ApiResponses({
            @ApiResponse(responseCode = "200", description = "The signed-in user's analysis history"),
            @ApiResponse(responseCode = "400", description = "Invalid page",
                    content = @Content(schema = @Schema(implementation = AnalysisErrorResponse.class))),
            @ApiResponse(responseCode = "401", description = "Session required",
                    content = @Content(schema = @Schema(implementation = AnalysisErrorResponse.class))),
            @ApiResponse(responseCode = "403", description = "Active USER account required",
                    content = @Content(schema = @Schema(implementation = AnalysisErrorResponse.class)))
    })
    public AnalysisHistoryResponse history(
            @Parameter(description = "Zero-based page of analysis history")
            @RequestParam(defaultValue = "0") @Min(0) @Max(AnalysisHistoryReader.MAX_PAGE) int page,
            @RequestHeader(value = "X-Witness-Search", defaultValue = "") String search,
            HttpServletResponse response,
            @Parameter(hidden = true) @AuthenticationPrincipal AuthenticatedUser user) {
        return history.list(page, searchTerm(search, response), user);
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

    @GetMapping("/{analysisId}/results")
    @Operation(summary = "Read completed analysis results", description = "Returns 50 predictions per page to the analysis owner; filter is all, normal or suspicious.")
    @ApiResponses({
            @ApiResponse(responseCode = "200", description = "Completed predictions"),
            @ApiResponse(responseCode = "400", description = "Invalid analysis ID or page",
                    content = @Content(schema = @Schema(implementation = com.witness.backend.analysis.dto.AnalysisErrorResponse.class))),
            @ApiResponse(responseCode = "401", description = "Session required",
                    content = @Content(schema = @Schema(implementation = com.witness.backend.analysis.dto.AnalysisErrorResponse.class))),
            @ApiResponse(responseCode = "403", description = "USER role required",
                    content = @Content(schema = @Schema(implementation = com.witness.backend.analysis.dto.AnalysisErrorResponse.class))),
            @ApiResponse(responseCode = "404", description = "Analysis missing or owned by another user",
                    content = @Content(schema = @Schema(implementation = com.witness.backend.analysis.dto.AnalysisErrorResponse.class))),
            @ApiResponse(responseCode = "409", description = "Analysis not completed or results incomplete",
                    content = @Content(schema = @Schema(implementation = com.witness.backend.analysis.dto.AnalysisErrorResponse.class)))
    })
    public AnalysisResultsResponse results(
            @Parameter(description = "Analysis UUID") @PathVariable UUID analysisId,
            @Parameter(description = "Zero-based page of 50 predictions") @RequestParam(defaultValue = "0") int page,
            @Parameter(description = "all, normal or suspicious") @RequestParam(defaultValue = "all") String filter,
            @RequestHeader(value = "X-Witness-Search", defaultValue = "") String search,
            HttpServletResponse response,
            @Parameter(hidden = true) @AuthenticationPrincipal AuthenticatedUser user) {
        return results.byAnalysis(analysisId, page, filter, searchTerm(search, response), user);
    }

    @GetMapping(value = "/{analysisId}/results/export.csv", produces = "text/csv")
    @Operation(summary = "Export filtered completed predictions as CSV",
            description = "Exports every prediction matching the selected filter, in flow order, to the analysis owner.")
    @ApiResponses({
            @ApiResponse(responseCode = "200", description = "CSV file with a header and matching predictions"),
            @ApiResponse(responseCode = "400", description = "Invalid analysis ID or filter"),
            @ApiResponse(responseCode = "401", description = "Session required"),
            @ApiResponse(responseCode = "403", description = "USER role required"),
            @ApiResponse(responseCode = "404", description = "Analysis missing or owned by another user"),
            @ApiResponse(responseCode = "409", description = "Analysis not completed or results incomplete")
    })
    public ResponseEntity<byte[]> exportResults(
            @Parameter(description = "Analysis UUID") @PathVariable UUID analysisId,
            @Parameter(description = "all, normal or suspicious") @RequestParam(defaultValue = "all") String filter,
            @RequestHeader(value = "X-Witness-Search", defaultValue = "") String search,
            HttpServletResponse response,
            @Parameter(hidden = true) @AuthenticationPrincipal AuthenticatedUser user) {
        byte[] csv = results.exportCsv(analysisId, filter, searchTerm(search, response), user);
        return ResponseEntity.ok()
                .contentType(MediaType.parseMediaType("text/csv;charset=UTF-8"))
                .header(HttpHeaders.CONTENT_DISPOSITION,
                        "attachment; filename=\"analysis-" + analysisId + ".csv\"")
                .body(csv);
    }

    @GetMapping("/captures/{captureId}/latest-results")
    @Operation(summary = "Read latest completed results for a capture",
            description = "Returns the newest completed analysis for an owned capture, 50 predictions per page.")
    @ApiResponses({
            @ApiResponse(responseCode = "200", description = "Latest completed predictions"),
            @ApiResponse(responseCode = "400", description = "Invalid capture ID or page",
                    content = @Content(schema = @Schema(implementation = com.witness.backend.analysis.dto.AnalysisErrorResponse.class))),
            @ApiResponse(responseCode = "401", description = "Session required",
                    content = @Content(schema = @Schema(implementation = com.witness.backend.analysis.dto.AnalysisErrorResponse.class))),
            @ApiResponse(responseCode = "403", description = "USER role required",
                    content = @Content(schema = @Schema(implementation = com.witness.backend.analysis.dto.AnalysisErrorResponse.class))),
            @ApiResponse(responseCode = "404", description = "No completed analysis for this owned capture",
                    content = @Content(schema = @Schema(implementation = com.witness.backend.analysis.dto.AnalysisErrorResponse.class))),
            @ApiResponse(responseCode = "409", description = "Results incomplete",
                    content = @Content(schema = @Schema(implementation = com.witness.backend.analysis.dto.AnalysisErrorResponse.class)))
    })
    public AnalysisResultsResponse latestResults(
            @Parameter(description = "Capture UUID") @PathVariable UUID captureId,
            @Parameter(description = "Zero-based page of 50 predictions") @RequestParam(defaultValue = "0") int page,
            @Parameter(description = "all, normal or suspicious") @RequestParam(defaultValue = "all") String filter,
            @RequestHeader(value = "X-Witness-Search", defaultValue = "") String search,
            HttpServletResponse response,
            @Parameter(hidden = true) @AuthenticationPrincipal AuthenticatedUser user) {
        return results.latestForCapture(captureId, page, filter, searchTerm(search, response), user);
    }

    // Keep potentially sensitive search terms out of request URLs and access logs.
    private static String searchTerm(String encoded, HttpServletResponse response) {
        if (encoded.isEmpty()) return "";
        if (encoded.length() > 1152) throw new InvalidSearch();
        String term;
        try {
            term = URLDecoder.decode(encoded, StandardCharsets.UTF_8).strip();
        } catch (IllegalArgumentException invalid) {
            throw new InvalidSearch();
        }
        if (term.isEmpty() || term.length() > 128 || term.chars().anyMatch(Character::isISOControl)) {
            throw new InvalidSearch();
        }
        response.setHeader("X-Witness-Search-Applied", "true");
        return term;
    }

    static final class InvalidSearch extends RuntimeException {}
}
