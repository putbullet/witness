package com.witness.backend.analysis.controller;

import com.witness.backend.analysis.dto.AnalysisRequest;
import com.witness.backend.analysis.dto.AnalysisResponse;
import com.witness.backend.analysis.dto.AnalysisResultsResponse;
import com.witness.backend.analysis.service.AnalysisResultsReader;
import com.witness.backend.analysis.service.AnalysisSubmissionService;
import com.witness.backend.identity.AuthenticatedUser;
import jakarta.validation.Valid;
import java.util.UUID;
import org.springframework.context.annotation.Profile;
import org.springframework.http.ResponseEntity;
import org.springframework.security.core.annotation.AuthenticationPrincipal;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PathVariable;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestBody;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RequestParam;
import org.springframework.web.bind.annotation.RestController;

/** Accepts analysis requests and serves the owner's completed results. */
@RestController
@Profile("!init")
@RequestMapping("/api/analyses")
public class AnalysisController {
    private final AnalysisSubmissionService submissions;
    private final AnalysisResultsReader results;

    public AnalysisController(AnalysisSubmissionService submissions, AnalysisResultsReader results) {
        this.submissions = submissions;
        this.results = results;
    }

    @PostMapping
    public ResponseEntity<AnalysisResponse> submit(@Valid @RequestBody AnalysisRequest request,
            @AuthenticationPrincipal AuthenticatedUser user) {
        return ResponseEntity.accepted().body(submissions.submit(request, user));
    }

    @GetMapping("/{analysisId}/results")
    public AnalysisResultsResponse results(@PathVariable UUID analysisId, @RequestParam(defaultValue = "0") int page,
            @AuthenticationPrincipal AuthenticatedUser user) {
        return results.byAnalysis(analysisId, page, user);
    }

    @GetMapping("/captures/{captureId}/latest-results")
    public AnalysisResultsResponse latestResults(@PathVariable UUID captureId,
            @RequestParam(defaultValue = "0") int page, @AuthenticationPrincipal AuthenticatedUser user) {
        return results.latestForCapture(captureId, page, user);
    }
}
