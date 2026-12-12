package com.witness.backend.analysis.controller;

import com.witness.backend.analysis.dto.AnalysisRequest;
import com.witness.backend.analysis.dto.AnalysisResponse;
import com.witness.backend.analysis.service.AnalysisSubmissionService;
import com.witness.backend.identity.AuthenticatedUser;
import jakarta.validation.Valid;
import org.springframework.context.annotation.Profile;
import org.springframework.http.ResponseEntity;
import org.springframework.security.core.annotation.AuthenticationPrincipal;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestBody;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RestController;

/** Accepts an analysis request for later worker processing. */
@RestController
@Profile("!init")
@RequestMapping("/api/analyses")
public class AnalysisController {
    private final AnalysisSubmissionService submissions;

    public AnalysisController(AnalysisSubmissionService submissions) {
        this.submissions = submissions;
    }

    @PostMapping
    public ResponseEntity<AnalysisResponse> submit(@Valid @RequestBody AnalysisRequest request,
            @AuthenticationPrincipal AuthenticatedUser user) {
        return ResponseEntity.accepted().body(submissions.submit(request, user));
    }
}
