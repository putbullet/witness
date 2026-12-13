package com.witness.backend.analysis.service;

import com.witness.backend.analysis.dto.AnalysisResultsResponse;
import com.witness.backend.analysis.model.Analysis;
import com.witness.backend.analysis.model.AnalysisStatus;
import com.witness.backend.analysis.repository.AnalysisRepository;
import com.witness.backend.analysis.repository.FlowPredictionRepository;
import com.witness.backend.identity.AccountStatusChecker;
import com.witness.backend.identity.AuthenticatedUser;
import java.util.UUID;
import org.springframework.data.domain.PageRequest;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;

@Service
public class AnalysisResultsReader {
    private static final int PAGE_SIZE = 50;

    private final AnalysisRepository analyses;
    private final FlowPredictionRepository predictions;
    private final AccountStatusChecker accounts;

    public AnalysisResultsReader(AnalysisRepository analyses, FlowPredictionRepository predictions,
            AccountStatusChecker accounts) {
        this.analyses = analyses;
        this.predictions = predictions;
        this.accounts = accounts;
    }

    @Transactional(readOnly = true)
    public AnalysisResultsResponse byAnalysis(UUID analysisId, int page, AuthenticatedUser user) {
        Analysis analysis = analyses.findByIdAndRequestedBy(analysisId, activeUserId(user))
                .orElseThrow(() -> new Failure(Code.ANALYSIS_NOT_FOUND));
        if (analysis.getStatus() != AnalysisStatus.COMPLETED) {
            throw new Failure(Code.RESULTS_NOT_READY);
        }
        return readPage(analysis, page);
    }

    @Transactional(readOnly = true)
    public AnalysisResultsResponse latestForCapture(UUID captureId, int page, AuthenticatedUser user) {
        Analysis analysis = analyses.findFirstByCaptureIdAndRequestedByAndStatusOrderByFinishedAtDescIdDesc(
                captureId, activeUserId(user), AnalysisStatus.COMPLETED)
                .orElseThrow(() -> new Failure(Code.ANALYSIS_NOT_FOUND));
        return readPage(analysis, page);
    }

    private UUID activeUserId(AuthenticatedUser user) {
        if (user == null || !accounts.isActive(user.getId())) {
            throw new Failure(Code.ACCOUNT_INACTIVE);
        }
        return user.getId();
    }

    private AnalysisResultsResponse readPage(Analysis analysis, int page) {
        if (page < 0 || page > Integer.MAX_VALUE / PAGE_SIZE) {
            throw new Failure(Code.INVALID_RESULTS_PAGE);
        }
        var results = predictions.findAllByAnalysisIdOrderByFlowIndex(
                analysis.getId(), PageRequest.of(page, PAGE_SIZE));
        if (analysis.getTotalFlows() == null || results.getTotalElements() != analysis.getTotalFlows()) {
            throw new Failure(Code.RESULTS_NOT_READY);
        }
        return new AnalysisResultsResponse(analysis.getId(), page, results.getTotalPages(),
                results.map(AnalysisResultsResponse.ObservationResult::from).getContent());
    }

    public enum Code {
        ACCOUNT_INACTIVE, ANALYSIS_NOT_FOUND, RESULTS_NOT_READY, INVALID_RESULTS_PAGE
    }

    public static final class Failure extends RuntimeException {
        private final Code code;

        private Failure(Code code) {
            super(code.name());
            this.code = code;
        }

        public Code code() {
            return code;
        }
    }
}
