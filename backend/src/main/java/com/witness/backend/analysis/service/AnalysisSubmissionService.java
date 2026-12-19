package com.witness.backend.analysis.service;

import com.witness.backend.analysis.dto.AnalysisRequest;
import com.witness.backend.analysis.dto.AnalysisResponse;
import com.witness.backend.analysis.model.Analysis;
import com.witness.backend.analysis.model.AnalysisEvent;
import com.witness.backend.analysis.repository.AnalysisEventRepository;
import com.witness.backend.analysis.repository.AnalysisRepository;
import com.witness.backend.capture.CaptureLookup;
import com.witness.backend.identity.AccountStatusChecker;
import com.witness.backend.identity.AuthenticatedUser;
import com.witness.backend.identity.OwnershipPolicy;
import com.witness.backend.modelregistry.ValidatedModelLookup;
import jakarta.validation.Valid;
import java.util.Objects;
import org.springframework.dao.DataIntegrityViolationException;
import org.hibernate.exception.ConstraintViolationException;
import org.springframework.stereotype.Service;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.transaction.annotation.Transactional;
import com.witness.backend.analysis.service.AnalysisSubmissionException.Code;

@Service
public class AnalysisSubmissionService {
    private final AccountStatusChecker accounts;
    private final CaptureLookup captures;
    private final ValidatedModelLookup models;
    private final AnalysisRepository analyses;
    private final AnalysisEventRepository events;
    private final int maxPending;

    public AnalysisSubmissionService(AccountStatusChecker accounts, CaptureLookup captures,
            ValidatedModelLookup models, AnalysisRepository analyses, AnalysisEventRepository events,
            @Value("${witness.analysis.max-pending:32}") int maxPending) {
        this.accounts = accounts;
        this.captures = captures;
        this.models = models;
        this.analyses = analyses;
        this.events = events;
        if (maxPending < 1) throw new IllegalArgumentException("witness.analysis.max-pending must be positive");
        this.maxPending = maxPending;
    }

    @Transactional
    public AnalysisResponse submit(@Valid AnalysisRequest request, AuthenticatedUser user) {
        Objects.requireNonNull(request, "request");
        if (request.captureId() == null) {
            throw new AnalysisSubmissionException(Code.INVALID_CAPTURE_ID);
        }
        if (user == null || !accounts.isActive(user.getId())) {
            throw new AnalysisSubmissionException(Code.ACCOUNT_INACTIVE);
        }
        CaptureLookup.CaptureMetadata capture = captures.find(request.captureId())
                .orElseThrow(() -> new AnalysisSubmissionException(Code.CAPTURE_NOT_FOUND));
        OwnershipPolicy.requireOwner(user, capture.ownerId());
        if (capture.deleted()) {
            throw new AnalysisSubmissionException(Code.CAPTURE_NOT_FOUND);
        }
        if (!capture.available()) {
            throw new AnalysisSubmissionException(Code.CAPTURE_NOT_AVAILABLE);
        }
        var modelId = models.activeValidatedModelId()
                .orElseThrow(() -> new AnalysisSubmissionException(Code.MODEL_UNAVAILABLE));
        analyses.lockCapacity();
        if (analyses.countPending() >= maxPending) {
            throw new AnalysisSubmissionException(Code.QUEUE_FULL);
        }
        Analysis analysis = new Analysis(capture.id(), user.getId(), modelId, null);
        try {
            analyses.saveAndFlush(analysis);
            events.save(new AnalysisEvent(analysis.getId(), analysis.getStatusVersion(),
                    analysis.getStatus(), analysis.getCreatedAt()));
            events.flush();
        } catch (DataIntegrityViolationException exception) {
            for (Throwable cause = exception; cause != null; cause = cause.getCause()) {
                if (cause instanceof ConstraintViolationException violation) {
                    if ("uq_analyses_open_capture".equals(violation.getConstraintName())) {
                        throw new AnalysisSubmissionException(Code.DUPLICATE_ANALYSIS);
                    }
                    if ("ck_analyses_capture_available".equals(violation.getConstraintName())) {
                        throw new AnalysisSubmissionException(Code.CAPTURE_NOT_AVAILABLE);
                    }
                }
            }
            throw exception;
        }
        return AnalysisResponse.from(analysis);
    }
}
