package com.witness.backend.capture.service;

import com.witness.backend.capture.dto.CaptureValidationResponse;
import com.witness.backend.capture.model.CaptureStatus;
import com.witness.backend.capture.repository.CaptureValidationRepository;
import com.witness.backend.capture.repository.ValidationClaim;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.context.annotation.Profile;
import org.springframework.stereotype.Service;

/** Orchestrates one validation attempt after its claim transaction has committed. */
@Service
@Profile("!init")
public class CaptureValidationService {

    private static final Logger LOGGER = LoggerFactory.getLogger(CaptureValidationService.class);
    private static final int MAX_ATTEMPTS = 3;

    private final CaptureValidationRepository repository;
    private final CaptureEngineClient engineClient;

    public CaptureValidationService(CaptureValidationRepository repository, CaptureEngineClient engineClient) {
        this.repository = repository;
        this.engineClient = engineClient;
    }

    /** Processes at most one capture; also used by deterministic lifecycle tests. */
    public boolean processOne() {
        ValidationClaim claim = repository.claimNext(MAX_ATTEMPTS);
        if (claim == null) {
            return false;
        }
        CaptureValidationResponse response = engineClient.validate(
                new CaptureEngineRequest(claim.storageKey(), claim.sizeBytes(), claim.sha256()));
        applyResult(claim, response);
        return true;
    }

    private void applyResult(ValidationClaim claim, CaptureValidationResponse response) {
        boolean updated;
        if (response.valid()) {
            updated = repository.completeSuccess(claim, response.parserVersion(), response.packetCount());
        } else {
            CaptureValidationErrorCode errorCode = CaptureValidationErrorCode.fromEngine(response.errorCode());
            boolean retryable = errorCode.isRetryable() && response.retryable();
            if (errorCode.isContentFailure()) {
                updated = repository.completeFailure(claim, CaptureStatus.REJECTED,
                        response.parserVersion(), response.packetCount(), errorCode.name(), false);
            } else if (retryable && claim.attemptCount() < MAX_ATTEMPTS) {
                int backoffSeconds = 1 << (claim.attemptCount() - 1);
                updated = repository.scheduleRetry(claim, backoffSeconds, response.parserVersion(), errorCode.name());
            } else {
                updated = repository.completeFailure(claim, CaptureStatus.VALIDATION_FAILED,
                        response.parserVersion(), response.packetCount(), errorCode.name(), retryable);
            }
        }
        if (!updated) {
            LOGGER.info("Validation result ignored because capture {} is no longer claimed.", claim.id());
        }
    }
}
