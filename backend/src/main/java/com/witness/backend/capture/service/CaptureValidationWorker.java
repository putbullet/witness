package com.witness.backend.capture.service;

import com.witness.backend.capture.dto.CaptureValidationResponse;
import java.util.List;
import java.util.UUID;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.context.annotation.Profile;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.scheduling.annotation.EnableScheduling;
import org.springframework.scheduling.annotation.Scheduled;
import org.springframework.stereotype.Component;
import org.springframework.transaction.PlatformTransactionManager;
import org.springframework.transaction.support.TransactionTemplate;

/**
 * Claims pending captures from PostgreSQL, validates them through the engine,
 * and commits outcomes only while the worker still owns the claim.
 */
@Component
@Profile("!init")
@EnableScheduling
public class CaptureValidationWorker {

    private static final Logger LOGGER = LoggerFactory.getLogger(CaptureValidationWorker.class);
    private static final int MAX_ATTEMPTS = 3;
    private static final String RECOVER_EXPIRED_CLAIMS = """
            UPDATE captures
            SET status = CASE
                    WHEN validation_attempt_count >= ? THEN 'VALIDATION_FAILED'
                    ELSE 'PENDING_VALIDATION'
                END,
                validation_started_at = NULL,
                validation_lease_until = NULL,
                validation_next_attempt_at = CASE
                    WHEN validation_attempt_count >= ? THEN NULL
                    ELSE CURRENT_TIMESTAMP + INTERVAL '2 seconds'
                END,
                validation_completed_at = CASE
                    WHEN validation_attempt_count >= ? THEN CURRENT_TIMESTAMP
                    ELSE NULL
                END,
                validation_parser_version = NULL,
                validation_packet_count = NULL,
                validation_error_code = 'VALIDATION_INTERRUPTED',
                validation_retryable = TRUE
            WHERE status = 'VALIDATING'
              AND validation_lease_until <= CURRENT_TIMESTAMP
            """;
    private static final String CLAIM_NEXT_CAPTURE = """
            WITH candidate AS (
                SELECT id
                FROM captures
                WHERE status = 'PENDING_VALIDATION'
                  AND deleted_at IS NULL
                  AND (validation_next_attempt_at IS NULL
                       OR validation_next_attempt_at <= CURRENT_TIMESTAMP)
                ORDER BY created_at, id
                FOR UPDATE SKIP LOCKED
                LIMIT 1
            )
            UPDATE captures AS capture
            SET status = 'VALIDATING',
                validation_attempt_count = validation_attempt_count + 1,
                validation_started_at = CURRENT_TIMESTAMP,
                validation_lease_until = CURRENT_TIMESTAMP + INTERVAL '30 minutes',
                validation_next_attempt_at = NULL,
                validation_completed_at = NULL,
                validation_parser_version = NULL,
                validation_packet_count = NULL,
                validation_error_code = NULL,
                validation_retryable = NULL
            FROM candidate
            WHERE capture.id = candidate.id
            RETURNING capture.id,
                      capture.storage_key,
                      capture.size_bytes,
                      capture.sha256,
                      capture.validation_attempt_count
            """;

    private static final String COMPLETE_SUCCESS = """
            UPDATE captures
            SET status = 'AVAILABLE',
                validation_started_at = NULL,
                validation_lease_until = NULL,
                validation_next_attempt_at = NULL,
                validation_completed_at = CURRENT_TIMESTAMP,
                validation_parser_version = ?,
                validation_packet_count = ?,
                validation_error_code = NULL,
                validation_retryable = FALSE
            WHERE id = ?
              AND status = 'VALIDATING'
              AND validation_attempt_count = ?
              AND validation_lease_until > CURRENT_TIMESTAMP
            """;
    private static final String RETRY_FAILURE = """
            UPDATE captures
            SET status = 'PENDING_VALIDATION',
                validation_started_at = NULL,
                validation_lease_until = NULL,
                validation_next_attempt_at = CURRENT_TIMESTAMP + (? * INTERVAL '1 second'),
                validation_completed_at = NULL,
                validation_parser_version = ?,
                validation_packet_count = NULL,
                validation_error_code = ?,
                validation_retryable = TRUE
            WHERE id = ?
              AND status = 'VALIDATING'
              AND validation_attempt_count = ?
              AND validation_lease_until > CURRENT_TIMESTAMP
            """;
    private static final String COMPLETE_FAILURE = """
            UPDATE captures
            SET status = ?,
                validation_started_at = NULL,
                validation_lease_until = NULL,
                validation_next_attempt_at = NULL,
                validation_completed_at = CURRENT_TIMESTAMP,
                validation_parser_version = ?,
                validation_packet_count = ?,
                validation_error_code = ?,
                validation_retryable = ?
            WHERE id = ?
              AND status = 'VALIDATING'
              AND validation_attempt_count = ?
              AND validation_lease_until > CURRENT_TIMESTAMP
            """;

    private final JdbcTemplate jdbcTemplate;
    private final TransactionTemplate transactionTemplate;
    private final CaptureEngineClient captureEngineClient;
    private final boolean enabled;

    public CaptureValidationWorker(
            JdbcTemplate jdbcTemplate,
            PlatformTransactionManager transactionManager,
            CaptureEngineClient captureEngineClient,
            @Value("${witness.validation.enabled:true}") boolean enabled) {
        this.jdbcTemplate = jdbcTemplate;
        this.transactionTemplate = new TransactionTemplate(transactionManager);
        this.captureEngineClient = captureEngineClient;
        this.enabled = enabled;
    }

    @Scheduled(fixedDelayString = "${witness.validation.poll-interval-ms:1000}")
    public void poll() {
        if (enabled) {
            processOne();
        }
    }

    /** Processes at most one capture; exposed for deterministic lifecycle tests. */
    public boolean processOne() {
        Claim claim = transactionTemplate.execute(status -> claimNext());
        if (claim == null) {
            return false;
        }

        CaptureValidationResponse response = captureEngineClient.validate(
                new CaptureEngineRequest(claim.storageKey(), claim.sizeBytes(), claim.sha256()));
        applyResult(claim, response);
        return true;
    }

    private Claim claimNext() {
        jdbcTemplate.update(RECOVER_EXPIRED_CLAIMS, MAX_ATTEMPTS, MAX_ATTEMPTS, MAX_ATTEMPTS);
        List<Claim> claims = jdbcTemplate.query(CLAIM_NEXT_CAPTURE, (resultSet, rowNumber) ->
                new Claim(
                        resultSet.getObject("id", UUID.class),
                        resultSet.getString("storage_key"),
                        resultSet.getLong("size_bytes"),
                        resultSet.getString("sha256"),
                        resultSet.getInt("validation_attempt_count")));
        return claims.isEmpty() ? null : claims.get(0);
    }

    private void applyResult(Claim claim, CaptureValidationResponse response) {
        if (response.valid()) {
            int updated = jdbcTemplate.update(
                    COMPLETE_SUCCESS,
                    response.parserVersion(),
                    response.packetCount(),
                    claim.id(),
                    claim.attemptCount());
            logLostClaim(claim, updated);
            return;
        }

        CaptureValidationErrorCode errorCode = CaptureValidationErrorCode.fromEngine(response.errorCode());
        boolean retryable = errorCode.isRetryable() && response.retryable();
        if (errorCode.isContentFailure()) {
            int updated = jdbcTemplate.update(
                    COMPLETE_FAILURE,
                    "REJECTED",
                    response.parserVersion(),
                    response.packetCount(),
                    errorCode.name(),
                    false,
                    claim.id(),
                    claim.attemptCount());
            logLostClaim(claim, updated);
            return;
        }

        if (retryable && claim.attemptCount() < MAX_ATTEMPTS) {
            int backoffSeconds = 1 << (claim.attemptCount() - 1);
            int updated = jdbcTemplate.update(
                    RETRY_FAILURE,
                    backoffSeconds,
                    response.parserVersion(),
                    errorCode.name(),
                    claim.id(),
                    claim.attemptCount());
            logLostClaim(claim, updated);
            return;
        }

        int updated = jdbcTemplate.update(
                COMPLETE_FAILURE,
                "VALIDATION_FAILED",
                response.parserVersion(),
                response.packetCount(),
                errorCode.name(),
                retryable,
                claim.id(),
                claim.attemptCount());
        logLostClaim(claim, updated);
    }

    private static void logLostClaim(Claim claim, int updatedRows) {
        if (updatedRows == 0) {
            LOGGER.info("Validation result ignored because capture {} is no longer claimed.", claim.id());
        }
    }

    private record Claim(
            UUID id,
            String storageKey,
            long sizeBytes,
            String sha256,
            int attemptCount) {
    }
}
