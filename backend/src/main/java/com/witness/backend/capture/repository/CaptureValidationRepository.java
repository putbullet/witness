package com.witness.backend.capture.repository;

import com.witness.backend.capture.model.CaptureStatus;
import java.util.List;
import java.util.UUID;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.context.annotation.Profile;
import org.springframework.stereotype.Repository;
import org.springframework.transaction.PlatformTransactionManager;
import org.springframework.transaction.TransactionDefinition;
import org.springframework.transaction.support.TransactionTemplate;

/** Atomic PostgreSQL claim and guarded validation status transitions. */
@Repository
@Profile("!init")
public class CaptureValidationRepository {

    private final JdbcTemplate jdbcTemplate;
    private final TransactionTemplate claimTransaction;

    public CaptureValidationRepository(JdbcTemplate jdbcTemplate, PlatformTransactionManager transactionManager) {
        this.jdbcTemplate = jdbcTemplate;
        this.claimTransaction = new TransactionTemplate(transactionManager);
        this.claimTransaction.setPropagationBehavior(TransactionDefinition.PROPAGATION_REQUIRES_NEW);
    }

    /** Recovers expired leases and claims one eligible capture in the same transaction. */
    public ValidationClaim claimNext(int maxAttempts) {
        return claimTransaction.execute(status -> {
            jdbcTemplate.update(RECOVER_EXPIRED_CLAIMS, maxAttempts, maxAttempts, maxAttempts);
            List<ValidationClaim> claims = jdbcTemplate.query(CLAIM_NEXT_CAPTURE, (resultSet, rowNumber) ->
                    new ValidationClaim(
                            resultSet.getObject("id", UUID.class),
                            resultSet.getString("storage_key"),
                            resultSet.getLong("size_bytes"),
                            resultSet.getString("sha256"),
                            resultSet.getInt("validation_attempt_count")));
            return claims.isEmpty() ? null : claims.get(0);
        });
    }

    public boolean completeSuccess(ValidationClaim claim, String parserVersion, Long packetCount) {
        return jdbcTemplate.update(COMPLETE_SUCCESS, parserVersion, packetCount, claim.id(), claim.attemptCount()) == 1;
    }

    public boolean scheduleRetry(ValidationClaim claim, int backoffSeconds, String parserVersion, String errorCode) {
        return jdbcTemplate.update(RETRY_FAILURE, backoffSeconds, parserVersion, errorCode,
                claim.id(), claim.attemptCount()) == 1;
    }

    public boolean completeFailure(ValidationClaim claim, CaptureStatus status, String parserVersion,
            Long packetCount, String errorCode, boolean retryable) {
        return jdbcTemplate.update(COMPLETE_FAILURE, status.name(), parserVersion, packetCount,
                errorCode, retryable, claim.id(), claim.attemptCount()) == 1;
    }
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

}
