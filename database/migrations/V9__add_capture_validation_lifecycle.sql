ALTER TABLE captures
    ADD COLUMN validation_attempt_count INTEGER NOT NULL DEFAULT 0,
    ADD COLUMN validation_started_at TIMESTAMPTZ,
    ADD COLUMN validation_lease_until TIMESTAMPTZ,
    ADD COLUMN validation_next_attempt_at TIMESTAMPTZ,
    ADD COLUMN validation_completed_at TIMESTAMPTZ,
    ADD COLUMN validation_parser_version VARCHAR(64),
    ADD COLUMN validation_packet_count BIGINT,
    ADD COLUMN validation_error_code VARCHAR(64),
    ADD COLUMN validation_retryable BOOLEAN;

ALTER TABLE captures
    DROP CONSTRAINT ck_captures_status,
    ADD CONSTRAINT ck_captures_status
        CHECK (status IN (
            'PENDING_VALIDATION',
            'VALIDATING',
            'AVAILABLE',
            'REJECTED',
            'VALIDATION_FAILED',
            'DELETED'
        ));

ALTER TABLE captures
    DROP CONSTRAINT ck_captures_status_deleted_at,
    ADD CONSTRAINT ck_captures_status_deleted_at CHECK (
        (status IN ('PENDING_VALIDATION', 'VALIDATING', 'AVAILABLE', 'REJECTED', 'VALIDATION_FAILED')
            AND deleted_at IS NULL)
        OR (status = 'DELETED' AND deleted_at IS NOT NULL)
    );

ALTER TABLE captures
    ADD CONSTRAINT ck_captures_validation_attempt_count
        CHECK (validation_attempt_count BETWEEN 0 AND 3),
    ADD CONSTRAINT ck_captures_validation_packet_count
        CHECK (validation_packet_count IS NULL OR validation_packet_count >= 0),
    ADD CONSTRAINT ck_captures_validation_lease
        CHECK (
            (status = 'VALIDATING'
                AND validation_started_at IS NOT NULL
                AND validation_lease_until IS NOT NULL)
            OR (status <> 'VALIDATING' AND validation_lease_until IS NULL)
        ),
    ADD CONSTRAINT ck_captures_validation_result CHECK (
        (status IN ('PENDING_VALIDATION', 'VALIDATING', 'DELETED'))
        OR (
            status = 'AVAILABLE'
            AND (
                (validation_completed_at IS NULL
                    AND validation_parser_version IS NULL
                    AND validation_packet_count IS NULL
                    AND validation_error_code IS NULL
                    AND validation_retryable IS NULL)
                OR (validation_completed_at IS NOT NULL
                    AND validation_parser_version IS NOT NULL
                    AND validation_packet_count IS NOT NULL
                    AND validation_packet_count > 0
                    AND validation_error_code IS NULL
                    AND validation_retryable IS NOT NULL
                    AND validation_retryable = FALSE)
            )
        )
        OR (status = 'REJECTED'
            AND validation_completed_at IS NOT NULL
            AND validation_error_code IS NOT NULL
            AND validation_retryable IS NOT NULL
            AND validation_retryable = FALSE)
        OR (status = 'VALIDATION_FAILED'
            AND validation_completed_at IS NOT NULL
            AND validation_error_code IS NOT NULL
            AND validation_retryable IS NOT NULL)
    );

COMMENT ON COLUMN captures.validation_error_code IS
    'Allowlisted safe validation error code; never contains parser exception details.';
COMMENT ON COLUMN captures.validation_lease_until IS
    'Expired VALIDATING leases are recovered by the database-backed validation worker.';
