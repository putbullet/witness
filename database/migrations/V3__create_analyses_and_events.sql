CREATE TABLE analyses (
    id UUID NOT NULL,
    capture_id UUID NOT NULL,
    requested_by UUID NOT NULL,
    model_version_id UUID NOT NULL,
    status VARCHAR(12) NOT NULL DEFAULT 'PENDING',
    status_version BIGINT NOT NULL DEFAULT 0,
    created_at TIMESTAMPTZ NOT NULL,
    started_at TIMESTAMPTZ,
    deadline_at TIMESTAMPTZ,
    finished_at TIMESTAMPTZ,
    error_code VARCHAR(80),
    error_message VARCHAR(1000),
    total_flows BIGINT,
    benign_flows BIGINT,
    malicious_flows BIGINT,
    CONSTRAINT pk_analyses PRIMARY KEY (id),
    CONSTRAINT fk_analyses_capture_owner FOREIGN KEY (capture_id, requested_by)
        REFERENCES captures (id, owner_id) ON DELETE RESTRICT,
    CONSTRAINT fk_analyses_requested_by FOREIGN KEY (requested_by)
        REFERENCES users (id) ON DELETE RESTRICT,
    CONSTRAINT fk_analyses_model_version FOREIGN KEY (model_version_id)
        REFERENCES model_versions (id) ON DELETE RESTRICT,
    CONSTRAINT ck_analyses_status CHECK (status IN ('PENDING', 'RUNNING', 'COMPLETED', 'FAILED')),
    CONSTRAINT ck_analyses_status_version CHECK (status_version >= 0),
    CONSTRAINT ck_analyses_total_flows CHECK (total_flows IS NULL OR total_flows >= 0),
    CONSTRAINT ck_analyses_benign_flows CHECK (benign_flows IS NULL OR benign_flows >= 0),
    CONSTRAINT ck_analyses_malicious_flows CHECK (malicious_flows IS NULL OR malicious_flows >= 0),
    CONSTRAINT ck_analyses_completed_counts CHECK (
        status <> 'COMPLETED'
        OR (
            total_flows IS NOT NULL
            AND benign_flows IS NOT NULL
            AND malicious_flows IS NOT NULL
            AND total_flows = benign_flows + malicious_flows
        )
    ),
    CONSTRAINT ck_analyses_failed_error CHECK (status <> 'FAILED' OR error_code IS NOT NULL),
    CONSTRAINT ck_analyses_started_chronology CHECK (started_at IS NULL OR started_at >= created_at),
    CONSTRAINT ck_analyses_finished_chronology CHECK (
        finished_at IS NULL OR finished_at >= COALESCE(started_at, created_at)
    ),
    CONSTRAINT ck_analyses_deadline_chronology CHECK (deadline_at IS NULL OR deadline_at >= created_at)
);

CREATE TABLE analysis_events (
    analysis_id UUID NOT NULL,
    status_version BIGINT NOT NULL,
    status VARCHAR(12) NOT NULL,
    occurred_at TIMESTAMPTZ NOT NULL,
    CONSTRAINT pk_analysis_events PRIMARY KEY (analysis_id, status_version),
    CONSTRAINT fk_analysis_events_analysis FOREIGN KEY (analysis_id)
        REFERENCES analyses (id) ON DELETE RESTRICT,
    CONSTRAINT ck_analysis_events_status_version CHECK (status_version >= 0),
    CONSTRAINT ck_analysis_events_status CHECK (status IN ('PENDING', 'RUNNING', 'COMPLETED', 'FAILED'))
);

COMMENT ON COLUMN analyses.status_version IS
    'Orders lifecycle changes and their analysis_events; it is not an ORM optimistic-lock version.';
COMMENT ON CONSTRAINT fk_analyses_capture_owner ON analyses IS
    'Ensures the requesting user owns the capture being analyzed.';
COMMENT ON TABLE analysis_events IS
    'Ordered lifecycle history; status changes and event inserts must share a transaction.';
