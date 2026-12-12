CREATE UNIQUE INDEX uq_analyses_open_capture
    ON analyses (capture_id)
    WHERE status IN ('PENDING', 'RUNNING');
