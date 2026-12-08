ALTER TABLE captures
    DROP CONSTRAINT ck_captures_status,
    ADD CONSTRAINT ck_captures_status
        CHECK (status IN ('PENDING_VALIDATION', 'AVAILABLE', 'DELETED'));

ALTER TABLE captures
    DROP CONSTRAINT ck_captures_status_deleted_at,
    ADD CONSTRAINT ck_captures_status_deleted_at CHECK (
        (status IN ('PENDING_VALIDATION', 'AVAILABLE') AND deleted_at IS NULL)
        OR (status = 'DELETED' AND deleted_at IS NOT NULL)
    );

COMMENT ON CONSTRAINT ck_captures_status ON captures IS
    'Newly imported captures remain PENDING_VALIDATION until WIT-7 validation succeeds.';

CREATE FUNCTION require_available_capture_for_analysis()
RETURNS trigger
LANGUAGE plpgsql
AS $$
BEGIN
    IF NOT EXISTS (
        SELECT 1
        FROM captures
        WHERE id = NEW.capture_id
          AND status = 'AVAILABLE'
    ) THEN
        RAISE EXCEPTION 'An analysis requires an available capture'
            USING ERRCODE = '23514',
                  CONSTRAINT = 'ck_analyses_capture_available';
    END IF;

    RETURN NEW;
END;
$$;

CREATE TRIGGER trg_analyses_require_available_capture
    BEFORE INSERT OR UPDATE OF capture_id, requested_by ON analyses
    FOR EACH ROW
    EXECUTE FUNCTION require_available_capture_for_analysis();
