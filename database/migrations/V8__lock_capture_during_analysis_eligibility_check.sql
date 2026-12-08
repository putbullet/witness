CREATE OR REPLACE FUNCTION require_available_capture_for_analysis()
RETURNS trigger
LANGUAGE plpgsql
AS $$
BEGIN
    -- Serialize analysis creation with concurrent capture status updates.
    PERFORM 1
    FROM captures
    WHERE id = NEW.capture_id
      AND status = 'AVAILABLE'
    FOR SHARE;

    IF NOT FOUND THEN
        RAISE EXCEPTION 'An analysis requires an available capture'
            USING ERRCODE = '23514',
                  CONSTRAINT = 'ck_analyses_capture_available';
    END IF;

    RETURN NEW;
END;
$$;
