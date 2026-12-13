ALTER TABLE flow_predictions
    ADD COLUMN predicted_class TEXT,
    ADD COLUMN confidence DOUBLE PRECISION,
    ADD CONSTRAINT ck_flow_predictions_confidence CHECK (
        confidence IS NULL OR (predicted_class IS NOT NULL AND confidence BETWEEN 0 AND 1)
    );
