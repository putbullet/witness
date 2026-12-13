ALTER TABLE flow_predictions ADD COLUMN observation_id VARCHAR(255);

-- Existing rows predate engine observation IDs; preserve a stable identifier.
UPDATE flow_predictions SET observation_id = 'flow-' || flow_index::text;

ALTER TABLE flow_predictions ALTER COLUMN observation_id SET NOT NULL;
ALTER TABLE flow_predictions ADD CONSTRAINT ck_flow_predictions_observation_id
    CHECK (length(trim(observation_id)) > 0);
ALTER TABLE flow_predictions ADD CONSTRAINT uq_flow_predictions_analysis_observation
    UNIQUE (analysis_id, observation_id);
