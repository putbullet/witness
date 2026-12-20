-- Keep the original prediction PK/FK and all historical SHAP values intact.
-- Each prediction has one immutable slot per method; WIT-58 targets its predicted class.
ALTER TABLE shap_explanations
    ADD COLUMN shap_payload JSONB,
    ADD COLUMN lime_payload JSONB,
    ALTER COLUMN shap_version DROP NOT NULL,
    ALTER COLUMN output_space DROP NOT NULL,
    ALTER COLUMN explained_label DROP NOT NULL,
    ALTER COLUMN base_value DROP NOT NULL,
    ALTER COLUMN model_output DROP NOT NULL,
    ALTER COLUMN contributions DROP NOT NULL;

-- Nullable legacy SHAP columns allow a LIME-first row without invented SHAP metadata.
ALTER TABLE shap_explanations ADD CONSTRAINT ck_explanation_snapshot_present CHECK (
    (shap_version IS NOT NULL AND output_space IS NOT NULL AND explained_label IS NOT NULL
        AND base_value IS NOT NULL AND model_output IS NOT NULL AND contributions IS NOT NULL)
    OR shap_payload IS NOT NULL OR lime_payload IS NOT NULL
);
ALTER TABLE shap_explanations ADD CONSTRAINT ck_shap_payload CHECK (
    shap_payload IS NULL OR COALESCE(jsonb_typeof(shap_payload) = 'object'
        AND jsonb_typeof(shap_payload->'response') = 'string'
        AND (shap_payload->>'response')::jsonb->>'method' = 'SHAP'
        AND (shap_payload->>'response')::jsonb->'identity'->>'predictionId' = prediction_id::text, FALSE)
);
ALTER TABLE shap_explanations ADD CONSTRAINT ck_lime_payload CHECK (
    lime_payload IS NULL OR COALESCE(jsonb_typeof(lime_payload) = 'object'
        AND jsonb_typeof(lime_payload->'response') = 'string'
        AND (lime_payload->>'response')::jsonb->>'method' = 'LIME'
        AND (lime_payload->>'response')::jsonb->'identity'->>'predictionId' = prediction_id::text, FALSE)
);
COMMENT ON COLUMN shap_explanations.shap_payload IS
    'Complete validated WIT-58 SHAP response and original validation context; first valid write wins.';
COMMENT ON COLUMN shap_explanations.lime_payload IS
    'Complete validated WIT-58 LIME response and original validation context; first valid write wins.';
