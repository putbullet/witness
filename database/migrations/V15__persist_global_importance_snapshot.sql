-- Retain the complete validated WIT-58 GlobalImportance response alongside legacy summary columns.
ALTER TABLE analysis_feature_importance
    ADD COLUMN payload JSONB;

COMMENT ON COLUMN analysis_feature_importance.payload IS
    'Complete validated WIT-58 GlobalImportance response envelope; preserves exact ordering and provenance.';
